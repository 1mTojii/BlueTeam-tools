"""
The detection logic.

Two passes over the parsed requests:

  1. Every request is checked against the rule list in rules.py. A match is a
     Hit, tied to the line it came from.
  2. Hits are grouped by client IP into an IpReport, so instead of 300 lines
     of noise you get "this one IP tried SQLi, traversal and ran sqlmap".

On top of that, two things raise the alarm for an IP:

  * Lots of 404s. One IP asking for dozens of pages that don't exist is
    someone guessing paths with a wordlist, even if no single request matched
    a signature.
  * An attack request that got a 2xx answer. Most attack requests fail, so a
    200 on a SQLi or traversal attempt is the line a human should read first.
    It doesn't prove the attack worked, but it's the best lead in the log.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from urllib.parse import unquote_plus

from .parser import Request
from .rules import DEFAULT_404_THRESHOLD, RULES, Rule, Severity

# Categories where a successful response is worth flagging as "landed".
# A 200 on a scanner user agent or a .env probe on a site that has a real
# /.env route is less interesting, so those stay as they are.
_DANGEROUS = {"sqli", "traversal", "cmdi", "exploit"}


@dataclass
class Hit:
    rule: Rule
    request: Request

    @property
    def landed(self) -> bool:
        """True when an attack request got a success status back."""
        return self.rule.category in _DANGEROUS and 200 <= self.request.status < 300


@dataclass
class IpReport:
    ip: str
    total_requests: int = 0
    not_found: int = 0
    hits: list[Hit] = field(default_factory=list)
    path_guessing: bool = False

    @property
    def categories(self) -> list[str]:
        return sorted({h.rule.category for h in self.hits} | ({"bruteforce-paths"} if self.path_guessing else set()))

    @property
    def landed_hits(self) -> list[Hit]:
        return [h for h in self.hits if h.landed]

    @property
    def severity(self) -> Severity:
        """
        The worst rule this IP triggered, bumped up one level if any attack
        actually got a 2xx back. Path guessing on its own counts as MEDIUM.
        """
        level = Severity.MEDIUM.value if self.path_guessing else 0
        for h in self.hits:
            level = max(level, h.rule.severity.value)
        if self.landed_hits:
            level = min(level + 1, Severity.CRITICAL.value)
        return Severity(max(level, 1))


@dataclass
class Report:
    total_lines: int
    skipped_lines: int
    ips: list[IpReport]

    @property
    def flagged(self) -> list[IpReport]:
        return [ip for ip in self.ips if ip.hits or ip.path_guessing]


def decode(text: str) -> str:
    """
    URL decodes twice. Attackers often double encode (%252e%252e%252f becomes
    %2e%2e%2f becomes ../) to slip past filters that only decode once. Twice
    covers the common trick without going down the rabbit hole.
    """
    return unquote_plus(unquote_plus(text))


def match_request(req: Request, rules: list[Rule] = RULES) -> list[Hit]:
    """Returns every rule this one request matches."""
    path = decode(req.path)
    hits = []
    for rule in rules:
        haystack = req.user_agent if rule.target == "ua" else path
        if rule.pattern.search(haystack):
            hits.append(Hit(rule=rule, request=req))
    return hits


def analyze(requests: list[Request], skipped: int = 0,
            not_found_threshold: int = DEFAULT_404_THRESHOLD) -> Report:
    """Runs both passes and returns the per IP report, worst IPs first."""
    by_ip: dict[str, IpReport] = defaultdict(lambda: IpReport(ip=""))

    for req in requests:
        report = by_ip[req.ip]
        report.ip = req.ip
        report.total_requests += 1
        if req.status == 404:
            report.not_found += 1
        report.hits.extend(match_request(req))

    for report in by_ip.values():
        report.path_guessing = report.not_found >= not_found_threshold

    # Sort so the scariest IPs come first: severity, then landed hits, then
    # how many hits overall.
    ordered = sorted(
        by_ip.values(),
        key=lambda r: (r.severity.value if (r.hits or r.path_guessing) else 0,
                       len(r.landed_hits), len(r.hits)),
        reverse=True,
    )
    return Report(total_lines=len(requests) + skipped, skipped_lines=skipped, ips=ordered)
