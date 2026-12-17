"""Colored terminal output for weblogwatch."""

from __future__ import annotations

import sys

from .detector import IpReport, Report
from .rules import Severity

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
CYAN = "\033[36m"
YELLOW = "\033[33m"
ORANGE = "\033[38;5;208m"
RED = "\033[31m"
PINK = "\033[38;5;198m"

BANNER = r"""
               _     _                             _       _
__      _____| |__ | | ___   __ ___      ____ _| |_ ___| |__
\ \ /\ / / _ \ '_ \| |/ _ \ / _` \ \ /\ / / _` | __/ __| '_ \
 \ V  V /  __/ |_) | | (_) | (_| |\ V  V / (_| | || (__| | | |
  \_/\_/ \___|_.__/|_|\___/ \__, | \_/\_/ \__,_|\__\___|_| |_|
                            |___/
        who's been knocking on the web server
"""

_COLOR = {
    Severity.LOW: CYAN,
    Severity.MEDIUM: YELLOW,
    Severity.HIGH: ORANGE,
    Severity.CRITICAL: RED,
}


def _safe(text: str) -> str:
    """
    Log lines are attacker controlled. Someone can put terminal escape codes in
    their user agent and repaint your screen when you print it. So anything
    from the log gets control characters swapped for "?" before it's printed.
    Also drops anything the terminal encoding can't write, so piping the
    output on Windows doesn't crash.
    """
    cleaned = "".join(ch if ch.isprintable() else "?" for ch in text)
    encoding = getattr(sys.stdout, "encoding", None) or "ascii"
    return cleaned.encode(encoding, errors="replace").decode(encoding, errors="replace")


def _short(text: str, width: int = 90) -> str:
    return text if len(text) <= width else text[: width - 3] + "..."


def print_banner() -> None:
    print(f"{BOLD}{PINK}{BANNER}{RESET}")


def print_ip(ip: IpReport, max_examples: int = 3) -> None:
    color = _COLOR[ip.severity]
    print(f"{color}{BOLD}[{ip.severity.name:<8}]{RESET} {BOLD}{ip.ip}{RESET}"
          f"  {DIM}{ip.total_requests} requests, {len(ip.hits)} suspicious, {ip.not_found} x 404{RESET}")
    print(f"      categories : {', '.join(ip.categories)}")

    if ip.landed_hits:
        landed_lines = {h.request.line_no for h in ip.landed_hits}
        print(f"      {RED}{BOLD}got a 2xx back on {len(landed_lines)} attack request(s), read these first{RESET}")

    # Group the hits by log line, so a request that matched three rules shows
    # once with all three names. Landed lines go first because they matter most.
    by_line: dict[int, list] = {}
    for hit in ip.landed_hits + ip.hits:
        by_line.setdefault(hit.request.line_no, [])
        if hit.rule.name not in [h.rule.name for h in by_line[hit.request.line_no]]:
            by_line[hit.request.line_no].append(hit)

    for hits in list(by_line.values())[:max_examples]:
        r = hits[0].request
        names = ", ".join(h.rule.name for h in hits)
        print(f"      {DIM}line {r.line_no:<6}{RESET} {r.status}  {_safe(_short(r.method + ' ' + r.path))}")
        print(f"      {DIM}             {names}{RESET}")

    if ip.path_guessing:
        print(f"      {DIM}path guessing: {ip.not_found} requests for pages that don't exist{RESET}")
    print()


def print_report(report: Report, min_severity: Severity = Severity.LOW, top: int | None = None) -> None:
    shown = [ip for ip in report.flagged if ip.severity.value >= min_severity.value]
    if top:
        shown = shown[:top]

    if not shown:
        print(f"{CYAN}Nothing suspicious at or above {min_severity.name}.{RESET}\n")
        return

    print(f"{BOLD}Suspicious clients, worst first:{RESET}\n")
    for ip in shown:
        print_ip(ip)


def print_summary(report: Report) -> None:
    counts = {s: 0 for s in Severity}
    for ip in report.flagged:
        counts[ip.severity] += 1

    print(f"{DIM}{'-' * 60}{RESET}")
    print(f"{BOLD}Summary{RESET}")
    print(f"  lines read      : {report.total_lines}")
    print(f"  lines skipped   : {report.skipped_lines}")
    print(f"  unique clients  : {len(report.ips)}")
    print(f"  flagged clients : {len(report.flagged)}")
    for sev in reversed(list(Severity)):
        print(f"    {sev.name.lower():<9}: {counts[sev]}")
    print(f"{DIM}{'-' * 60}{RESET}")
