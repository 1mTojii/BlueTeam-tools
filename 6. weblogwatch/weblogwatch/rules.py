"""
The signatures weblogwatch looks for.

Each rule is a regex plus a bit of context: what kind of attack it is, how bad
it is, and which part of the request it should be checked against (the path
or the user agent).

These are deliberately simple and readable, not a full WAF rule set. The goal
is to catch the noisy, obvious stuff that shows up in every internet facing
log, and to be easy to read and extend. A clever attacker can get past any
regex list, so a clean result means "nothing obvious", never "nothing happened".
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum


class Severity(Enum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass
class Rule:
    name: str
    category: str
    severity: Severity
    pattern: re.Pattern
    target: str = "path"     # "path" or "ua"


def _r(text: str) -> re.Pattern:
    """Every rule is case insensitive, attackers mix case to dodge filters."""
    return re.compile(text, re.IGNORECASE)


RULES: list[Rule] = [
    # ---- SQL injection ----
    Rule("SQLi UNION SELECT", "sqli", Severity.HIGH, _r(r"union(\s|\+|/\*.*?\*/)+(all(\s|\+)+)?select")),
    Rule("SQLi boolean test", "sqli", Severity.MEDIUM, _r(r"'\s*(or|and)\s*'?\d+'?\s*=\s*'?\d+")),
    Rule("SQLi time delay", "sqli", Severity.HIGH, _r(r"(sleep\s*\(\s*\d+\s*\)|benchmark\s*\(|waitfor\s+delay|pg_sleep)")),
    Rule("SQLi comment ending", "sqli", Severity.LOW, _r(r"'\s*(--|#|/\*)")),
    Rule("SQLi schema snooping", "sqli", Severity.HIGH, _r(r"information_schema|sysobjects|sqlite_master")),

    # ---- Cross site scripting ----
    Rule("XSS script tag", "xss", Severity.MEDIUM, _r(r"<\s*script")),
    Rule("XSS event handler", "xss", Severity.MEDIUM, _r(r"\bon(error|load|mouseover|focus)\s*=")),
    Rule("XSS javascript: URL", "xss", Severity.MEDIUM, _r(r"javascript\s*:")),

    # ---- Path traversal and file inclusion ----
    Rule("Path traversal", "traversal", Severity.HIGH, _r(r"(\.\./|\.\.\\){2,}")),
    Rule("Sensitive system file", "traversal", Severity.HIGH, _r(r"/etc/(passwd|shadow|hosts)|win\.ini|boot\.ini")),
    Rule("PHP wrapper", "traversal", Severity.HIGH, _r(r"(php|data|expect|zip|phar)://")),

    # ---- Command injection ----
    Rule("Command injection", "cmdi", Severity.HIGH, _r(r"[;|`]\s*(cat|id|whoami|uname|wget|curl|nc|bash|sh)\b")),
    Rule("Command substitution", "cmdi", Severity.HIGH, _r(r"\$\((id|whoami|uname|cat)")),

    # ---- Famous one shot exploits ----
    Rule("Log4Shell JNDI lookup", "exploit", Severity.CRITICAL, _r(r"\$\{\s*jndi\s*:")),
    Rule("Shellshock", "exploit", Severity.CRITICAL, _r(r"\(\)\s*\{\s*:?\s*;\s*\}\s*;"), target="ua"),
    Rule("Log4Shell in user agent", "exploit", Severity.CRITICAL, _r(r"\$\{\s*jndi\s*:"), target="ua"),

    # ---- Poking at files that should never be public ----
    Rule("Probe for .env", "recon", Severity.MEDIUM, _r(r"/\.env(\.|$|\?)")),
    Rule("Probe for .git", "recon", Severity.MEDIUM, _r(r"/\.git/")),
    Rule("Probe for config backup", "recon", Severity.MEDIUM, _r(r"(wp-config|config)\.php(\.bak|\.old|~|\.save)")),
    Rule("Probe for phpinfo", "recon", Severity.LOW, _r(r"phpinfo\.php")),
    Rule("Probe for admin panel", "recon", Severity.LOW, _r(r"/(phpmyadmin|wp-admin|administrator|manager/html)\b")),

    # ---- Scanner and attack tool user agents ----
    # Real browsers never send these. Seeing one means a tool, not a person.
    Rule("Scanner user agent", "scanner", Severity.MEDIUM,
         _r(r"sqlmap|nikto|nmap|masscan|gobuster|dirbuster|dirb\b|wfuzz|ffuf|nuclei|zgrab|hydra|acunetix|wpscan|feroxbuster"),
         target="ua"),
]

# How many 404s from one IP before it looks like someone guessing paths.
# A normal visitor hits a handful at most (missing favicon, old bookmark).
DEFAULT_404_THRESHOLD = 20
