"""Colored terminal output for persistcheck."""

from __future__ import annotations

import sys

from .checks import Audit
from .patterns import Severity

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
CYAN = "\033[36m"
YELLOW = "\033[33m"
ORANGE = "\033[38;5;208m"
RED = "\033[31m"
PINK = "\033[38;5;198m"

BANNER = r"""
                     _     _       _               _
 _ __   ___ _ __ ___(_)___| |_ ___| |__   ___  ___| | __
| '_ \ / _ \ '__/ __| / __| __/ __| '_ \ / _ \/ __| |/ /
| |_) |  __/ |  \__ \ \__ \ || (__| | | |  __/ (__|   <
| .__/ \___|_|  |___/_|___/\__\___|_| |_|\___|\___|_|\_\
|_|      what survives a reboot on this box
"""

_COLOR = {
    Severity.INFO: DIM,
    Severity.LOW: CYAN,
    Severity.MEDIUM: YELLOW,
    Severity.HIGH: RED,
}


def _safe(text: str) -> str:
    """Files on a compromised box are attacker controlled. No escape codes get printed."""
    cleaned = "".join(ch if ch.isprintable() else "?" for ch in text)
    encoding = getattr(sys.stdout, "encoding", None) or "ascii"
    return cleaned.encode(encoding, errors="replace").decode(encoding, errors="replace")


def _short(text: str, width: int = 100) -> str:
    return text if len(text) <= width else text[: width - 3] + "..."


def print_banner() -> None:
    print(f"{BOLD}{PINK}{BANNER}{RESET}")


def print_findings(audit: Audit) -> None:
    if not audit.findings:
        print(f"{CYAN}Nothing suspicious found in the places checked.{RESET}\n")
        return
    for f in audit.findings:
        color = _COLOR[f.severity]
        where = f"{f.path}:{f.line_no}" if f.line_no else f.path
        print(f"{color}{BOLD}[{f.severity.name:<6}]{RESET} {BOLD}{f.check}{RESET}  {where}")
        print(f"      {_safe(_short(f.evidence))}")
        print(f"      {DIM}{f.why}{RESET}")
        print()


def print_summary(audit: Audit) -> None:
    counts = {s: 0 for s in Severity}
    for f in audit.findings:
        counts[f.severity] += 1
    print(f"{DIM}{'-' * 60}{RESET}")
    print(f"{BOLD}Summary{RESET}")
    print(f"  root          : {audit.root}")
    print(f"  files read    : {audit.files_read}")
    for sev in reversed(list(Severity)):
        print(f"  {sev.name.lower():<14}: {counts[sev]}")
    if audit.unreadable:
        print(f"  {YELLOW}couldn't read {len(audit.unreadable)} file(s), run with sudo to check everything{RESET}")
    print(f"{DIM}{'-' * 60}{RESET}")
