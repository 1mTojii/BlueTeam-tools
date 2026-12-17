"""Colored terminal output for iocx."""

from __future__ import annotations

from .extractor import TYPES, Iocs
from .fang import defang

RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"
CYAN = "\033[36m"
PINK = "\033[38;5;198m"

BANNER = r"""
 _
(_) ___   _____  __
| |/ _ \ / __\ \/ /
| | (_) | (__ >  <
|_|\___/ \___/_/\_\
   pull the IOCs out of the noise
"""

LABELS = {
    "ipv4": "IPv4 addresses",
    "domain": "Domains",
    "url": "URLs",
    "email": "Email addresses",
    "md5": "MD5 hashes",
    "sha1": "SHA1 hashes",
    "sha256": "SHA256 hashes",
    "cve": "CVEs",
}


def print_banner() -> None:
    print(f"{BOLD}{CYAN}{BANNER}{RESET}")


def print_iocs(iocs: Iocs, safe: bool = True, only: list[str] | None = None) -> None:
    for kind in TYPES:
        if only and kind not in only:
            continue
        values = iocs.found[kind]
        if not values:
            continue
        print(f"{BOLD}{PINK}{LABELS[kind]}{RESET} {DIM}({len(values)}){RESET}")
        for v in values:
            print(f"  {defang(v) if safe else v}")
        print()

    if iocs.total == 0:
        print(f"{CYAN}No indicators found.{RESET}\n")


def print_summary(iocs: Iocs, safe: bool) -> None:
    print(f"{DIM}{'-' * 60}{RESET}")
    print(f"{BOLD}Summary{RESET}")
    for kind in TYPES:
        print(f"  {kind:<8}: {len(iocs.found[kind])}")
    print(f"  dropped internal IPs   : {iocs.dropped_internal}")
    print(f"  dropped file names     : {iocs.dropped_files}")
    print(f"  dropped by allowlist   : {iocs.dropped_allowlisted}")
    print(f"  output                 : {'defanged (safe to paste)' if safe else 'LIVE, careful where you paste this'}")
    print(f"{DIM}{'-' * 60}{RESET}")
