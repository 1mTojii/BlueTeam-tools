"""
iocx CLI.

Usage:
    python -m iocx.cli samples/threat_report.txt
    python -m iocx.cli report1.txt report2.txt --only ipv4,domain
    cat alert.eml | python -m iocx.cli -
    python -m iocx.cli report.txt --allowlist samples/allowlist.txt --json iocs.json
    python -m iocx.cli report.txt --blocklists out/
"""

from __future__ import annotations

import argparse
import sys

from .exporter import export_blocklists, export_csv, export_json
from .extractor import TYPES, Iocs, extract, load_allowlist
from .reporter import print_banner, print_iocs, print_summary


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="iocx",
        description="Pulls IPs, domains, URLs, emails, hashes and CVEs out of text, defanged and deduplicated.",
    )
    p.add_argument("files", nargs="+", help="Files to read, or - for stdin")
    p.add_argument("--only", help=f"Comma separated types to show ({','.join(TYPES)})")
    p.add_argument("--keep-private", action="store_true", help="Keep internal IPs like 10.x and 192.168.x")
    p.add_argument("--keep-files", action="store_true", help="Keep things like invoice.pdf that look like domains")
    p.add_argument("--allowlist", metavar="PATH", help="File of domains to ignore, one per line (subdomains too)")
    p.add_argument("--no-defang", action="store_true", help="Print live indicators instead of defanged ones")
    p.add_argument("--json", metavar="PATH", help="Export to JSON")
    p.add_argument("--csv", metavar="PATH", help="Export to CSV")
    p.add_argument("--blocklists", metavar="DIR", help="Write one plain text file per type, live values, for importing into tools")
    p.add_argument("--quiet", action="store_true", help="Skip the banner")
    return p


def _read(name: str) -> str:
    if name == "-":
        return sys.stdin.read()
    with open(name, encoding="utf-8", errors="replace") as f:
        return f.read()


def run(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)

    only = None
    if args.only:
        only = [t.strip() for t in args.only.split(",")]
        bad = [t for t in only if t not in TYPES]
        if bad:
            print(f"Unknown type(s): {', '.join(bad)}. Pick from {', '.join(TYPES)}", file=sys.stderr)
            return 2

    allowlist = load_allowlist(args.allowlist) if args.allowlist else set()

    if not args.quiet:
        print_banner()

    # Every file is read and the results merged, so one run over a folder of
    # reports gives one clean list.
    merged = Iocs()
    for name in args.files:
        try:
            text = _read(name)
        except OSError as e:
            print(f"Could not read {name}: {e}", file=sys.stderr)
            return 2
        found = extract(text, keep_private=args.keep_private, allowlist=allowlist, keep_files=args.keep_files)
        for kind in TYPES:
            for v in found.found[kind]:
                merged.add(kind, v)
        merged.dropped_internal += found.dropped_internal
        merged.dropped_allowlisted += found.dropped_allowlisted
        merged.dropped_files += found.dropped_files

    # --only trims what gets shown and exported, not what gets counted
    if only:
        for kind in TYPES:
            if kind not in only:
                merged.found[kind] = []

    safe = not args.no_defang
    print_iocs(merged, safe=safe, only=only)
    print_summary(merged, safe)

    if args.json:
        export_json(merged, args.json, safe)
        print(f"Wrote JSON export -> {args.json}")
    if args.csv:
        export_csv(merged, args.csv, safe)
        print(f"Wrote CSV export -> {args.csv}")
    if args.blocklists:
        for path in export_blocklists(merged, args.blocklists):
            print(f"Wrote blocklist -> {path}")

    return 0


if __name__ == "__main__":
    sys.exit(run())
