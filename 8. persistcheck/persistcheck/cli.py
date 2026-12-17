"""
persistcheck CLI.

Usage:
    sudo python3 -m persistcheck.cli
    python3 -m persistcheck.cli --root /mnt/evidence
    python3 -m persistcheck.cli --only cron,systemd --all
    python3 make_demo_root.py && python3 -m persistcheck.cli --root demo_root
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from .checks import CHECKS, run_audit
from .exporter import export_csv, export_json
from .patterns import Severity
from .reporter import print_banner, print_findings, print_summary


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="persistcheck",
        description="Read only audit of the places Linux malware uses to survive a reboot.",
    )
    p.add_argument("--root", default="/", help="Filesystem to audit (default: /). Point it at a mounted image to audit offline.")
    p.add_argument("--only", help=f"Comma separated checks to run ({','.join(CHECKS)})")
    p.add_argument("--all", action="store_true", help="Also list every cron, systemd and SSH key entry, not just suspicious ones")
    p.add_argument("--json", metavar="PATH", help="Export to JSON")
    p.add_argument("--csv", metavar="PATH", help="Export to CSV")
    p.add_argument("--quiet", action="store_true", help="Skip the banner")
    return p


def run(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)

    if not Path(args.root).is_dir():
        print(f"{args.root} isn't a folder.", file=sys.stderr)
        return 2

    only = None
    if args.only:
        only = [c.strip() for c in args.only.split(",")]
        bad = [c for c in only if c not in CHECKS]
        if bad:
            print(f"Unknown check(s): {', '.join(bad)}. Pick from {', '.join(CHECKS)}", file=sys.stderr)
            return 2

    if not args.quiet:
        print_banner()

    audit = run_audit(args.root, only=only, show_all=args.all)
    print_findings(audit)
    print_summary(audit)

    if args.json:
        export_json(audit, args.json)
        print(f"Wrote JSON export -> {args.json}")
    if args.csv:
        export_csv(audit, args.csv)
        print(f"Wrote CSV export -> {args.csv}")

    # 1 if anything MEDIUM or worse turned up, handy for a nightly cron check.
    worst = max((f.severity.value for f in audit.findings), default=0)
    return 1 if worst >= Severity.MEDIUM.value else 0


if __name__ == "__main__":
    sys.exit(run())
