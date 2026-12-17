"""
weblogwatch CLI.

Usage:
    python -m weblogwatch.cli --log sample_logs/access.log
    python -m weblogwatch.cli --log /var/log/nginx/access.log --min-severity HIGH
    python -m weblogwatch.cli --log access.log --json out.json --csv out.csv
"""

from __future__ import annotations

import argparse
import sys

from .detector import analyze
from .exporter import export_csv, export_json
from .parser import parse_lines, read_log
from .reporter import print_banner, print_report, print_summary
from .rules import DEFAULT_404_THRESHOLD, Severity


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="weblogwatch",
        description="Reads an Apache or nginx access log and flags the clients that look like they're attacking it.",
    )
    p.add_argument("--log", required=True, help="Path to the access log (combined or common format)")
    p.add_argument("--min-severity", default="LOW", choices=[s.name for s in Severity],
                   help="Only show clients at or above this severity (default: LOW)")
    p.add_argument("--top", type=int, help="Only show the N worst clients")
    p.add_argument("--404-threshold", dest="nf_threshold", type=int, default=DEFAULT_404_THRESHOLD,
                   help=f"404s from one IP before it counts as path guessing (default: {DEFAULT_404_THRESHOLD})")
    p.add_argument("--json", metavar="PATH", help="Export results to a JSON file")
    p.add_argument("--csv", metavar="PATH", help="Export results to a CSV file")
    p.add_argument("--quiet", action="store_true", help="Skip the banner")
    return p


def run(argv: list[str] | None = None) -> int:
    args = build_arg_parser().parse_args(argv)

    if not args.quiet:
        print_banner()

    try:
        requests, skipped = parse_lines(read_log(args.log))
    except OSError as e:
        print(f"Could not read the log: {e}", file=sys.stderr)
        return 2

    report = analyze(requests, skipped, not_found_threshold=args.nf_threshold)
    print_report(report, min_severity=Severity[args.min_severity], top=args.top)
    print_summary(report)

    if args.json:
        export_json(report, args.json)
        print(f"Wrote JSON export -> {args.json}")
    if args.csv:
        export_csv(report, args.csv)
        print(f"Wrote CSV export -> {args.csv}")

    # Exit code 1 when something was flagged, so it can gate a script or a
    # cron job ("mail me if this returns 1").
    return 1 if report.flagged else 0


if __name__ == "__main__":
    sys.exit(run())
