"""Export weblogwatch results to JSON or CSV."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from .detector import Report


def report_to_dict(report: Report) -> dict:
    return {
        "total_lines": report.total_lines,
        "skipped_lines": report.skipped_lines,
        "flagged": [
            {
                "ip": ip.ip,
                "severity": ip.severity.name,
                "total_requests": ip.total_requests,
                "not_found": ip.not_found,
                "path_guessing": ip.path_guessing,
                "categories": ip.categories,
                "hits": [
                    {
                        "line": h.request.line_no,
                        "rule": h.rule.name,
                        "category": h.rule.category,
                        "status": h.request.status,
                        "landed": h.landed,
                        "path": h.request.path,
                        "user_agent": h.request.user_agent,
                    }
                    for h in ip.hits
                ],
            }
            for ip in report.flagged
        ],
    }


def export_json(report: Report, path: str) -> None:
    Path(path).write_text(json.dumps(report_to_dict(report), indent=2), encoding="utf-8")


def export_csv(report: Report, path: str) -> None:
    """One row per hit, easy to sort and filter in a spreadsheet."""
    fields = ["ip", "ip_severity", "line", "rule", "category", "status", "landed", "path", "user_agent"]
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fields)
        writer.writeheader()
        for ip in report.flagged:
            for h in ip.hits:
                writer.writerow({
                    "ip": ip.ip,
                    "ip_severity": ip.severity.name,
                    "line": h.request.line_no,
                    "rule": h.rule.name,
                    "category": h.rule.category,
                    "status": h.request.status,
                    "landed": h.landed,
                    "path": h.request.path,
                    "user_agent": h.request.user_agent,
                })
