"""Export persistcheck findings to JSON or CSV."""

from __future__ import annotations

import csv
import json
from pathlib import Path

from .checks import Audit


def _rows(audit: Audit) -> list[dict]:
    return [
        {
            "check": f.check,
            "severity": f.severity.name,
            "path": f.path,
            "line": f.line_no,
            "evidence": f.evidence,
            "why": f.why,
        }
        for f in audit.findings
    ]


def export_json(audit: Audit, path: str) -> None:
    data = {
        "root": str(audit.root),
        "files_read": audit.files_read,
        "unreadable": audit.unreadable,
        "findings": _rows(audit),
    }
    Path(path).write_text(json.dumps(data, indent=2), encoding="utf-8")


def export_csv(audit: Audit, path: str) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=["check", "severity", "path", "line", "evidence", "why"])
        writer.writeheader()
        writer.writerows(_rows(audit))
