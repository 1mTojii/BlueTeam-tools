"""
Export iocx results.

JSON and CSV follow the same defang setting as the terminal, so a report you
attach to a ticket is safe by default.

The plain text export is different on purpose. It writes one file per type
(ipv4.txt, domain.txt and so on) with the real values, one per line, because
that's what firewalls, DNS blocklists and EDR tools want to import. A
defanged blocklist would block nothing.
"""

from __future__ import annotations

import csv
import json
from pathlib import Path

from .extractor import TYPES, Iocs
from .fang import defang


def _values(iocs: Iocs, kind: str, safe: bool) -> list[str]:
    return [defang(v) if safe else v for v in iocs.found[kind]]


def export_json(iocs: Iocs, path: str, safe: bool = True) -> None:
    data = {kind: _values(iocs, kind, safe) for kind in TYPES}
    data["defanged"] = safe
    Path(path).write_text(json.dumps(data, indent=2), encoding="utf-8")


def export_csv(iocs: Iocs, path: str, safe: bool = True) -> None:
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["type", "value"])
        for kind in TYPES:
            for v in _values(iocs, kind, safe):
                writer.writerow([kind, v])


def export_blocklists(iocs: Iocs, folder: str) -> list[str]:
    """Writes <type>.txt files with live values. Returns the files written."""
    out = Path(folder)
    out.mkdir(parents=True, exist_ok=True)
    written = []
    for kind in TYPES:
        if iocs.found[kind]:
            p = out / f"{kind}.txt"
            p.write_text("\n".join(iocs.found[kind]) + "\n", encoding="utf-8")
            written.append(str(p))
    return written
