"""
Parser for web server access logs.

Apache and nginx both write the "combined" log format by default, and it looks
like this (one request per line):

    203.0.113.7 - - [15/Dec/2026:10:00:01 +0000] "GET /index.php?id=1 HTTP/1.1" 200 512 "-" "Mozilla/5.0"

That is: client IP, identity (almost always "-"), user (also usually "-"),
the time in square brackets, the request line in quotes, the status code, the
response size, then the referer and the user agent in quotes.

The "common" format is the same thing without the last two quoted fields, so
the regex below makes those optional and both formats parse fine.

Lines that don't match are counted and skipped instead of crashing the run.
Real logs always have a few weird lines in them (health checks, garbage sent
by bots, half written lines at the end of a rotating file).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from typing import Iterable, Iterator

# One named group per field so the code below reads like the log format above.
_LINE_RE = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ '
    r'\[(?P<time>[^\]]+)\] '
    r'"(?P<request>[^"]*)" '
    r'(?P<status>\d{3}) '
    r'(?P<size>\S+)'
    r'(?: "(?P<referer>[^"]*)" "(?P<ua>[^"]*)")?'
)

# The time format both servers use by default, for example
# 15/Dec/2026:10:00:01 +0000
_TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"


@dataclass
class Request:
    """One parsed line of the access log."""
    line_no: int
    ip: str
    time: datetime | None
    method: str
    path: str
    status: int
    user_agent: str
    raw: str


def parse_line(line: str, line_no: int = 0) -> Request | None:
    """Parses a single log line. Returns None if it isn't a log line we know."""
    m = _LINE_RE.match(line.strip())
    if not m:
        return None

    # The request line is normally "METHOD /path HTTP/1.1". Scanners love to
    # send broken ones (just "-", or raw bytes) so we take what we can get and
    # keep going instead of giving up on the line.
    parts = m.group("request").split(" ")
    if len(parts) >= 2:
        method, path = parts[0], parts[1]
    else:
        method, path = "-", m.group("request")

    try:
        when = datetime.strptime(m.group("time"), _TIME_FORMAT)
    except ValueError:
        when = None

    return Request(
        line_no=line_no,
        ip=m.group("ip"),
        time=when,
        method=method,
        path=path,
        status=int(m.group("status")),
        user_agent=m.group("ua") or "",
        raw=line.rstrip("\n"),
    )


def parse_lines(lines: Iterable[str]) -> tuple[list[Request], int]:
    """
    Parses every line it is given.
    Returns (requests, skipped) where skipped counts lines that didn't parse.
    """
    requests: list[Request] = []
    skipped = 0
    for i, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        req = parse_line(line, i)
        if req is None:
            skipped += 1
        else:
            requests.append(req)
    return requests, skipped


def read_log(path: str) -> Iterator[str]:
    """
    Yields lines from a log file. errors="replace" matters here because
    attackers put raw bytes in their requests, and one bad byte shouldn't stop
    us reading the other million lines.
    """
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        yield from f
