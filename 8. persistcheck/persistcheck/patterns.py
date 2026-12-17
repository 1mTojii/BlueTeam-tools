"""
What a suspicious command looks like.

Every line persistcheck reads from a cron job, a systemd unit or a shell
startup file gets checked against this list. These are the things that show
up again and again in real Linux malware and in CTF boxes: piping a download
straight into a shell, reverse shells, running stuff out of /tmp, crypto
miners, and quietly turning off shell history.

A match is a lead, not a verdict. Some legit installers do pipe curl into sh.
That's exactly why each finding tells you why it was flagged, so you can make
the call yourself.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum


class Severity(Enum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3


@dataclass
class Pattern:
    name: str
    severity: Severity
    regex: re.Pattern
    why: str


def _p(text: str) -> re.Pattern:
    return re.compile(text, re.IGNORECASE)


PATTERNS: list[Pattern] = [
    Pattern("download piped into a shell", Severity.HIGH,
            _p(r"\b(curl|wget)\b[^|;&]*\|\s*(sudo\s+)?(ba|z|da|k)?sh\b"),
            "Downloads code and runs it straight away, nothing ever touches the disk to be scanned."),
    Pattern("decode and run", Severity.HIGH,
            _p(r"base64\s+(-d|--decode)[^|;&]*\|\s*(ba|z|da)?sh\b"),
            "Runs a hidden base64 blob as a shell script. Hiding the command is the point."),
    Pattern("reverse shell via /dev/tcp", Severity.HIGH,
            _p(r"/dev/(tcp|udp)/"),
            "Bash's /dev/tcp trick is the classic one line reverse shell."),
    Pattern("netcat with exec", Severity.HIGH,
            _p(r"\b(nc|ncat|netcat)\b[^\n]*\s-[a-z]*[ec]\b"),
            "Netcat with -e or -c hands a shell to whoever is on the other end."),
    Pattern("interactive shell", Severity.HIGH,
            _p(r"\b(ba)?sh\s+-i\b"),
            "An interactive shell started from a scheduled job is almost always a reverse shell."),
    Pattern("scripting language socket", Severity.HIGH,
            _p(r"\b(python[23]?|perl|ruby|php)\b\s+-[a-z]*[ce]\b.*socket"),
            "A one liner opening a socket. Another very common reverse shell."),
    Pattern("runs from a temp folder", Severity.HIGH,
            _p(r"(^|[\s'\"=;:])/(tmp|dev/shm|var/tmp)/\S"),
            "Anyone can write to /tmp and /dev/shm. Real services don't live there, malware loves it."),
    Pattern("crypto miner", Severity.HIGH,
            _p(r"\b(xmrig|minerd|cpuminer)\b|stratum\+tcp://"),
            "Mining software or a mining pool address."),
    Pattern("LD_PRELOAD set", Severity.HIGH,
            _p(r"\bLD_PRELOAD\s*="),
            "Forces a library into every program started from here. A common userland rootkit trick."),
    Pattern("named pipe", Severity.MEDIUM,
            _p(r"\bmkfifo\b"),
            "Named pipes are how a lot of reverse shells wire netcat to a shell without -e."),
    Pattern("history turned off", Severity.MEDIUM,
            _p(r"HISTFILE\s*=\s*/dev/null|unset\s+HISTFILE|HISTSIZE\s*=\s*0|set\s+\+o\s+history"),
            "Turning off shell history hides what someone typed."),
    Pattern("alias hijack", Severity.MEDIUM,
            _p(r"\balias\s+(sudo|su|ssh|passwd)\s*="),
            "Replacing sudo or ssh with an alias is a known trick to capture passwords."),
    Pattern("PROMPT_COMMAND set", Severity.LOW,
            _p(r"\bPROMPT_COMMAND\s*="),
            "Runs a command every time a prompt is shown. Some terminals set this for real reasons, check what it runs."),
    Pattern("detached background job", Severity.LOW,
            _p(r"\bnohup\b|\bsetsid\b|\bdisown\b"),
            "Keeps a process alive after the session ends. Fine for real services, worth a look in a startup file."),
]


def match(line: str) -> list[Pattern]:
    """Every pattern the line matches, worst first."""
    hits = [p for p in PATTERNS if p.regex.search(line)]
    return sorted(hits, key=lambda p: p.severity.value, reverse=True)
