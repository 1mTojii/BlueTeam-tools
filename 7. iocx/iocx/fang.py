"""
Fanging and defanging.

Threat reports "defang" indicators so nobody clicks them by accident and so
mail filters don't eat the report. A URL like

    https://evil.example/payload

gets written as

    hxxps://evil[.]example/payload

Before we can find indicators we have to undo that ("refang"), and before we
print them we put it back ("defang"), so iocx never hands you a live link to
something malicious unless you ask for one with --no-defang.
"""

from __future__ import annotations

import re

# Every common way people write a defanged dot, colon or @ sign. Order matters
# a little: the longer patterns go first so "[://]" is handled before "[:]".
_REFANG = [
    (re.compile(r"\[://\]"), "://"),
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\}", re.IGNORECASE), "."),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\[@\]|\[at\]|\(at\)", re.IGNORECASE), "@"),
    (re.compile(r"\bhxxp(s?)://", re.IGNORECASE), r"http\1://"),
    (re.compile(r"\bfxp://", re.IGNORECASE), "ftp://"),
]


def refang(text: str) -> str:
    """Turns defanged indicators back into their real form so regexes match."""
    for pattern, replacement in _REFANG:
        text = pattern.sub(replacement, text)
    return text


def defang(value: str) -> str:
    """
    Makes an indicator safe to paste into a chat or a ticket. Dots become
    [.] and http becomes hxxp, so nothing turns into a clickable link.
    Hashes and CVE ids have no dots in them so they come out unchanged.
    """
    value = re.sub(r"^http", "hxxp", value, flags=re.IGNORECASE)
    value = re.sub(r"^ftp", "fxp", value, flags=re.IGNORECASE)
    return value.replace(".", "[.]")
