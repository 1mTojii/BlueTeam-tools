"""
The extraction logic.

Text goes in, a deduplicated list of indicators per type comes out:

    ipv4, domain, url, email, md5, sha1, sha256, cve

Each type is a regex, and most of them also need a second look in Python
because regexes alone are too eager. Examples of what the second look throws
away:

  * 999.1.2.3 looks like an IP to a regex, but isn't one.
  * 10.0.0.5 is a real IP, but it's your own internal network, not an
    attacker's, so it's dropped unless you pass --keep-private.
  * invoice.pdf looks like a domain to a regex. It's a file name.

The order things come out in is the order they first appear in the text,
which makes it easy to go back and find them in the original report.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field

from .fang import refang

TYPES = ["ipv4", "domain", "url", "email", "md5", "sha1", "sha256", "cve"]

# ---- the regexes ----

_IPV4 = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.]*\d)")
_URL = re.compile(r"\b(?:https?|ftp)://[^\s\"'<>\]\)}]+", re.IGNORECASE)
_EMAIL = re.compile(r"\b[\w.+-]+@((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24})\b", re.IGNORECASE)
_DOMAIN = re.compile(r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}\b", re.IGNORECASE)
_SHA256 = re.compile(r"\b[a-f0-9]{64}\b", re.IGNORECASE)
_SHA1 = re.compile(r"\b[a-f0-9]{40}\b", re.IGNORECASE)
_MD5 = re.compile(r"\b[a-f0-9]{32}\b", re.IGNORECASE)
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE)

# Things that end like a domain but are almost always a file name in a
# threat report. Yes, .zip and .py are real top level domains now, which is
# annoying. If you need those, pass --keep-files.
FILE_EXTENSIONS = {
    "exe", "dll", "sys", "bat", "cmd", "ps1", "psm1", "vbs", "js", "jse", "hta", "lnk", "msi", "scr",
    "jar", "py", "sh", "elf", "bin", "dat", "tmp", "log", "txt", "md", "ini", "cfg", "conf", "json",
    "xml", "yml", "yaml", "csv", "html", "htm", "php", "asp", "aspx", "jsp", "zip", "rar", "7z", "gz",
    "tar", "iso", "img", "doc", "docx", "docm", "xls", "xlsx", "xlsm", "ppt", "pptx", "pdf", "rtf",
    "png", "jpg", "jpeg", "gif", "svg", "ico", "so", "dylib", "apk", "dmg", "pkg", "deb", "rpm",
}

# Address ranges that belong to *you*, not to an attacker. We list them by
# hand instead of using ipaddress.is_private, because Python also counts the
# documentation ranges (192.0.2.0/24 and friends) as private, and threat
# write ups and training material use those all the time.
_INTERNAL_NETS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8",        # "this network"
    "10.0.0.0/8",       # private
    "100.64.0.0/10",    # carrier grade NAT
    "127.0.0.0/8",      # loopback
    "169.254.0.0/16",   # link local
    "172.16.0.0/12",    # private
    "192.168.0.0/16",   # private
    "224.0.0.0/4",      # multicast
    "255.255.255.255/32",
)]


@dataclass
class Iocs:
    found: dict[str, list[str]] = field(default_factory=lambda: {t: [] for t in TYPES})
    dropped_internal: int = 0
    dropped_allowlisted: int = 0
    dropped_files: int = 0

    def add(self, kind: str, value: str) -> None:
        if value not in self.found[kind]:
            self.found[kind].append(value)

    @property
    def total(self) -> int:
        return sum(len(v) for v in self.found.values())


def is_internal(ip: str) -> bool:
    addr = ipaddress.ip_address(ip)
    return any(addr in net for net in _INTERNAL_NETS)


def _valid_ipv4(text: str) -> bool:
    try:
        ipaddress.IPv4Address(text)
        return True
    except ValueError:
        return False


def _allowlisted(domain: str, allowlist: set[str]) -> bool:
    """True if the domain or any parent of it is in the allowlist."""
    parts = domain.lower().split(".")
    return any(".".join(parts[i:]) in allowlist for i in range(len(parts)))


def _trim_url(url: str) -> str:
    """A URL at the end of a sentence picks up the full stop. Drop it."""
    return url.rstrip(".,;:!?'\"")


def extract(text: str, keep_private: bool = False, allowlist: set[str] | None = None,
            keep_files: bool = False) -> Iocs:
    """Finds every indicator in the text."""
    allowlist = {d.lower().strip(".") for d in (allowlist or set())}
    text = refang(text)
    iocs = Iocs()

    # Hashes go longest first. The word boundaries in the regexes stop a
    # SHA256 from also being counted as an MD5.
    for kind, regex in (("sha256", _SHA256), ("sha1", _SHA1), ("md5", _MD5)):
        for m in regex.finditer(text):
            iocs.add(kind, m.group(0).lower())

    for m in _CVE.finditer(text):
        iocs.add("cve", m.group(0).upper())

    for m in _IPV4.finditer(text):
        ip = m.group(0)
        if not _valid_ipv4(ip):
            continue
        if not keep_private and is_internal(ip):
            iocs.dropped_internal += 1
            continue
        iocs.add("ipv4", ip)

    for m in _URL.finditer(text):
        url = _trim_url(m.group(0))
        host = re.sub(r"^[a-z]+://", "", url, flags=re.IGNORECASE).split("/")[0].split(":")[0]
        if _allowlisted(host, allowlist):
            iocs.dropped_allowlisted += 1
            continue
        iocs.add("url", url)

    for m in _EMAIL.finditer(text):
        if _allowlisted(m.group(1), allowlist):
            iocs.dropped_allowlisted += 1
            continue
        iocs.add("email", m.group(0).lower())

    for m in _DOMAIN.finditer(text):
        domain = m.group(0).lower()
        tld = domain.rsplit(".", 1)[-1]
        if not keep_files and tld in FILE_EXTENSIONS:
            iocs.dropped_files += 1
            continue
        if _allowlisted(domain, allowlist):
            iocs.dropped_allowlisted += 1
            continue
        iocs.add("domain", domain)

    return iocs


def load_allowlist(path: str) -> set[str]:
    """One domain per line. Blank lines and # comments are ignored."""
    out = set()
    with open(path, encoding="utf-8") as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line:
                out.add(line.lower())
    return out
