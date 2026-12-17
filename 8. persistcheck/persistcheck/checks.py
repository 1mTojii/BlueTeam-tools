"""
The checks. One function per persistence spot.

Every check takes a root folder and reads files under it. Normally the root is
"/", the machine you're on. Point it at a mounted disk image or a copied
filesystem instead and you can audit a box you pulled offline, which is how
real incident response often works (and how the tests work, against a fake
filesystem built in a temp folder).

Two rules every check follows:

  * It only reads. Nothing here writes, deletes, kills or changes anything.
  * It never follows a symlink out of the root. A copied disk can contain a
    link like etc/cron.d/x -> /etc/shadow, and following that would read the
    analyst's own machine instead of the evidence.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

from .patterns import Severity, match


@dataclass
class Finding:
    check: str
    severity: Severity
    path: str          # shown as it would be on the audited system, e.g. /etc/crontab
    line_no: int | None
    evidence: str
    why: str


@dataclass
class Audit:
    root: Path
    findings: list[Finding] = field(default_factory=list)
    files_read: int = 0
    unreadable: list[str] = field(default_factory=list)


# ---------- helpers ----------

def _shown(root: Path, path: Path) -> str:
    """Turns <root>/etc/crontab into /etc/crontab for display."""
    try:
        return "/" + str(path.relative_to(root)).replace(os.sep, "/")
    except ValueError:
        return str(path)


def _inside(root: Path, path: Path) -> bool:
    """True if the real location of path is still inside root."""
    try:
        Path(os.path.realpath(path)).relative_to(os.path.realpath(root))
        return True
    except ValueError:
        return False


def _read_lines(audit: Audit, path: Path) -> list[str] | None:
    """Reads a file safely. Returns None if it's missing, unreadable or escapes the root."""
    if not path.is_file() or not _inside(audit.root, path):
        return None
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except (PermissionError, OSError):
        audit.unreadable.append(_shown(audit.root, path))
        return None
    audit.files_read += 1
    return lines


def _files_in(folder: Path, suffixes: tuple[str, ...] | None = None, recursive: bool = False) -> list[Path]:
    if not folder.is_dir():
        return []
    try:
        items = folder.rglob("*") if recursive else folder.iterdir()
        out = [p for p in items if p.is_file() and (not suffixes or p.suffix in suffixes)]
    except PermissionError:
        return []
    return sorted(out)


def _scan_lines(audit: Audit, check: str, path: Path, show_all: bool,
                only_prefixes: tuple[str, ...] | None = None) -> None:
    """
    The shared engine for anything made of commands: runs every real line
    (not blank, not a comment) through the suspicious patterns.
    only_prefixes limits it to lines that start a certain way, like ExecStart=
    in a systemd unit.
    """
    lines = _read_lines(audit, path)
    if lines is None:
        return
    for i, line in enumerate(lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if only_prefixes and not stripped.startswith(only_prefixes):
            continue
        hits = match(stripped)
        if hits:
            worst = hits[0]
            names = ", ".join(h.name for h in hits)
            audit.findings.append(Finding(check, worst.severity, _shown(audit.root, path), i,
                                          stripped, f"{names}. {worst.why}"))
        elif show_all:
            audit.findings.append(Finding(check, Severity.INFO, _shown(audit.root, path), i,
                                          stripped, "Listed because of --all, nothing suspicious matched."))


def _homes(root: Path) -> list[Path]:
    """Every home folder worth checking: /root, everything in /home, and any home in /etc/passwd."""
    homes = {root / "root"}
    if (root / "home").is_dir():
        homes.update(p for p in (root / "home").iterdir() if p.is_dir())
    passwd = root / "etc" / "passwd"
    if passwd.is_file() and _inside(root, passwd):
        for line in passwd.read_text(encoding="utf-8", errors="replace").splitlines():
            parts = line.split(":")
            if len(parts) >= 6 and parts[5].startswith("/home/"):
                homes.add(root / parts[5].lstrip("/"))
    return sorted(h for h in homes if h.is_dir())


# ---------- the checks ----------

def check_cron(audit: Audit, show_all: bool = False) -> None:
    """System crontab, cron.d, the hourly/daily/weekly/monthly folders and every user crontab."""
    r = audit.root
    files = [r / "etc" / "crontab"]
    files += _files_in(r / "etc" / "cron.d")
    for period in ("hourly", "daily", "weekly", "monthly"):
        files += _files_in(r / "etc" / f"cron.{period}")
    files += _files_in(r / "var" / "spool" / "cron" / "crontabs")   # Debian, Ubuntu, Kali
    files += _files_in(r / "var" / "spool" / "cron")                # RHEL, Fedora
    for f in files:
        _scan_lines(audit, "cron", f, show_all)


def check_systemd(audit: Audit, show_all: bool = False) -> None:
    """
    Units an admin (or an attacker) added. Vendor units in /usr/lib and /lib
    are left out on purpose, there are hundreds of them and malware rarely
    bothers to hide there. User units in ~/.config/systemd/user run without
    root and are a favourite for that reason.
    """
    r = audit.root
    folders = [r / "etc" / "systemd" / "system"]
    folders += [h / ".config" / "systemd" / "user" for h in _homes(r)]
    for folder in folders:
        for f in _files_in(folder, (".service", ".timer"), recursive=True):
            _scan_lines(audit, "systemd", f, show_all,
                        only_prefixes=("ExecStart", "ExecStartPre", "ExecStartPost", "ExecStop", "ExecReload"))


def check_shell_init(audit: Audit, show_all: bool = False) -> None:
    """Files that run every time someone opens a shell or logs in."""
    r = audit.root
    files = [r / "etc" / "profile", r / "etc" / "bash.bashrc", r / "etc" / "bashrc",
             r / "etc" / "zsh" / "zshrc", r / "etc" / "environment"]
    files += _files_in(r / "etc" / "profile.d")
    for h in _homes(r):
        for name in (".bashrc", ".bash_profile", ".bash_login", ".profile", ".zshrc", ".bash_logout"):
            files.append(h / name)
    for f in files:
        # Normal rc files are long. Listing every line with --all would bury
        # everything else, so shell init only ever reports matches.
        _scan_lines(audit, "shell-init", f, show_all=False)


def check_rc_local(audit: Audit, show_all: bool = False) -> None:
    """The old school "run this at boot" file. Still works on most distros if it's executable."""
    _scan_lines(audit, "rc.local", audit.root / "etc" / "rc.local", show_all)


def check_ld_preload(audit: Audit, show_all: bool = False) -> None:
    """
    /etc/ld.so.preload makes every single program load a library first. It's
    empty or missing on nearly every normal system, so any content at all is
    a big deal. This is how userland rootkits hide files and processes.
    """
    path = audit.root / "etc" / "ld.so.preload"
    lines = _read_lines(audit, path)
    if not lines:
        return
    for i, line in enumerate(lines, start=1):
        if line.strip() and not line.strip().startswith("#"):
            audit.findings.append(Finding("ld.so.preload", Severity.HIGH, _shown(audit.root, path), i, line.strip(),
                                          "A library is forced into every process on the system. Normal machines leave this empty."))


def check_accounts(audit: Audit, show_all: bool = False) -> None:
    """Extra accounts with UID 0 (root powers under another name) and accounts with no password at all."""
    path = audit.root / "etc" / "passwd"
    lines = _read_lines(audit, path)
    if lines is None:
        return
    for i, line in enumerate(lines, start=1):
        parts = line.split(":")
        if len(parts) < 7:
            continue
        user, pw, uid = parts[0], parts[1], parts[2]
        if uid == "0" and user != "root":
            audit.findings.append(Finding("accounts", Severity.HIGH, "/etc/passwd", i, f"{user} uid=0",
                                          "A second account with UID 0 is root under another name. A classic backdoor."))
        if pw == "":
            audit.findings.append(Finding("accounts", Severity.HIGH, "/etc/passwd", i, f"{user} has an empty password field",
                                          "This account can log in with no password at all."))


def _key_summary(line: str) -> str:
    """
    Never print a whole public key. It's not a secret, but it's long and noisy.
    Show the options, the type, the last 8 characters and the comment.
    """
    parts = line.split()
    for idx, part in enumerate(parts):
        if part.startswith(("ssh-", "ecdsa-", "sk-")) and idx + 1 < len(parts):
            options = " ".join(parts[:idx])
            key = parts[idx + 1]
            comment = " ".join(parts[idx + 2:])
            pre = f"{options} " if options else ""
            return f"{pre}{part} ...{key[-8:]} {comment}".strip()
    return line[:60]


def check_ssh_keys(audit: Audit, show_all: bool = False) -> None:
    """
    authorized_keys is the quietest backdoor there is: drop one line in and you
    can log in forever, no password, no exploit. We can't know which keys you
    meant to add, so we list them and flag the patterns worth a second look.
    """
    for home in _homes(audit.root):
        is_root = home.name == "root" and home.parent == audit.root
        for name in ("authorized_keys", "authorized_keys2"):
            path = home / ".ssh" / name
            lines = _read_lines(audit, path)
            if lines is None:
                continue
            for i, line in enumerate(lines, start=1):
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                summary = _key_summary(s)
                if "command=" in s:
                    sev, why = Severity.MEDIUM, "Key with a forced command. Can be legit (backups, git) or a hidden backdoor. Check what it runs."
                elif name == "authorized_keys2":
                    sev, why = Severity.MEDIUM, "authorized_keys2 is a legacy file most people forget exists, which is why attackers like it."
                elif is_root:
                    sev, why = Severity.LOW, "Someone can log in straight as root with this key. Make sure you know whose it is."
                elif show_all:
                    sev, why = Severity.INFO, "Listed because of --all."
                else:
                    continue
                audit.findings.append(Finding("ssh-keys", sev, _shown(audit.root, path), i, summary, why))


def check_sudoers(audit: Audit, show_all: bool = False) -> None:
    """Passwordless sudo to everything, for anyone who isn't root. Usually needs root to read."""
    r = audit.root
    files = [r / "etc" / "sudoers"] + _files_in(r / "etc" / "sudoers.d")
    for path in files:
        lines = _read_lines(audit, path)
        if lines is None:
            continue
        for i, line in enumerate(lines, start=1):
            s = line.strip()
            if not s or s.startswith("#") or s.startswith("Defaults"):
                continue
            if "NOPASSWD" in s and s.rstrip().endswith("ALL") and not s.startswith("root"):
                audit.findings.append(Finding("sudoers", Severity.MEDIUM, _shown(r, path), i, s,
                                              "Full root with no password. Sometimes set on purpose, often left behind by an attacker or a lazy setup script."))


CHECKS = {
    "cron": check_cron,
    "systemd": check_systemd,
    "shell-init": check_shell_init,
    "rc.local": check_rc_local,
    "ld.so.preload": check_ld_preload,
    "accounts": check_accounts,
    "ssh-keys": check_ssh_keys,
    "sudoers": check_sudoers,
}


def run_audit(root: str = "/", only: list[str] | None = None, show_all: bool = False) -> Audit:
    audit = Audit(root=Path(root))
    for name, fn in CHECKS.items():
        if only and name not in only:
            continue
        fn(audit, show_all)
    audit.findings.sort(key=lambda f: f.severity.value, reverse=True)
    return audit
