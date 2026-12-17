"""
Tests for iocx.

Each test feeds a small piece of text through the extractor and checks that
the right indicators come out, and just as important, that the wrong ones
don't. The last tests run the CLI against the sample report.

Run with:
    python tests/test_extractor.py
"""

import io
import json
import sys
import tempfile
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from iocx import cli
from iocx.extractor import extract
from iocx.fang import defang, refang

SAMPLES = Path(__file__).parent.parent / "samples"


# ---------- fanging ----------

def test_refang_handles_common_styles():
    assert refang("evil[.]example") == "evil.example"
    assert refang("evil(.)example") == "evil.example"
    assert refang("evil[dot]example") == "evil.example"
    assert refang("hxxps://evil[.]example/a") == "https://evil.example/a"
    assert refang("bob[@]evil[.]example") == "bob@evil.example"


def test_defang_makes_links_unclickable():
    assert defang("https://evil.example/a") == "hxxps://evil[.]example/a"
    assert defang("203.0.113.5") == "203[.]0[.]113[.]5"


def test_defang_leaves_hashes_alone():
    h = "9ee9e63896c64551a155d43757ac65ee"
    assert defang(h) == h


# ---------- IPs ----------

def test_finds_ip_and_rejects_impossible_ones():
    found = extract("beacon to 203.0.113.45, not 999.1.2.3").found["ipv4"]
    assert found == ["203.0.113.45"]


def test_internal_ips_dropped_by_default():
    iocs = extract("10.0.0.5 192.168.1.1 172.16.4.4 127.0.0.1 203.0.113.9")
    assert iocs.found["ipv4"] == ["203.0.113.9"]
    assert iocs.dropped_internal == 4


def test_keep_private_keeps_them():
    iocs = extract("10.0.0.5", keep_private=True)
    assert iocs.found["ipv4"] == ["10.0.0.5"]


def test_documentation_ranges_are_kept():
    # Python calls these private, but threat reports use them all the time.
    iocs = extract("192.0.2.1 198.51.100.2 203.0.113.3")
    assert len(iocs.found["ipv4"]) == 3


# ---------- domains, URLs, emails ----------

def test_file_names_are_not_domains():
    iocs = extract("opened invoice.pdf and ran loader.exe from update-check.example")
    assert iocs.found["domain"] == ["update-check.example"]
    assert iocs.dropped_files == 2


def test_url_drops_trailing_full_stop():
    iocs = extract("It called https://cdn-sync.example/gate.php?id=7.")
    assert iocs.found["url"] == ["https://cdn-sync.example/gate.php?id=7"]


def test_allowlist_covers_subdomains():
    iocs = extract("www.microsoft.com and evil.example", allowlist={"microsoft.com"})
    assert iocs.found["domain"] == ["evil.example"]


def test_email_found():
    iocs = extract("from billing[@]invoice-portal[.]example")
    assert iocs.found["email"] == ["billing@invoice-portal.example"]


def test_duplicates_are_removed():
    iocs = extract("evil.example evil.example EVIL.example")
    assert iocs.found["domain"] == ["evil.example"]


# ---------- hashes and CVEs ----------

def test_hash_lengths_dont_overlap():
    sha256 = "a" * 64
    md5 = "b" * 32
    iocs = extract(f"{sha256} {md5}")
    assert iocs.found["sha256"] == [sha256]
    assert iocs.found["md5"] == [md5]
    assert iocs.found["sha1"] == []


def test_cve_normalized_to_upper_case():
    iocs = extract("patched cve-2021-44228 and CVE-2024-3400")
    assert iocs.found["cve"] == ["CVE-2021-44228", "CVE-2024-3400"]


# ---------- the sample report through the CLI ----------

def _run_cli(*argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = cli.run(list(argv))
    return code, buf.getvalue()


def test_sample_report_end_to_end():
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "iocs.json"
        code, text = _run_cli(str(SAMPLES / "threat_report.txt"), "--quiet",
                              "--allowlist", str(SAMPLES / "allowlist.txt"), "--json", str(out))
        assert code == 0
        data = json.loads(out.read_text())

    # Exported values are defanged by default
    assert data["defanged"] is True
    assert "198[.]51[.]100[.]77" in data["ipv4"]
    # Our own internal IPs never show up
    assert not any("10[.]20" in ip or "192[.]168" in ip for ip in data["ipv4"])
    # Allowlisted Microsoft and our SOC domain are gone
    assert not any("microsoft" in d for d in data["domain"])
    assert not any("defender" in e for e in data["email"])
    assert len(data["sha256"]) == 2
    assert data["cve"] == ["CVE-2024-3400", "CVE-2021-44228"]
    # Nothing clickable was printed
    assert "https://" not in text


def test_blocklists_are_live_values():
    with tempfile.TemporaryDirectory() as tmp:
        _run_cli(str(SAMPLES / "threat_report.txt"), "--quiet", "--blocklists", tmp)
        domains = (Path(tmp) / "domain.txt").read_text().split()
    assert "cdn-sync.example" in domains


if __name__ == "__main__":
    tests = [v for k, v in list(globals().items()) if k.startswith("test_") and callable(v)]
    for t in tests:
        t()
    print(f"All {len(tests)} tests passed.")
