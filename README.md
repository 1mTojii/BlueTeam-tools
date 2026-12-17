<p align="center">
  <img src="assets/banner.svg" width="100%" alt="BlueTeam-tools, log analysis, malware triage, header audits" />
</p>

<p align="center">
  <a href="https://github.com/1mTojii/BlueTeam-tools/actions/workflows/tests.yml"><img src="https://github.com/1mTojii/BlueTeam-tools/actions/workflows/tests.yml/badge.svg" alt="Tests" /></a>
  <img src="https://img.shields.io/badge/Python-0a0a12?style=for-the-badge&logo=python&logoColor=00f0ff" alt="Python" />
  <img src="https://img.shields.io/badge/C-0a0a12?style=for-the-badge&logo=c&logoColor=ff2e88" alt="C" />
  <img src="https://img.shields.io/badge/Java-0a0a12?style=for-the-badge&logo=openjdk&logoColor=00f0ff" alt="Java" />
</p>

My defensive toolkit. I build these to understand how attacks get spotted: what a brute force attack looks like in a log, what gives a malicious script away, what a badly configured website leaks, and where an attacker hides once they're in.

## `> ls ./tools`

| # | Tool | What it does | Language | Tests |
|---|---|---|---|---|
| 1 | [BruteSentry](1.%20brutesentry) | Reads an auth log, flags IPs that hammer logins inside a sliding time window, scores severity, exports to JSON/CSV and can fire a webhook. No external dependencies. | Python | yes |
| 2 | [PortScanner (trashnmap)](2.%20PortScanner%20-%20trashnmap) | A very basic TCP connect scanner. Use Nmap for real work. This one is for learning how scanning works. | Java | no |
| 3 | [SusStringFinder](3.%20TojiisFinder/SusStringFinder/complete) | Scans files and folders for strings common in malware and obfuscated scripts. A triage tool, not a verdict. | C | sample files |
| 4 | [Tojii's RuleBook](4.%20Tojiis%20RuleBook) | My vulnerability rulebook from CTFs and pentesting: SQLi, XSS, LFI, IDOR, weak auth, misconfiguration and more, each with a severity rating. | Markdown | n/a |
| 5 | [headercheck](5.%20headercheck) | Checks a site's HTTP security headers, banners that leak versions, and a short list of commonly exposed paths. | Python | yes |
| 6 | [weblogwatch](6.%20weblogwatch) | Reads an Apache or nginx access log and points out who was attacking it: SQLi, XSS, traversal, Log4Shell, scanners and path guessing, grouped by IP, worst first. | Python | yes |
| 7 | [iocx](7.%20iocx) | Pulls IPs, domains, URLs, emails, hashes and CVEs out of a threat report. Refangs, cleans, drops your own internal IPs and hands them back defanged. | Python | yes |
| 8 | [persistcheck](8.%20persistcheck) | Read only audit of where Linux malware hides to survive a reboot: cron, systemd, shell startup files, ld.so.preload, extra root accounts, SSH keys and sudo rules. | Python | yes |

Each tool has its own README with setup, usage and sample output.

## `> run --quick`

```bash
cd "1. brutesentry"
python generate_sample_log.py                      # sample log with 2 injected attacks
python -m brutesentry.cli --log sample_logs/auth.log
```

```bash
cd "5. headercheck"
python -m headercheck.cli --url https://example.com
```

```bash
cd "3. TojiisFinder/SusStringFinder/complete"
make && ./SusStringFinder -r ./samples
```

```bash
cd "6. weblogwatch"
python generate_sample_log.py                      # fake web traffic with 4 attackers in it
python -m weblogwatch.cli --log sample_logs/access.log
```

```bash
cd "7. iocx"
python -m iocx.cli samples/threat_report.txt --allowlist samples/allowlist.txt
```

```bash
cd "8. persistcheck"
python3 make_demo_root.py                          # fake infected Linux filesystem, only text files
python3 -m persistcheck.cli --root demo_root
```

## `> cat findings.log`

What building and testing these turned up:

- **BruteSentry hid its lowest alerts.** The lowest severity label didn't match what the summary counted, so low severity alerts silently vanished from it. The label now reads `LOW`, and a test checks it.
- **Two tools crashed on Windows when their output was piped or saved to a file.** They printed an arrow and a tick that the default Windows encoding can't write. They now fall back to `->` and `+` there, with tests for both.
- **SusStringFinder is written to be memory safe.** It checks bounds carefully, and its debug build (`make debug`) runs under AddressSanitizer to catch memory bugs.

## `> cat limits.txt`

So far, every tool here has only been tested against its own sample data. The next step is my [home lab](https://github.com/1mTojii/Tojii-s-Lab), where I'll run real attacks against my own machines and see what these tools actually catch.

## `> test`

Tests run automatically on every push with GitHub Actions. To run them yourself:

```bash
cd "1. brutesentry" && python tests/test_detector.py && python tests/test_reporter.py
cd "5. headercheck" && python tests/test_checker.py && python tests/test_reporter.py
cd "6. weblogwatch" && python tests/test_detector.py
cd "7. iocx" && python tests/test_extractor.py
cd "8. persistcheck" && python tests/test_checks.py
```

---

<sub><code>// part of <a href="https://github.com/1mTojii">1mTojii</a>'s lab. see also <a href="https://github.com/1mTojii/RedTeam-tools">RedTeam-tools</a>.</code></sub>
