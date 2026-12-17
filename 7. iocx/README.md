# iocx

```
 _
(_) ___   _____  __
| |/ _ \ / __\ \/ /
| | (_) | (__ >  <
|_|\___/ \___/_/\_\
```

Paste in a threat report, an alert email, a sandbox report or some logs and it pulls out all the IOCs: IPs, domains, URLs, emails, MD5/SHA1/SHA256 hashes and CVE numbers. Duplicates get removed and everything comes out defanged so you can drop it in a ticket or a chat without someone accidentally clicking a malware link.

A lot of blue team work is reading someone else's report and copying indicators into your own tools. Doing that by hand is slow and it's easy to mess up. You miss one, or you paste `hxxp://` into a blocklist where it blocks nothing, or you block your own DNS server because the report mentioned it. I wanted something that just does it properly.

Plain Python, nothing to install.

## How it works

Reports usually write indicators broken on purpose, like `evil[.]example` or `hxxps://`. So first iocx puts them back to normal so the regexes can find them. It knows `[.]`, `(.)`, `{.}`, `[dot]`, `[:]`, `[@]`, `[at]`, `hxxp` and `fxp`.

Then it runs one regex per type, and since regexes grab way too much on their own, each match gets checked again:

1. `999.1.2.3` isn't a real IP so it gets thrown out.
2. Internal IPs like `10.x`, `172.16.x`, `192.168.x`, loopback and multicast get dropped, because those are yours and blocking them only hurts you. Use `--keep-private` if you want them.
3. `invoice.pdf` and `loader.exe` look like domains to a regex. Anything ending in a normal file extension is treated as a file name instead (`--keep-files` to keep them).
4. Anything on your allowlist gets dropped, subdomains included, so `microsoft.com` doesn't end up on a blocklist.

Everything it prints or exports is defanged again at the end.

## Usage

```bash
# try the sample report
python -m iocx.cli samples/threat_report.txt

# skip the domains you trust
python -m iocx.cli samples/threat_report.txt --allowlist samples/allowlist.txt

# a bunch of files, only some types
python -m iocx.cli reports/*.txt --only ipv4,domain,sha256

# pipe something in
cat suspicious.eml | python -m iocx.cli -

# export
python -m iocx.cli report.txt --json iocs.json --csv iocs.csv

# one plain text file per type with the real values, for a firewall or EDR import
python -m iocx.cli report.txt --blocklists out/
```

## Sample output

```
IPv4 addresses (3)
  198[.]51[.]100[.]77
  203[.]0[.]113[.]45
  192[.]0[.]2[.]200

Domains (3)
  invoice-portal[.]example
  cdn-sync[.]example
  update-check[.]example

URLs (2)
  hxxps://cdn-sync[.]example/gate[.]php?id=7
  hxxp://198[.]51[.]100[.]77:8080/stage2[.]bin

SHA256 hashes (2)
  d2236e9a9a0e776a399f41541c7ad738a40725858c6b682fff7cd5bfdc95e84d
  973693f8effa6f2a149720848068e9042cfaac3f7a80c43e570a0f3f327d834f

CVEs (2)
  CVE-2024-3400
  CVE-2021-44228

------------------------------------------------------------
Summary
  dropped internal IPs   : 3
  dropped file names     : 6
  dropped by allowlist   : 4
  output                 : defanged (safe to paste)
------------------------------------------------------------
```

The terminal, JSON and CSV output are defanged unless you pass `--no-defang`. The only thing that writes real values is `--blocklists`, because a defanged blocklist wouldn't block anything. Those are just plain lists though, not links.

The sample report is completely made up. The IPs are from the documentation ranges, the domains end in `.example` which can never be registered, and the hashes are just hashes of the word "iocx-demo".

## Files

```
iocx/
├── iocx/
│   ├── fang.py        # refang and defang
│   ├── extractor.py   # regexes and the cleanup
│   ├── reporter.py    # terminal output
│   ├── exporter.py    # JSON, CSV and blocklists
│   └── cli.py
├── samples/
│   ├── threat_report.txt
│   └── allowlist.txt
└── tests/test_extractor.py
```

## Tests

```bash
python tests/test_extractor.py
```

16 tests. Every cleanup rule has a test for what it should keep and what it should throw away, and the sample report has a known answer the tests check against.

## Limits

Only IPv4 for now. A version number that happens to look like an IP (`1.2.3.4`) will get picked up, so still look at what comes out. And yes `.zip`, `.py` and `.md` are real TLDs now, but in a threat report they're basically always file names so that's how they're treated.

Built with AI help, but I went through it, understand how it works and tested it myself.

## Stuff I might add

IPv6 and Bitcoin addresses, reading PDFs and `.eml` files directly, an optional reputation lookup with your own API key, and STIX or MISP output.

## License

MIT
