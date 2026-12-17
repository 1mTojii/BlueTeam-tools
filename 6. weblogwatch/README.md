# weblogwatch

```
               _     _                             _       _
__      _____| |__ | | ___   __ ___      ____ _| |_ ___| |__
\ \ /\ / / _ \ '_ \| |/ _ \ / _` \ \ /\ / / _` | __/ __| '_ \
 \ V  V /  __/ |_) | | (_) | (_| |\ V  V / (_| | || (__| | | |
  \_/\_/ \___|_.__/|_|\___/ \__, | \_/\_/ \__,_|\__\___|_| |_|
                            |___/
```

You give it an Apache or nginx access log and it tells you who was trying to break in. It looks for SQL injection, XSS, path traversal, command injection, Log4Shell, Shellshock, tools like sqlmap and gobuster, and people guessing random paths. Then it groups it all by IP so you get a short list instead of scrolling through thousands of lines.

BruteSentry already watches login logs, so this is the same idea for the web log. It also pairs nicely with my [RedTeam-tools](https://github.com/1mTojii/RedTeam-tools). lfihunter and vibecheck send exactly the kind of requests this looks for, so I can attack my own lab with one and see if the other notices.

Plain Python, nothing to install.

## How it works

Every line in the log gets turned into a request (IP, path, status code, user agent). If a line is broken it just gets skipped and counted.

The path gets URL decoded twice before checking it, because attackers like to double encode stuff like `%252e%252e%252f` to get past filters that only decode once. Then it runs through about twenty regex rules in `rules.py`.

After that everything is grouped by IP and each IP gets the severity of the worst thing it did. Two things push it higher. If an attack request got a 200 back, that IP goes up a level since that's the line you really want to look at first (it doesn't mean the attack worked, but it's the best lead you've got). And if one IP racks up 20 or more 404s it's flagged for path guessing, even if none of the requests matched a rule.

## What it catches

| Category | Examples | Severity |
|---|---|---|
| `sqli` | `UNION SELECT`, `' OR 1=1`, `SLEEP(5)`, `information_schema` | low to high |
| `xss` | `<script`, `onerror=`, `javascript:` | medium |
| `traversal` | `../../`, `/etc/passwd`, `php://filter` | high |
| `cmdi` | `; cat`, `\| whoami`, `$(id)` | high |
| `exploit` | Log4Shell `${jndi:` in the path or user agent, Shellshock | critical |
| `recon` | looking for `.env`, `.git/`, `wp-config.php.bak`, `phpinfo.php` | low to medium |
| `scanner` | sqlmap, nikto, nmap, gobuster, ffuf, nuclei and similar | medium |
| `bruteforce-paths` | 20+ 404s from one IP (change with `--404-threshold`) | medium |

## Usage

```bash
# make a fake log with normal traffic and 4 attackers hidden in it
python generate_sample_log.py

# run it
python -m weblogwatch.cli --log sample_logs/access.log

# only high and up, top 5
python -m weblogwatch.cli --log /var/log/nginx/access.log --min-severity HIGH --top 5

# export
python -m weblogwatch.cli --log access.log --json out.json --csv out.csv
```

It exits with 1 if it found something and 0 if the log is clean, so you can stick it in a cron job and only get pinged when it matters.

## Sample output

```
Suspicious clients, worst first:

[CRITICAL] 203.0.113.66  5 requests, 10 suspicious, 0 x 404
      categories : scanner, sqli
      got a 2xx back on 1 attack request(s), read these first
      line 155    200  GET /products?id=-1%20UNION%20ALL%20SELECT%20NULL,table_name...
                   SQLi UNION SELECT, SQLi schema snooping, Scanner user agent
      line 152    500  GET /products?id=4'%20AND%20'1'='1
                   SQLi boolean test, Scanner user agent

[MEDIUM  ] 198.51.100.23  26 requests, 28 suspicious, 26 x 404
      categories : bruteforce-paths, recon, scanner
      line 156    404  GET /admin
                   Scanner user agent
      path guessing: 26 requests for pages that don't exist

------------------------------------------------------------
Summary
  lines read      : 238
  lines skipped   : 2
  unique clients  : 9
  flagged clients : 4
    critical : 2
    high     : 0
    medium   : 2
    low      : 0
------------------------------------------------------------
```

All the IPs in the sample log are from the ranges reserved for documentation, so none of them are real people.

Small thing I had to think about: whatever is in a log line was written by whoever sent the request. Someone could put terminal escape codes in their user agent and mess with your screen when you print it. So anything coming from the log gets its control characters replaced with `?` before it's printed (there's a test for that too).

## Files

```
weblogwatch/
├── weblogwatch/
│   ├── parser.py     # log lines to requests
│   ├── rules.py      # the regex rules
│   ├── detector.py   # matching, grouping by IP, scoring
│   ├── reporter.py   # terminal output
│   ├── exporter.py   # JSON and CSV
│   └── cli.py
├── generate_sample_log.py
├── sample_logs/access.log
└── tests/test_detector.py
```

## Tests

```bash
python tests/test_detector.py
```

18 tests. Each rule gets fed a log line I wrote by hand, and the sample log has 4 known attackers that it has to find.

## Limits

It's regex, so it catches the loud obvious stuff and not someone who's actually careful. It also can't see POST bodies because those aren't in access logs. If it comes back clean that means nothing obvious happened, not that nothing happened. I use it to know where to start looking.

Built with AI help, but I went through it, understand how it works and tested it myself.

## Stuff I might add

A `--follow` mode like BruteSentry has, loading extra rules from a file, spotting bursts of requests from one IP, and reading the rotated `.gz` logs directly.

## License

MIT
