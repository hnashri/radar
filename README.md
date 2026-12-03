# Radar | رادار

Radar watches public **Certificate Transparency** logs for newly issued certificates whose domain names look like Saudi government services, banks, couriers and other well-known brands, the kind of names used in phishing sites and SMS scams.

رادار يراقب سجلات الشهادات العامة (Certificate Transparency) ويبحث عن الدومينات الجديدة اللي أسماؤها تشبه الجهات والخدمات السعودية، مثل الخدمات الحكومية والبنوك وشركات الشحن، لأن هذي الأسماء تُستخدم كثير في مواقع التصيد ورسائل الاحتيال.

## What it does

- Reads the newest certificates from public CT logs and checks that the log is fresh before trusting it.
- Matches domain names against a keyword list, including Arabizi spellings, typos, similar names and lookalike letters from other alphabets (punycode).
- Gives each suspicious domain a score (LOW / MEDIUM / HIGH) and explains why.
- Ignores official domains listed in `allowlist.txt`.
- Saves suspicious domains and every run in SQLite, and continues from where the last run stopped.
- Writes an Arabic report (`report.md`).

## Run it

```
pip install requests cryptography
python radar.py
python sweep.py
python review.py
```

## Files

| File | Purpose |
|------|---------|
| `radar.py` | The tool |
| `services.txt` | Keywords to watch, grouped by category |
| `services_review.txt` | Short words, context-only words and context words |
| `allowlist.txt` | Official domains to ignore |
| `sweep.py` | Checks public phishing feeds (phishunt, Phishing.Database, PhishStats) for the same keywords. These catch what certificates miss: free hosting subdomains, dynamic DNS and hacked sites |
| `common_words.txt` | Real words and names that look like our keywords (mobilya, bashir). Radar removes them before matching |
| `measure.py` | Measures precision and recall against a private hand-labeled file |
| `holdout.py` | Builds a fresh test set from a different feed, to check Radar on domains it was never tuned on |
| `discover.py` | Daily discovery: searches the last day of urlscan.io scans for each brand name and runs the matcher. Never visits a site |
| `titles.txt` | Arabic phrases from Saudi entities' page titles. `discover.py` also searches page titles, because many phishing pages have no brand in the domain |
| `checkurl.py` | Asks urlscan.io for one private scan of a link and prints what it saw |
| `review.py` | Re-checks old alerts with the current matcher, checks DNS, spots free hosts that answer for any name (wildcard DNS), and reads existing urlscan.io scans |
| `urlscan.py` | Searches existing urlscan.io scans; new scans are always private |
| `step1.py` … `step13.py` | The learning steps that built Radar, one idea at a time |

## Important

- **A Radar result is a lead, not a verdict.** A matching name does not mean a site is malicious. Every result needs careful, passive verification before any report.
- Radar only reads public CT logs. It never visits, logs into or interacts with the domains it flags.
- This repository does not publish real flagged domains.
- Confirmed phishing targeting Saudi entities should be reported through official channels, such as the National Cybersecurity Authority.

## Status

Work in progress, built step by step by Hind Nashri.
