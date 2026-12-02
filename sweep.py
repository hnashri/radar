import re
import sqlite3
import time
from datetime import datetime
from urllib.parse import urlparse

import requests

from radar import (read_groups, read_allowlist, is_official, make_variants, clean,
                   decode_domain, to_latin, find_matches, score_domain, arabic_name,
                   open_database)

# Public phishing feeds. These catch what certificates miss:
# free hosting subdomains, dynamic DNS, and hacked sites with the brand in the path.
FEEDS = {
    "phishunt": "https://phishunt.io/feed.json",
    "phishing_database": "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt",
    "phishstats": "https://api.phishstats.info/api/phishing?_sort=-date&_size=100",
}
MIN_LENGTH = 5


def download(name, url):
    print("   downloading", name, "...")
    started = time.time()
    try:
        response = requests.get(url, timeout=(15, 60))
    except requests.RequestException as error:
        print("  ", name, ": FAILED -", type(error).__name__)
        return None
    if response.status_code != 200:
        print("  ", name, ": FAILED - answered", response.status_code)
        return None
    print("   got", name, "in", round(time.time() - started), "seconds")
    return response


def read_feed(name, response):
    urls = []
    if name == "phishunt":
        for item in response.json():
            urls.append(item["url"])
    elif name == "phishstats":
        for item in response.json():
            urls.append(item["url"])
    else:
        for line in response.text.splitlines():
            line = line.strip()
            if line != "" and not line.startswith("#"):
                urls.append("http://" + line)
    return urls


def words_in_path(url, keywords):
    path = urlparse(url).path.lower()
    found = []
    for word in keywords:
        if len(word) >= MIN_LENGTH and word in path:
            found.append((word, "exact", word))
    return found


keywords = []
for words in read_groups("services.txt").values():
    keywords = keywords + words

context_only = []
context_words = []
for name, words in read_groups("services_review.txt").items():
    if name.startswith("Short"):
        keywords = keywords + words
    elif name.startswith("Context only"):
        context_only = context_only + words
    elif name.startswith("Context words"):
        context_words = context_words + words

all_variants = {}
for word in keywords:
    all_variants[word] = make_variants(word)

# A quick first filter: one regular expression with every variant and context word.
# Big feeds have hundreds of thousands of domains, so we only run the full check
# on domains that contain at least one of these pieces.
pieces = set(context_only)
for word in all_variants:
    for variant in all_variants[word]:
        pieces.add(variant)
quick_filter = re.compile("|".join(re.escape(piece) for piece in sorted(pieces, key=len, reverse=True)))
official = read_allowlist("allowlist.txt")

print("Checking public phishing feeds for", len(keywords), "keywords")
print()

suspects = {}
sources = {}
links = {}
failed = []
for name, url in FEEDS.items():
    response = download(name, url)
    if response is None:
        failed.append(name)
        continue
    urls = read_feed(name, response)
    hits = 0
    for link in urls:
        host = urlparse(link).hostname
        if host is None:
            continue
        domain = clean(host)
        if domain in suspects or is_official(domain, official):
            continue
        latin = to_latin(decode_domain(domain))
        found = []
        if quick_filter.search(latin):
            found = find_matches(latin, all_variants, context_only, context_words)
        if not found:
            found = words_in_path(link, keywords)
        if found:
            suspects[domain] = found
            sources[domain] = name
            links[domain] = link
            hits = hits + 1
    print("  ", name, ":", len(urls), "links,", hits, "about our keywords")

connection = open_database()
cursor = connection.cursor()
for column in ["source TEXT", "note TEXT"]:
    try:
        cursor.execute("ALTER TABLE domains ADD COLUMN " + column)
    except sqlite3.OperationalError:
        pass

now = datetime.now().strftime("%Y-%m-%d %H:%M")
new_in_db = 0
for domain in suspects:
    score, level, reasons = score_domain(domain, suspects[domain])
    names = []
    for match in suspects[domain]:
        if arabic_name(match[0]) not in names:
            names.append(arabic_name(match[0]))
    cursor.execute(
        "INSERT OR IGNORE INTO domains (domain, first_seen, score, level, entities, source, note) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (domain, now, score, level, " + ".join(names), sources[domain], "feed link: " + links[domain]),
    )
    if cursor.rowcount == 1:
        new_in_db = new_in_db + 1
        print("   NEW", level, "(" + str(score) + ")", domain, "| from", sources[domain])

cursor.execute(
    "INSERT INTO runs (run_at, log, first_index, last_index, checked, suspects, skipped) VALUES (?, ?, ?, ?, ?, ?, ?)",
    (now, "feeds", 0, 0, len(FEEDS) - len(failed), len(suspects), len(failed)),
)
connection.commit()
total = cursor.execute("SELECT COUNT(*) FROM domains").fetchone()[0]
connection.close()

print()
print("About our keywords:", len(suspects), "| New:", new_in_db, "| Total in database:", total)
if failed:
    print("These feeds failed this time:", ", ".join(failed))
