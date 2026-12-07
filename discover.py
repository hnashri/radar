import sqlite3
import sys
import time
from datetime import datetime

import requests

from radar import (read_groups, read_allowlist, is_official, make_variants, clean,
                   decode_domain, to_latin, find_matches, score_domain, arabic_name,
                   open_database)
from urlscan import read_key, GONE_TITLES, BLOCKED_TITLES

# discover.py: find NEW lookalike domains every day without reading every certificate.
# urlscan.io scans hundreds of thousands of pages a day (from many people and tools).
# We search those scans for each brand name in the last DAYS days. We never visit a site:
# we only read what urlscan already saw (title, status), then our matcher decides.
DAYS = int(sys.argv[1]) if len(sys.argv) > 1 else 1
# Many Saudi phishing pages have NO brand in the domain (mnar1299-hash.github.io),
# but they copy the real page title. So we also search page TITLES for Arabic names.
def read_titles(file_name):
    with open(file_name, encoding="utf-8") as file:
        return [line.strip() for line in file if line.strip() and not line.startswith("#")]


TITLE_NAMES = read_titles("titles.txt")
SEARCH = "https://urlscan.io/api/v1/search/"
PARKED_TITLES = ["parked", "for sale", "domain is available", "buy this domain", "redirecting...",
                 "domain registered at"]


def page_state(title, status):
    title = (title or "").lower()
    if any(words in title for words in BLOCKED_TITLES):
        return "blocked"
    if any(words in title for words in PARKED_TITLES):
        return "parked"
    if any(words in title for words in GONE_TITLES) or str(status) in ["404", "410"]:
        return "dead"
    return "needs_review"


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
official = read_allowlist("allowlist.txt")

key = read_key()
if not key:
    print("STOP: urlscan_key.txt is missing.")
    exit()

connection = open_database()
cursor = connection.cursor()
for column in ["source TEXT", "note TEXT"]:
    try:
        cursor.execute("ALTER TABLE domains ADD COLUMN " + column)
    except sqlite3.OperationalError:
        pass
known = set(row[0] for row in cursor.execute("SELECT domain FROM domains").fetchall())

# The "Extended" group (many new brands) is searched only in the morning and evening runs,
# so we stay inside urlscan's daily search limit.
extended = []
for name, words in read_groups("services.txt").items():
    if name.startswith("Extended"):
        extended = extended + words
search_extended = datetime.now().hour in [9, 21]
search_words = [word for word in keywords if len(word) >= 5 and (search_extended or word not in extended)]
print("Searching urlscan for", len(search_words), "brand names, last", DAYS, "day(s)")
now = datetime.now().strftime("%Y-%m-%d %H:%M")
new_found = {}
for word in search_words:
    query = "page.domain:*" + word + "* AND date:>now-" + str(DAYS) + "d"
    try:
        response = requests.get(SEARCH, params={"q": query, "size": 100},
                                headers={"API-Key": key}, timeout=30)
        results = response.json().get("results", []) if response.status_code == 200 else None
    except (requests.RequestException, ValueError):
        results = None
    if results is None:
        print("  ", word, ": search failed")
        continue
    fresh = 0
    for item in results:
        domain = clean(item.get("page", {}).get("domain", ""))
        if domain == "" or domain in known or domain in new_found or is_official(domain, official):
            continue
        # Google Translate copies of a real site (site-com.translate.goog) are not lookalikes
        if domain.endswith(".gov.sa") or domain.endswith(".translate.goog"):
            continue
        found = find_matches(to_latin(decode_domain(domain)), all_variants, context_only, context_words)
        if not found:
            continue
        state = page_state(item["page"].get("title"), item["page"].get("status"))
        new_found[domain] = (found, state, item["page"].get("title") or "", item["_id"])
        fresh = fresh + 1
    print("  ", word, ":", len(results), "scans,", fresh, "new lookalikes")
    time.sleep(1)

print("Searching page titles for", len(TITLE_NAMES), "Arabic names ...")
title_hits = {}
for name in TITLE_NAMES:
    query = 'page.title:"' + name + '" AND date:>now-' + str(DAYS) + "d"
    try:
        response = requests.get(SEARCH, params={"q": query, "size": 100},
                                headers={"API-Key": key}, timeout=30)
        results = response.json().get("results", []) if response.status_code == 200 else []
    except (requests.RequestException, ValueError):
        results = []
    fresh = 0
    for item in results:
        domain = clean(item.get("page", {}).get("domain", ""))
        if domain == "" or domain in known or domain in new_found or domain in title_hits:
            continue
        if is_official(domain, official) or domain.endswith(".sa"):
            continue
        state = page_state(item["page"].get("title"), item["page"].get("status"))
        title_hits[domain] = (name, state, item["page"].get("title") or "", item["_id"], item["page"].get("url", ""))
        fresh = fresh + 1
    if results:
        print("  ", name, ":", len(results), "scans,", fresh, "new pages")
    time.sleep(1)

for domain, (name, state, title, uuid, url) in title_hits.items():
    cursor.execute(
        "INSERT OR IGNORE INTO domains (domain, first_seen, score, level, entities, status, source, note)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (domain, now, 60, "MEDIUM", name, state, "urlscan_title",
         "urlscan title: '" + title[:60] + "' | url " + url[:120] + " | scan " + uuid),
    )
print("Pages with a Saudi name in the title:", len(title_hits))
for domain, (name, state, title, uuid, url) in title_hits.items():
    print("  ", state.ljust(12), domain, "| '" + title[:50] + "'")
print()

for domain, (found, state, title, uuid) in new_found.items():
    score, level, reasons = score_domain(domain, found)
    names = []
    for match in found:
        if arabic_name(match[0]) not in names:
            names.append(arabic_name(match[0]))
    cursor.execute(
        "INSERT OR IGNORE INTO domains (domain, first_seen, score, level, entities, status, source, note)"
        " VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (domain, now, score, level, " + ".join(names), state, "urlscan_search",
         "urlscan: " + state + ": '" + title[:50] + "' | scan " + uuid),
    )
cursor.execute(
    "INSERT INTO runs (run_at, log, first_index, last_index, checked, suspects, skipped) VALUES (?, ?, ?, ?, ?, ?, ?)",
    (now, "urlscan_search", 0, 0, len(search_words), len(new_found), 0),
)
connection.commit()

print()
counts = {}
for found, state, title, uuid in new_found.values():
    counts[state] = counts.get(state, 0) + 1
print("New lookalike domains:", len(new_found), counts)
for domain, (found, state, title, uuid) in new_found.items():
    if state == "needs_review":
        print("   NEEDS REVIEW:", domain, "| '" + title[:50] + "'")
connection.close()
