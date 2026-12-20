# campaigns.py: finds phishing CAMPAIGNS. Many fake sites are built with the same
# phishing kit: the same images, scripts and styles. If two domains load the same
# files (same SHA-256 hash), the same person or kit is likely behind both.
#
# We only read urlscan's saved copies of pages we already scanned. We never open a site.
#
# Usage: python3 campaigns.py      -> group domains into campaigns, save and print them

import json
import os
import re
import sqlite3
import time
from datetime import datetime

import requests

from urlscan import read_key, GONE_TITLES, BLOCKED_TITLES

# Only these statuses can be part of a campaign (parked and unrelated sites are left out).
STATUSES = ("phishing", "reported", "blocked", "phishing_suspected", "watch",
            "needs_review", "unknown", "dead")
# Two domains are in the same campaign when they share at least this share of their files.
MIN_SHARED = 0.3
# Files that appear on very many pages (jQuery, Bootstrap, a host's logo) say nothing
# about a kit. Files seen on more than this share of all pages are ignored.
COMMON_SHARE = 0.4
CACHE = os.path.join("logs", "scan_cache")
# Pages made by the HOST, not by the attacker: "blog not found", a host's sandbox notice,
# a phishing warning. They look the same on every site of that host, so they are not a kit.
HOST_PAGES = GONE_TITLES + BLOCKED_TITLES + ["blog not found", "website not found",
                                            "sandbox environment notice", "domain default page",
                                            "just a moment", "nur einen moment", "un instant"]
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def open_database():
    connection = sqlite3.connect("radar.db")
    connection.execute("""
        CREATE TABLE IF NOT EXISTS campaigns (
            campaign   INTEGER NOT NULL,
            domain     TEXT PRIMARY KEY,
            reason     TEXT,
            updated_at TEXT
        )""")
    connection.commit()
    return connection


def read_scan(uuid):
    # Each saved scan result is kept in logs/scan_cache, so we ask urlscan only once.
    os.makedirs(CACHE, exist_ok=True)
    path = os.path.join(CACHE, uuid + ".json")
    if os.path.exists(path):
        with open(path, encoding="utf-8") as file:
            return json.load(file)
    try:
        response = requests.get("https://urlscan.io/api/v1/result/" + uuid + "/",
                                headers={"API-Key": read_key()}, timeout=30)
    except requests.RequestException:
        return None
    time.sleep(0.5)
    if response.status_code != 200:
        return None
    result = response.json()
    with open(path, "w", encoding="utf-8") as file:
        json.dump(result, file)
    return result


def fingerprint(result):
    # The SHA-256 hashes of every file the page loaded, plus its title and network.
    lists = result.get("lists", {})
    page = result.get("page", {})
    return {
        "hashes": set(lists.get("hashes", [])),
        "title": (page.get("title") or "").strip().lower(),
        "asn": page.get("asn") or "",
        "status": str(page.get("status") or ""),
        "domain": page.get("domain") or "",
        "url": (page.get("url") or "").lower(),
    }


def collect(cursor):
    prints = {}
    rows = cursor.execute(
        "SELECT domain, note, entities FROM domains WHERE status IN (" + ", ".join("?" * len(STATUSES)) + ")",
        STATUSES).fetchall()
    for domain, note, entities in rows:
        found = UUID.findall(note or "")
        if not found:
            continue
        result = read_scan(found[-1])   # the newest scan id in the note
        if result is None:
            continue
        info = fingerprint(result)
        # Skip host pages, "not found" pages (in any language they answer 404),
        # parked pages whose title is just the domain name, and pages with almost no files.
        if (any(words in info["title"] for words in HOST_PAGES) or info["status"] in ["404", "410"]
                or info["title"] == info["domain"].lower() or len(info["hashes"]) < 3
                or info["url"].rstrip("/").endswith("/lander")):   # domain-parking "lander" pages share files too
            continue
        info["entities"] = entities or ""
        prints[domain] = info
    return prints


def drop_common(prints):
    counts = {}
    for info in prints.values():
        for h in info["hashes"]:
            counts[h] = counts.get(h, 0) + 1
    limit = max(2, COMMON_SHARE * len(prints))
    for info in prints.values():
        info["hashes"] = {h for h in info["hashes"] if counts[h] <= limit}


def same_kit(a, b):
    # Returns a reason when two pages look like the same kit, otherwise None.
    if a["hashes"] and b["hashes"]:
        shared = len(a["hashes"] & b["hashes"])
        smaller = min(len(a["hashes"]), len(b["hashes"]))
        if shared >= 2 and shared / smaller >= MIN_SHARED:
            return str(shared) + " shared files"
    if a["title"] and a["title"] == b["title"] and a["asn"] and a["asn"] == b["asn"]:
        return "same title and same network (" + a["asn"] + ")"
    return None


def group(prints):
    # Union-find: every link joins two groups into one campaign.
    parent = {domain: domain for domain in prints}

    def top(domain):
        while parent[domain] != domain:
            parent[domain] = parent[parent[domain]]
            domain = parent[domain]
        return domain

    reasons = {}
    domains = sorted(prints)
    for i, a in enumerate(domains):
        for b in domains[i + 1:]:
            reason = same_kit(prints[a], prints[b])
            if reason:
                parent[top(a)] = top(b)
                reasons.setdefault(a, reason)
                reasons.setdefault(b, reason)
    groups = {}
    for domain in domains:
        groups.setdefault(top(domain), []).append(domain)
    return [g for g in groups.values() if len(g) >= 2], reasons


def main():
    connection = open_database()
    cursor = connection.cursor()
    prints = collect(cursor)
    drop_common(prints)
    campaigns, reasons = group(prints)
    campaigns.sort(key=len, reverse=True)

    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    cursor.execute("DELETE FROM campaigns")
    print("Pages compared:", len(prints), "| campaigns found:", len(campaigns))
    for number, domains in enumerate(campaigns, start=1):
        entities = sorted({prints[d]["entities"] for d in domains if prints[d]["entities"]})
        print()
        print("Campaign", number, "-", len(domains), "domains |", " + ".join(entities))
        for domain in domains:
            cursor.execute("INSERT INTO campaigns (campaign, domain, reason, updated_at) VALUES (?, ?, ?, ?)",
                           (number, domain, reasons.get(domain, ""), now))
            print("   ", domain, "|", reasons.get(domain, ""))
    connection.commit()
    connection.close()


if __name__ == "__main__":
    main()
