import csv
import os
import sys
import time
from urllib.parse import urlparse

import requests

from radar import read_groups, make_variants, decode_domain, to_latin, find_matches, clean

# holdout.py: build a FRESH test set that Radar was never tuned on.
# It asks PhishStats (a different source from the one we tuned on) for phishing URLs
# that contain each brand name, then runs today's matcher on every host.
# We keep BOTH flagged and not-flagged hosts, so we can measure precision AND recall.
# PhishStats allows 50 requests a day without a key, so we ask about 20 brands only.
# Run it once a day: new hosts are ADDED to holdout.csv, old rows and labels are kept.
# Then label the new rows by hand (yes / no / unsure) and run: python3 holdout.py score
BRANDS = ["absher", "nafath", "tawakkalna", "sadad", "aramex", "smsa", "zajil", "alrajhi",
          "alinma", "albilad", "alahli", "riyadbank", "stcpay", "mobily", "musaned", "nusuk",
          "zatca", "splonline", "jahez", "hungerstation"]
API = "https://api.phishstats.info/api/phishing?_where=(url,like,~{}~)&_sort=-date&_size=100"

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

def score():
    # Precision and recall on the hand-labeled rows of holdout.csv ("unsure" rows are left out).
    with open("holdout.csv", encoding="utf-8-sig") as file:
        rows = [row for row in csv.DictReader(file) if row["label"] in ["yes", "no"]]
    caught = len([r for r in rows if r["label"] == "yes" and r["radar_flags"] == "yes"])
    missed = [r["domain"] for r in rows if r["label"] == "yes" and r["radar_flags"] == "no"]
    false_alerts = [r["domain"] for r in rows if r["label"] == "no" and r["radar_flags"] == "yes"]
    print("Labeled:", len(rows), "| real phishing:", caught + len(missed))
    if caught + len(false_alerts):
        print("Precision:", round(100 * caught / (caught + len(false_alerts))), "%")
    if caught + len(missed):
        print("Recall:   ", round(100 * caught / (caught + len(missed))), "%")
    print("Missed:", missed)
    print("False alerts:", false_alerts)


if len(sys.argv) >= 2 and sys.argv[1] == "score":
    score()
    sys.exit()

already = set()
with open("labels.csv", encoding="utf-8-sig") as file:
    for row in csv.DictReader(file):
        already.add(row["domain"])
# Hosts already in holdout.csv are not added again.
if os.path.exists("holdout.csv"):
    with open("holdout.csv", encoding="utf-8-sig") as file:
        for row in csv.DictReader(file):
            already.add(row["domain"])

hosts = {}
for brand in BRANDS:
    try:
        response = requests.get(API.format(brand), timeout=(15, 60))
        items = response.json() if response.status_code == 200 else []
    except (requests.RequestException, ValueError):
        items = []
    print("  ", brand, ":", len(items), "URLs")
    for item in items:
        host = urlparse(item["url"]).hostname
        if host is None:
            continue
        host = clean(host)
        if host not in already and host not in hosts:
            hosts[host] = (brand, item["url"])
    time.sleep(2)

new_file = not os.path.exists("holdout.csv")
with open("holdout.csv", "a", newline="", encoding="utf-8-sig" if new_file else "utf-8") as file:
    writer = csv.writer(file)
    if new_file:
        writer.writerow(["domain", "asked_brand", "url", "radar_flags", "label"])
    flagged = 0
    for host, (brand, url) in hosts.items():
        found = find_matches(to_latin(decode_domain(host)), all_variants, context_only, context_words)
        if found:
            flagged = flagged + 1
        writer.writerow([host, brand, url, "yes" if found else "no", ""])
print()
print("New hosts:", len(hosts), "| Radar flags:", flagged, "| added to holdout.csv")
