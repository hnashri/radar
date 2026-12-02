import csv

from radar import (read_groups, make_variants, decode_domain, to_latin, find_matches)

# measure.py: how good is Radar's matching?
# It reads our hand-checked labels (labels.csv) and runs the matcher again on every domain.
#   precision = of the domains Radar flags, how many are really about the brand?
#   recall    = of the domains that ARE about the brand, how many did Radar catch?
# "unsure" labels are left out of both numbers.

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

true_alerts = []
false_alerts = []
missed = []
unsure = 0
checked = 0
with open("labels.csv", encoding="utf-8-sig") as file:
    for row in csv.DictReader(file):
        label = row["label"]
        if label == "unsure":
            unsure = unsure + 1
            continue
        checked = checked + 1
        found = find_matches(to_latin(decode_domain(row["domain"])), all_variants, context_only, context_words)
        if found and label == "yes":
            true_alerts.append(row["domain"])
        elif found and label == "no":
            false_alerts.append(row["domain"])
        elif not found and label == "yes":
            missed.append(row["domain"])

flagged = len(true_alerts) + len(false_alerts)
real = len(true_alerts) + len(missed)
print("Labeled domains:", checked, "(+", unsure, "unsure left out)")
print("Radar flags:", flagged, "| correct:", len(true_alerts), "| false alerts:", len(false_alerts))
if flagged > 0:
    print("Precision:", round(len(true_alerts) / flagged * 100), "%")
if real > 0:
    print("Recall:   ", round(len(true_alerts) / real * 100), "%")
print()
print("False alerts left:")
for domain in false_alerts:
    print("  ", domain)
print("Missed (Radar did not catch):")
for domain in missed:
    print("  ", domain)

# Recall on known Saudi phishing examples from public reports (seeds.txt, private)
try:
    with open("seeds.txt", encoding="utf-8") as file:
        seeds = [line.strip() for line in file if line.strip() and not line.startswith("#")]
except FileNotFoundError:
    seeds = []
if seeds:
    missed_seeds = []
    for domain in seeds:
        if not find_matches(to_latin(decode_domain(domain)), all_variants, context_only, context_words):
            missed_seeds.append(domain)
    print()
    print("Known Saudi phishing examples caught:", len(seeds) - len(missed_seeds), "of", len(seeds),
          "(" + str(round((len(seeds) - len(missed_seeds)) / len(seeds) * 100)) + "%)")
    for domain in missed_seeds:
        print("   missed:", domain)
