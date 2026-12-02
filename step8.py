import requests
import base64
from difflib import SequenceMatcher
from cryptography import x509

LOG = "https://ct.googleapis.com/logs/us1/argon2027h1/ct/v1/"
HOW_MANY = 2000
BAIT_WORDS = ["login", "verify", "update", "secure", "account", "pay", "gov", "ksa", "sa"]
ARABIZI = [("th", "z"), ("th", "d"), ("dh", "z"), ("q", "k"), ("q", "g"),
           ("ee", "i"), ("oo", "u"), ("aa", "a"), ("kh", "k")]
BASE_SCORE = {"exact": 40, "arabizi": 50, "typo": 50, "similar": 50}


def make_variants(word):
    variants = {word: "exact"}
    for old, new in ARABIZI:
        if old in word:
            variant = word.replace(old, new)
            if variant not in variants:
                variants[variant] = "arabizi"
    if len(word) >= 5:
        for i in range(len(word)):
            variant = word[:i] + word[i] + word[i:]
            if variant not in variants:
                variants[variant] = "typo"
        for i in range(len(word) - 1):
            variant = word[:i] + word[i + 1] + word[i] + word[i + 2:]
            if variant not in variants:
                variants[variant] = "typo"
    return variants


def get_domains(entry):
    leaf = base64.b64decode(entry["leaf_input"])
    entry_type = int.from_bytes(leaf[10:12], "big")
    if entry_type == 0:
        length = int.from_bytes(leaf[12:15], "big")
        der = leaf[15:15 + length]
    else:
        extra = base64.b64decode(entry["extra_data"])
        length = int.from_bytes(extra[0:3], "big")
        der = extra[3:3 + length]
    try:
        cert = x509.load_der_x509_certificate(der)
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        return san.value.get_values_for_type(x509.DNSName)
    except Exception:
        return []


def clean(domain):
    domain = domain.lower()
    if domain.startswith("*."):
        domain = domain[2:]
    if domain.startswith("www."):
        domain = domain[4:]
    return domain


def get_parts(domain):
    name = domain.rsplit(".", 1)[0]
    return name.replace(".", "-").split("-")


def similarity(a, b):
    return SequenceMatcher(None, a, b).ratio()


def find_matches(domain, all_variants):
    found = []
    matched_words = []
    for part in get_parts(domain):
        for word in all_variants:
            if word in matched_words:
                continue
            for variant, kind in all_variants[word].items():
                if part == variant or (len(word) >= 5 and variant in part):
                    found.append((word, kind, variant))
                    matched_words.append(word)
                    break
            if word not in matched_words and len(word) >= 5 and len(part) >= 5:
                if similarity(word, part) >= 0.8:
                    found.append((word, "similar", part))
                    matched_words.append(word)
    return found


def score_domain(domain, found):
    word, kind, variant = found[0]
    score = BASE_SCORE[kind]
    if kind == "exact":
        reasons = ["has the name " + word]
    else:
        percent = round(similarity(word, variant) * 100)
        reasons = [kind + " of " + word + ": " + variant + " (" + str(percent) + "% similar)"]

    if len(found) > 1:
        words = []
        for match in found:
            words.append(match[0])
        score = score + 20
        reasons.append("mixes " + " + ".join(words))

    for bait in BAIT_WORDS:
        if bait in get_parts(domain):
            score = score + 10
            reasons.append("bait word: " + bait)

    if not domain.endswith(".sa"):
        score = score + 10
        reasons.append("not a Saudi .sa domain")

    if score >= 70:
        level = "HIGH"
    elif score >= 50:
        level = "MEDIUM"
    else:
        level = "LOW"
    return score, level, reasons


keywords = []
with open("services.txt", encoding="utf-8") as file:
    for line in file:
        line = line.strip()
        if line != "" and not line.startswith("#"):
            keywords.append(line.lower())

all_variants = {}
for word in keywords:
    all_variants[word] = make_variants(word)
print("Watching", len(keywords), "keywords")

print()
print("Test domains (made up):")
for domain in ["absheer-sa.com", "nafaz-login.net", "naftah-verify.com", "madagascar-tours.com"]:
    found = find_matches(domain, all_variants)
    if found:
        score, level, reasons = score_domain(domain, found)
        print("  ", level, "(" + str(score) + ")", domain)
    else:
        print("   clean", domain)
print()

sth = requests.get(LOG + "get-sth", timeout=30).json()
end = sth["tree_size"] - 1
position = end - HOW_MANY + 1
print("Checking the newest", HOW_MANY, "certificates ...")

suspects = {}
while position <= end:
    url = LOG + "get-entries?start=" + str(position) + "&end=" + str(end)
    entries = requests.get(url, timeout=30).json()["entries"]
    for entry in entries:
        for domain in get_domains(entry):
            domain = clean(domain)
            if domain.endswith(".gov.sa") or domain in suspects:
                continue
            found = find_matches(domain, all_variants)
            if found:
                suspects[domain] = found
    position = position + len(entries)

print()
print("Suspicious domains:", len(suspects))
for domain in suspects:
    score, level, reasons = score_domain(domain, suspects[domain])
    print()
    print(level, "(" + str(score) + ")", domain)
    for reason in reasons:
        print("   -", reason)