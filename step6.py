import requests
import base64
from cryptography import x509

LOG = "https://ct.googleapis.com/logs/us1/argon2027h1/ct/v1/"
HOW_MANY = 2000
BAIT_WORDS = ["login", "verify", "update", "secure", "account", "pay", "gov", "ksa", "sa"]

keywords = []
with open("services.txt", encoding="utf-8") as file:
    for line in file:
        line = line.strip()
        if line != "" and not line.startswith("#"):
            keywords.append(line.lower())
print("Watching", len(keywords), "keywords")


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


def score_domain(domain, found):
    score = 40
    reasons = ["looks like " + found[0]]

    if len(found) > 1:
        score = score + 20
        reasons.append("mixes " + " + ".join(found))

    name = domain.rsplit(".", 1)[0]
    parts = name.replace(".", "-").split("-")
    for word in BAIT_WORDS:
        if word in parts:
            score = score + 10
            reasons.append("bait word: " + word)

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
            if domain.endswith(".gov.sa"):
                continue
            for word in keywords:
                if word in domain:
                    if domain not in suspects:
                        suspects[domain] = []
                    if word not in suspects[domain]:
                        suspects[domain].append(word)
    position = position + len(entries)

print()
print("Suspicious domains:", len(suspects))
for domain in suspects:
    score, level, reasons = score_domain(domain, suspects[domain])
    print()
    print(level, "(" + str(score) + ")", domain)
    for reason in reasons:
        print("   -", reason)