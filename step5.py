import requests
import base64
from cryptography import x509

LOG = "https://ct.googleapis.com/logs/us1/argon2027h1/ct/v1/"
HOW_MANY = 2000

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


sth = requests.get(LOG + "get-sth", timeout=30).json()
end = sth["tree_size"] - 1
position = end - HOW_MANY + 1
print("Log has", sth["tree_size"], "certificates. Checking the newest", HOW_MANY)

checked = 0
matches = []
while position <= end:
    url = LOG + "get-entries?start=" + str(position) + "&end=" + str(end)
    entries = requests.get(url, timeout=30).json()["entries"]
    for entry in entries:
        for domain in get_domains(entry):
            for word in keywords:
                if word in domain.lower():
                    matches.append((word, domain))
        checked = checked + 1
    position = position + len(entries)

print("Checked", checked, "certificates")
print("Matches:", len(matches))
for word, domain in matches:
    print(" ", word, "->", domain)