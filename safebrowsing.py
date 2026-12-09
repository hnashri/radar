# safebrowsing.py: asks Google Safe Browsing whether Google already flags a site.
# It does not open the site. It only sends the address to Google (not public).
# A "flagged" answer is one outside security source for a report.
# A "not flagged" answer proves nothing: Google may simply not know the site yet.
#
# Needs your API key in safebrowsing_key.txt (never uploaded).
# Usage: python3 safebrowsing.py example.com     -> check one domain

import sys

import requests

API = "https://safebrowsing.googleapis.com/v4/threatMatches:find"


def read_key():
    try:
        with open("safebrowsing_key.txt", encoding="utf-8") as file:
            return file.read().strip()
    except FileNotFoundError:
        return None


def check_domains(domains):
    # Returns {domain: threat type} for the domains Google flags. None if we could not ask.
    key = read_key()
    if not key or not domains:
        return None
    flagged = {}
    for start in range(0, len(domains), 400):   # Google takes up to 500 addresses at once
        batch = domains[start:start + 400]
        body = {
            "client": {"clientId": "radar-student-project", "clientVersion": "1.0"},
            "threatInfo": {
                "threatTypes": ["SOCIAL_ENGINEERING", "MALWARE", "UNWANTED_SOFTWARE"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": "http://" + d + "/"} for d in batch]
                                 + [{"url": "https://" + d + "/"} for d in batch],
            },
        }
        try:
            response = requests.post(API, params={"key": key}, json=body, timeout=30)
        except requests.RequestException:
            return None
        if response.status_code != 200:
            print("Safe Browsing refused:", response.status_code)
            return None
        for match in response.json().get("matches", []):
            url = match["threat"]["url"]
            domain = url.split("://", 1)[1].strip("/")
            flagged[domain] = match["threatType"]
    return flagged


if __name__ == "__main__":
    if len(sys.argv) >= 2:
        result = check_domains([sys.argv[1].lower()])
        if result is None:
            print("Could not ask Google (no key in safebrowsing_key.txt, or no answer).")
        elif result:
            print("Flagged by Google Safe Browsing:", result)
        else:
            print("Not flagged (this proves nothing: Google may not know the site yet).")
