import requests

# urlscan.py: ask urlscan.io about a host WITHOUT visiting it ourselves.
# 1) search_scans: look at scans other people already made (no new scan).
# 2) scan_private: ask urlscan to open the page for us. ALWAYS private, so the
#    link is never published. Needs your key in urlscan_key.txt (never uploaded).

SEARCH = "https://urlscan.io/api/v1/search/"
SUBMIT = "https://urlscan.io/api/v1/scan/"


def read_key():
    try:
        with open("urlscan_key.txt", encoding="utf-8") as file:
            return file.read().strip()
    except FileNotFoundError:
        return None


def search_scans(host):
    headers = {}
    key = read_key()
    if key:
        headers["API-Key"] = key
    try:
        response = requests.get(SEARCH, params={"q": "page.domain:" + host, "size": 5},
                                headers=headers, timeout=30)
        if response.status_code != 200:
            return None
        return response.json()["results"]
    except (requests.RequestException, ValueError, KeyError):
        return None


def last_scan_summary(host):
    results = search_scans(host)
    if results is None:
        return "search failed"
    if not results:
        return "never scanned"
    newest = results[0]
    title = (newest.get("page", {}).get("title") or "").lower()
    status = newest.get("page", {}).get("status")
    day = newest["task"]["time"][:10]
    if "not found" in title or str(status) in ["404", "410"]:
        return "gone on " + day
    return "page seen on " + day


def scan_private(url):
    key = read_key()
    if not key:
        print("No urlscan_key.txt, so no new scan.")
        return None
    response = requests.post(SUBMIT, headers={"API-Key": key},
                             json={"url": url, "visibility": "private"}, timeout=30)
    if response.status_code != 200:
        print("urlscan refused the scan:", response.status_code)
        return None
    return response.json().get("result")
