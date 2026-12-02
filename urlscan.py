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
    if any(words in title for words in GONE_TITLES) or str(status) in ["404", "410"]:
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
    return response.json().get("uuid")


# Page titles that mean "the site is gone" on common hosts.
GONE_TITLES = ["not found", "you found a glitch", "site not found", "page not found",
               "deployment not found", "there isn't a github pages site here",
               "account suspended", "this site has been suspended", "404", "is sunsetting",
               "site is not available"]
# Page titles that mean the host already put a phishing warning in front of the site.
BLOCKED_TITLES = ["suspected phishing", "deceptive site", "phishing warning"]


def read_result(uuid):
    uuid = uuid.rstrip("/").split("/")[-1]
    response = requests.get("https://urlscan.io/api/v1/result/" + uuid + "/",
                            headers={"API-Key": read_key()}, timeout=30)
    if response.status_code != 200:
        return None
    return response.json()


def summarise_result(result):
    page = result.get("page", {})
    title = (page.get("title") or "").strip()
    status = page.get("status")
    overall = result.get("verdicts", {}).get("overall", {})
    brands = [b.get("name") for b in (overall.get("brands") or []) if isinstance(b, dict)]
    gone = any(words in title.lower() for words in GONE_TITLES) or str(status) in ["404", "410"]
    if any(words in title.lower() for words in BLOCKED_TITLES):
        return "blocked: '" + title[:50] + "'"
    if gone or not page:
        return "gone: '" + title[:50] + "'"
    summary = "page: '" + title[:60] + "' status " + str(status)
    if brands:
        summary = summary + " | urlscan brand: " + ", ".join(brands)
    if overall.get("malicious"):
        summary = summary + " | urlscan says malicious"
    return summary
