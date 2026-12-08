import random
import socket
import sqlite3
import string
import sys
from datetime import datetime

from radar import read_groups, make_variants, decode_domain, to_latin, find_matches
import time

from urlscan import last_scan_summary, scan_private, read_result, summarise_result

SCANS_PER_RUN = 30

STATUSES = {
    "needs_review": "يحتاج مراجعة",
    "dead": "ميت (ما له عنوان)",
    "parked": "مركون للبيع",
    "safe": "سليم",
    "unknown": "له عنوان بس ما نعرف إذا الصفحة موجودة",
    "other_brand": "مو عن جهاتنا (إنذار قديم غلط)",
    "not_saudi": "يستهدف دولة غير السعودية (ما ينحسب)",
    "phishing": "تصيد مؤكد",
    "blocked": "انحجب (الاستضافة حطت عليه تحذير تصيد)",
    "reported": "تم التبليغ",
    "watch": "تحت المراقبة (مشبوه بدون دليل بعد)",
    "phishing_suspected": "مشتبه بالتصيد (فيه أدلة، يحتاج تحقق)",
}


def open_database():
    connection = sqlite3.connect("radar.db")
    cursor = connection.cursor()
    for column in ["ip TEXT", "checked_at TEXT", "note TEXT", "scanned_at TEXT", "target_country TEXT"]:
        try:
            cursor.execute("ALTER TABLE domains ADD COLUMN " + column)
        except sqlite3.OperationalError:
            pass
    connection.commit()
    return connection


def find_ip(domain):
    try:
        return socket.gethostbyname(domain)
    except (socket.gaierror, UnicodeError):
        return None


def is_wildcard(domain):
    # Free hosts like EasyWP answer for ANY name under them, even deleted sites.
    # We test a random made-up name next to the domain: if that also has an
    # address, then "has an address" proves nothing.
    parent = domain.split(".", 1)[1] if domain.count(".") >= 2 else None
    if parent is None:
        return False
    made_up = "radar-check-" + "".join(random.choices(string.ascii_lowercase, k=10))
    return find_ip(made_up + "." + parent) is not None


def recheck_with_matcher(cursor):
    # When we improve the matcher, old alerts it no longer raises become "other_brand".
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
    rows = cursor.execute(
        "SELECT domain FROM domains WHERE status IN ('needs_review', 'dead', 'unknown')").fetchall()
    cleared = 0
    for (domain,) in rows:
        if not find_matches(to_latin(decode_domain(domain)), all_variants, context_only, context_words):
            cursor.execute("UPDATE domains SET status = ? WHERE domain = ?", ("other_brand", domain))
            cleared = cleared + 1
    # Alerts that came from page titles: keep them only if the title still has a phrase from titles.txt
    with open("titles.txt", encoding="utf-8") as file:
        phrases = [line.strip() for line in file if line.strip() and not line.startswith("#")]
    rows = cursor.execute(
        "SELECT domain, note FROM domains WHERE source = 'urlscan_title' AND status IN ('needs_review', 'dead', 'unknown', 'parked')").fetchall()
    for domain, note in rows:
        if not any(phrase in (note or "") for phrase in phrases):
            cursor.execute("UPDATE domains SET status = ? WHERE domain = ?", ("other_brand", domain))
            cleared = cleared + 1
    print("Old alerts the new matcher no longer raises:", cleared)


def mark_other_countries(cursor):
    # Lookalikes that target another country (like aramex-track-au.com for Australia)
    # are real phishing, but not about Saudi Arabia, so they do not count in our stats.
    # target_country is empty for Saudi targets (most domains). Old rows get 'AU' too.
    cursor.execute("UPDATE domains SET target_country = 'AU' WHERE target_country IS NULL"
                   " AND status = 'not_saudi' AND (domain LIKE '%.au' OR domain LIKE '%-au.%')")
    rows = cursor.execute(
        "SELECT domain FROM domains WHERE status IN ('needs_review', 'unknown', 'dead')"
        " AND (domain LIKE '%.au' OR domain LIKE '%-au.%')").fetchall()
    for (domain,) in rows:
        cursor.execute("UPDATE domains SET status = 'not_saudi', target_country = 'AU', note = ? WHERE domain = ?",
                       ("targets Australia (.au / -au in the name)", domain))
    print("Lookalikes for other countries:", len(rows))


def check_new(cursor):
    rows = cursor.execute(
        "SELECT domain, score, level, entities FROM domains WHERE status = ? ORDER BY score DESC",
        ("needs_review",),
    ).fetchall()
    print("Domains that need review:", len(rows))
    print()
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    for domain, score, level, entities in rows:
        ip = find_ip(domain)
        if ip is None:
            cursor.execute(
                "UPDATE domains SET status = ?, ip = NULL, checked_at = ? WHERE domain = ?",
                ("dead", now, domain),
            )
            print("  dead   ", level, "(" + str(score) + ")", domain)
        else:
            summary = last_scan_summary(domain)
            if summary.startswith("gone"):
                status = "dead"
            elif is_wildcard(domain):
                status = "unknown"
            else:
                status = "needs_review"
            cursor.execute(
                "UPDATE domains SET status = ?, ip = ?, checked_at = ?, note = ? WHERE domain = ?",
                (status, ip, now, "urlscan: " + summary, domain),
            )
            print("  ", status.ljust(12), level, "(" + str(score) + ")", domain, "| urlscan:", summary, "|", entities)


def private_scans(cursor):
    # For hosts we still cannot judge, ask urlscan for a PRIVATE scan.
    # urlscan allows 5 private scans a minute, so we wait 13 seconds between them,
    # then read all the results at the end.
    # urlscan also allows only 50 private scans a DAY, and watch.py uses up to 20 of them.
    # So we send at most SCANS_PER_RUN, highest score first, and skip domains we
    # scanned in the last 7 days. The rest wait for the next run.
    rows = cursor.execute(
        "SELECT domain FROM domains WHERE status IN ('unknown', 'needs_review')"
        " AND (scanned_at IS NULL OR scanned_at < datetime('now', 'localtime', '-7 days'))"
        " ORDER BY score DESC LIMIT ?", (SCANS_PER_RUN,)).fetchall()
    print("Sending", len(rows), "private scans (urlscan opens the pages, not us) ...")
    sent = []
    for (domain,) in rows:
        uuid = scan_private("https://" + domain + "/")
        if uuid:
            sent.append((domain, uuid))
            print("   sent", domain)
        time.sleep(13)
    print("Waiting 60 seconds for the last scans to finish ...")
    time.sleep(60)
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    for domain, uuid in sent:
        result = read_result(uuid)
        if result is None:
            summary = "scan not ready, scan " + uuid
            status = "unknown"
        else:
            summary = summarise_result(result) + " | scan " + uuid
            status = "dead" if summary.startswith("gone") else "blocked" if summary.startswith("blocked") else "needs_review"
        cursor.execute("UPDATE domains SET status = ?, checked_at = ?, scanned_at = ?, note = ? WHERE domain = ?",
                       (status, now, now, "urlscan: " + summary, domain))
        print("  ", status.ljust(12), domain, "|", summary)


def read_scans(cursor):
    # Read results of scans we already sent (the scan id is saved in the note).
    rows = cursor.execute(
        "SELECT domain, note FROM domains WHERE status IN ('unknown', 'needs_review') AND note LIKE '%scan %'").fetchall()
    now = datetime.now().strftime("%Y-%m-%d %H:%M")
    for domain, note in rows:
        uuid = note.rsplit("scan ", 1)[1].strip()
        result = read_result(uuid)
        if result is None:
            print("   not ready yet:", domain)
            continue
        summary = summarise_result(result) + " | scan " + uuid.rstrip("/").split("/")[-1]
        status = "dead" if summary.startswith("gone") else "blocked" if summary.startswith("blocked") else "needs_review"
        cursor.execute("UPDATE domains SET status = ?, checked_at = ?, note = ? WHERE domain = ?",
                       (status, now, "urlscan: " + summary, domain))
        print("  ", status.ljust(12), domain, "|", summary)


def set_status(cursor, domain, status, note):
    if status not in STATUSES:
        print("Unknown status. Use one of:", ", ".join(STATUSES))
        return
    cursor.execute(
        "UPDATE domains SET status = ?, note = ? WHERE domain = ?",
        (status, note, domain),
    )
    if cursor.rowcount == 0:
        print("This domain is not in the database:", domain)
    else:
        print(domain, "->", status, "|", note)


def show_summary(cursor):
    print()
    print("Summary:")
    rows = cursor.execute("SELECT status, COUNT(*) FROM domains GROUP BY status").fetchall()
    for status, count in rows:
        print("  ", STATUSES.get(status, status), ":", count)


def main():
    # Runs only when we start review.py directly, not when another file imports it.
    connection = open_database()
    cursor = connection.cursor()

    if len(sys.argv) >= 4 and sys.argv[1] == "set":
        note = " ".join(sys.argv[4:])
        set_status(cursor, sys.argv[2].lower(), sys.argv[3], note)
    elif len(sys.argv) >= 2 and sys.argv[1] == "results":
        read_scans(cursor)
    elif len(sys.argv) >= 2 and sys.argv[1] == "scan":
        # Other countries first, so no private scan is spent on them.
        mark_other_countries(cursor)
        private_scans(cursor)
    else:
        recheck_with_matcher(cursor)
        mark_other_countries(cursor)
        check_new(cursor)

    connection.commit()
    show_summary(cursor)
    connection.close()


if __name__ == "__main__":
    main()
