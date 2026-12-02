import random
import socket
import sqlite3
import string
import sys
from datetime import datetime

from radar import read_groups, make_variants, decode_domain, to_latin, find_matches
from urlscan import last_scan_summary

STATUSES = {
    "needs_review": "يحتاج مراجعة",
    "dead": "ميت (ما له عنوان)",
    "parked": "مركون للبيع",
    "safe": "سليم",
    "unknown": "له عنوان بس ما نعرف إذا الصفحة موجودة",
    "other_brand": "مو عن جهاتنا (إنذار قديم غلط)",
    "phishing": "تصيد مؤكد",
    "reported": "تم التبليغ",
}


def open_database():
    connection = sqlite3.connect("radar.db")
    cursor = connection.cursor()
    for column in ["ip TEXT", "checked_at TEXT", "note TEXT"]:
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
    print("Old alerts the new matcher no longer raises:", cleared)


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


connection = open_database()
cursor = connection.cursor()

if len(sys.argv) >= 4 and sys.argv[1] == "set":
    note = " ".join(sys.argv[4:])
    set_status(cursor, sys.argv[2].lower(), sys.argv[3], note)
else:
    recheck_with_matcher(cursor)
    check_new(cursor)

connection.commit()
show_summary(cursor)
connection.close()
