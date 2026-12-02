import socket
import sqlite3
import sys
from datetime import datetime

STATUSES = {
    "needs_review": "يحتاج مراجعة",
    "dead": "ميت (ما له عنوان)",
    "parked": "مركون للبيع",
    "safe": "سليم",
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
            cursor.execute(
                "UPDATE domains SET ip = ?, checked_at = ? WHERE domain = ?",
                (ip, now, domain),
            )
            print("  ALIVE  ", level, "(" + str(score) + ")", domain, "->", ip, "|", entities)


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
    check_new(cursor)

connection.commit()
show_summary(cursor)
connection.close()
