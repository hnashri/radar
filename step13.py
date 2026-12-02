import sqlite3

connection = sqlite3.connect("radar.db")
cursor = connection.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS domains (
    domain     TEXT PRIMARY KEY,
    first_seen TEXT NOT NULL,
    score      INTEGER NOT NULL,
    level      TEXT NOT NULL,
    entities   TEXT,
    status     TEXT NOT NULL DEFAULT 'needs_review'
)
""")

cursor.execute("""
CREATE TABLE IF NOT EXISTS runs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    run_at      TEXT NOT NULL,
    log         TEXT NOT NULL,
    first_index INTEGER NOT NULL,
    last_index  INTEGER NOT NULL,
    checked     INTEGER NOT NULL,
    suspects    INTEGER NOT NULL
)
""")
connection.commit()
print("Tables are ready")

cursor.execute(
    "INSERT OR IGNORE INTO domains (domain, first_seen, score, level, entities) VALUES (?, ?, ?, ?, ?)",
    ("test-absheer-sa.com", "2026-12-02 15:40", 70, "HIGH", "absher"),
)
connection.commit()

print()
print("Domains in the database:")
for row in cursor.execute("SELECT domain, level, status FROM domains"):
    print("  ", row)

cursor.execute("DELETE FROM domains WHERE domain = ?", ("test-absheer-sa.com",))
connection.commit()

count = cursor.execute("SELECT COUNT(*) FROM domains").fetchone()[0]
print()
print("After deleting the test row:", count, "domains")

connection.close()
