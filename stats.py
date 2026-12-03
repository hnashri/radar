import sqlite3
import sys

# stats.py: prints Radar's statistics.
# The SQL queries live in stats.sql, so they can be read and edited on their own.

sys.stdout.reconfigure(encoding="utf-8")


def read_queries(file_name):
    queries = []
    title = None
    lines = []
    with open(file_name, encoding="utf-8") as file:
        for line in file:
            if line.startswith("-- name:"):
                title = line[len("-- name:"):].strip()
                lines = []
            elif title is not None:
                lines.append(line)
                if line.strip().endswith(";"):
                    queries.append((title, "".join(lines)))
                    title = None
    return queries


connection = sqlite3.connect("radar.db")
cursor = connection.cursor()

for title, query in read_queries("stats.sql"):
    print()
    print(title)
    for row in cursor.execute(query).fetchall():
        print("  ", " | ".join(str(value) for value in row))

connection.close()
