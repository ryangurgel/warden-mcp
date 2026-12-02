"""Prepare the example SQLite database without overwriting existing records."""

import sqlite3
from contextlib import closing
from pathlib import Path

target = Path(__file__).resolve().parents[1] / ".warden" / "inventory.sqlite"
target.parent.mkdir(exist_ok=True)
with closing(sqlite3.connect(target)) as database, database:
    database.execute("CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY, status TEXT)")
    database.execute("INSERT OR IGNORE INTO items VALUES (7, 'in_review')")
print(target)
