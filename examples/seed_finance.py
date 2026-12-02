"""Create fictional invoice and ledger rows without overwriting existing records."""

import argparse
import sqlite3
from contextlib import closing
from pathlib import Path

DEFAULT_DATABASE = Path(__file__).resolve().parents[1] / ".warden" / "finance.sqlite"


def seed(target: Path):
    target.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(target)) as database, database:
        database.execute("PRAGMA foreign_keys = ON")
        database.execute("""
            CREATE TABLE IF NOT EXISTS invoices (
                invoice_id TEXT PRIMARY KEY,
                supplier TEXT NOT NULL,
                issued_on TEXT NOT NULL,
                currency TEXT NOT NULL,
                amount_minor INTEGER NOT NULL CHECK (amount_minor > 0)
            )
        """)
        database.execute("""
            CREATE TABLE IF NOT EXISTS ledger_entries (
                entry_id INTEGER PRIMARY KEY,
                invoice_id TEXT NOT NULL REFERENCES invoices(invoice_id),
                review_status TEXT NOT NULL CHECK (review_status IN ('pending', 'reviewed'))
            )
        """)
        database.executemany(
            "INSERT OR IGNORE INTO invoices VALUES (?, ?, ?, ?, ?)",
            [
                ("SYN-INV-001", "Synthetic Supplier A", "2026-01-15", "BRL", 125_000),
                ("SYN-INV-002", "Synthetic Supplier B", "2026-01-16", "BRL", 87_500),
            ],
        )
        database.executemany(
            "INSERT OR IGNORE INTO ledger_entries VALUES (?, ?, ?)",
            [(1001, "SYN-INV-001", "pending"), (1002, "SYN-INV-002", "pending")],
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", type=Path, default=DEFAULT_DATABASE)
    args = parser.parse_args()
    seed(args.database)
    print(args.database)


if __name__ == "__main__":
    main()
