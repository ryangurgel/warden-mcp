import hashlib
import hmac
import json
import sqlite3
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

GENESIS = "0" * 64


def canonical(value):
    return json.dumps(
        value, sort_keys=True, ensure_ascii=True, separators=(",", ":"), allow_nan=False
    )


def digest(value):
    return hashlib.sha256(canonical(value).encode("ascii")).hexdigest()


class IntegrityError(RuntimeError):
    pass


class Ledger:
    def __init__(self, path: Path):
        self.path = path
        with self.transaction() as connection:
            connection.execute("""
                CREATE TABLE IF NOT EXISTS events (
                    seq INTEGER PRIMARY KEY, payload TEXT NOT NULL, hash TEXT NOT NULL
                )
            """)
            connection.execute("""
                CREATE TABLE IF NOT EXISTS approvals (
                    id TEXT PRIMARY KEY, session TEXT NOT NULL, fingerprint TEXT NOT NULL,
                    args TEXT NOT NULL, expires INTEGER NOT NULL, state TEXT NOT NULL
                )
            """)

    @contextmanager
    def transaction(self):
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        try:
            connection.execute("PRAGMA secure_delete = ON")
            connection.execute("BEGIN IMMEDIATE")
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    @staticmethod
    def append(connection, event):
        row = connection.execute(
            "SELECT seq, hash FROM events ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        seq, previous = (row["seq"] + 1, row["hash"]) if row else (1, GENESIS)
        payload = {
            "seq": seq,
            "previous": previous,
            "at": datetime.now(UTC).isoformat(timespec="milliseconds"),
            **event,
        }
        head = digest(payload)
        connection.execute("INSERT INTO events VALUES (?, ?, ?)", (seq, canonical(payload), head))
        return head

    def verified_events(self, expected_head=None):
        with self.transaction() as connection:
            previous = GENESIS
            events = []
            for seq, row in enumerate(connection.execute("SELECT * FROM events ORDER BY seq"), 1):
                try:
                    payload = json.loads(row["payload"])
                    valid = (
                        row["seq"] == seq
                        and payload["seq"] == seq
                        and payload["previous"] == previous
                        and hmac.compare_digest(digest(payload), row["hash"])
                    )
                except (KeyError, TypeError, ValueError):
                    valid = False
                if not valid:
                    raise IntegrityError(f"audit verification failed at event {seq}")
                previous = row["hash"]
                events.append({**payload, "hash": previous})
            if expected_head is not None and not hmac.compare_digest(previous, expected_head):
                raise IntegrityError("audit head differs from expected checkpoint")
            return events, previous
