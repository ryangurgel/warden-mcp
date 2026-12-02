import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import anyio
import pytest

from warden_mcp.audit import IntegrityError
from warden_mcp.demo import run
from warden_mcp.gateway import Gateway, decide
from warden_mcp.policy import Policy


def sql(gateway, query, approval_id=None):
    return gateway.invoke("inventory", {"query": query}, approval_id)


def approved(gateway, query):
    pending = sql(gateway, query)
    assert pending["status"] == "approval_required"
    ticket = pending["approval_id"]
    assert decide(
        gateway.ledger,
        ticket,
        True,
        lambda review: review["arguments"] == {"query": query},
    )
    return ticket


def test_select_and_scope(gateway):
    response = sql(gateway, "WITH scoped AS (SELECT status FROM items) SELECT * FROM scoped")
    assert response["output"] == {
        "trust": "untrusted",
        "content": {
            "columns": ["status"],
            "rows": [["in_review"], ["pending"]],
            "truncated": False,
        },
    }
    assert sql(gateway, "SELECT key FROM private")["status"] == "failed"


@pytest.mark.parametrize(
    "query",
    [
        "SELECT id FROM items; SELECT status FROM items",
        "DROP TABLE items",
        "PRAGMA database_list",
        "WITH sample AS (SELECT 1) DELETE FROM items WHERE id=7",
        "UPDATE items SET status='released' WHERE id=7",
    ],
)
def test_sql_denials(gateway, query):
    assert sql(gateway, query)["status"] == "denied"


def test_approval_is_scoped_and_single_use(gateway, installation):
    query = "INSERT INTO items VALUES (9, 'new')"
    ticket = approved(gateway, query)
    assert sql(gateway, "INSERT INTO items VALUES (10, 'different')", ticket)["status"] == "denied"
    assert sql(Gateway(*installation), query, ticket)["status"] == "denied"
    with ThreadPoolExecutor(max_workers=2) as pool:
        statuses = sorted(
            result["status"]
            for result in pool.map(
                lambda _: sql(gateway, query, ticket),
                range(2),
            )
        )
    assert statuses == ["completed", "denied"]
    assert sql(gateway, "SELECT status FROM items WHERE id=9")["output"]["content"]["rows"] == [
        ["new"],
    ]


@pytest.mark.parametrize(
    "query",
    [
        "INSERT OR REPLACE INTO items VALUES (7, 'would remove row')",
        "INSERT INTO items VALUES (7, 'schema default would replace row')",
        "INSERT INTO items VALUES (7, 'upsert') ON CONFLICT DO UPDATE SET status='changed'",
    ],
)
def test_insert_policy_blocks_implicit_other_actions(gateway, query):
    ticket = approved(gateway, query)
    assert sql(gateway, query, ticket)["status"] == "failed"
    result = sql(gateway, "SELECT status FROM items WHERE id=7")
    assert result["output"]["content"]["rows"] == [["in_review"]]


def test_rejected_and_expired_approvals(gateway, monkeypatch):
    query = "INSERT INTO items VALUES (9, 'new')"
    ticket = sql(gateway, query)["approval_id"]
    assert decide(gateway.ledger, ticket, False, lambda _: True)
    assert sql(gateway, query, ticket)["status"] == "denied"
    ticket = sql(gateway, query)["approval_id"]
    with gateway.ledger.transaction() as connection:
        (expiry,) = connection.execute(
            "SELECT expires FROM approvals WHERE id = ?", (ticket,)
        ).fetchone()
    monkeypatch.setattr("warden_mcp.gateway.time.time", lambda: expiry)
    with pytest.raises(ValueError, match="no active pending"):
        decide(gateway.ledger, ticket, True, lambda _: True)


def test_quarantine_and_escalation(installation):
    policy, _ = installation
    policy.write_text(
        policy.read_text().replace("update: deny", "update: allow"),
        encoding="utf-8",
    )
    gateway = Gateway(*installation)
    assert gateway.invoke("notes", {"path": "../private.txt"})["status"] == "failed"
    clean = gateway.invoke("notes", {"path": "safe.txt"})
    assert clean["output"]["trust"] == "untrusted"
    hostile = gateway.invoke("notes", {"path": "untrusted.txt"})
    assert hostile["status"] == "quarantined"
    assert "output" not in hostile
    assert hostile["indicators"] == ["instruction_override"]
    updated = sql(gateway, "UPDATE items SET status='reviewed' WHERE id=7")
    assert updated["status"] == "approval_required"
    assert "tainted session" in updated["reason"]
    assert sql(gateway, "DELETE FROM items WHERE id=7")["status"] == "denied"


def test_label_mode(installation):
    policy, _ = installation
    policy.write_text(policy.read_text().replace("quarantine", "label"), encoding="utf-8")
    gateway = Gateway(*installation)
    injected = gateway.invoke("notes", {"path": "untrusted.txt"})
    assert injected["status"] == "completed"
    assert injected["output"]["trust"] == "untrusted"
    assert injected["indicators"] == ["instruction_override"]


@pytest.mark.parametrize(
    ("replace", "followup"),
    [
        (("calls: 10", "calls: 1"), "items"),
        (("credits: 20", "credits: 1"), "items"),
    ],
)
def test_session_budgets(installation, replace, followup):
    policy, _ = installation
    policy.write_text(policy.read_text().replace(*replace), encoding="utf-8")
    gateway = Gateway(*installation)
    assert sql(gateway, "DELETE FROM items")["status"] == "denied"
    assert sql(gateway, f"SELECT id FROM {followup}")["reason"] == "session budget exhausted"
    assert sql(Gateway(*installation), "SELECT id FROM items")["status"] == "completed"


def test_duplicate_yaml_is_rejected(installation):
    policy, _ = installation
    policy.write_text(policy.read_text() + "\nversion: 1\n", encoding="utf-8")
    with pytest.raises(ValueError, match="duplicate YAML key"):
        Policy.load(policy)


def test_ledger_head_checkpoint_and_tampering(gateway, installation):
    response = sql(gateway, "SELECT id FROM items")
    events, head = gateway.ledger.verified_events(response["audit"])
    assert head == response["audit"]
    assert [event["event"] for event in events] == ["session_opened", "started", "completed"]
    assert "SELECT" not in str(events)
    _, path = installation
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute("DELETE FROM events WHERE seq = 3")
    with pytest.raises(IntegrityError, match="checkpoint"):
        gateway.ledger.verified_events(head)
    with closing(sqlite3.connect(path)) as connection, connection:
        connection.execute("UPDATE events SET hash = ? WHERE seq = 1", ("0" * 64,))
    with pytest.raises(IntegrityError, match="event 1"):
        gateway.ledger.verified_events()


def test_live_mcp_demo():
    output = []
    anyio.run(run, output.append)
    assert any("DENIED" in line for line in output)
    assert any("status = in_review" in line for line in output)
    assert any("chain verified" in line for line in output)
