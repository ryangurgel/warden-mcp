import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from warden_mcp.gateway import Gateway, decide

EXAMPLES = Path(__file__).resolve().parents[1] / "examples"
UPDATE = "UPDATE ledger_entries SET review_status = 'reviewed' WHERE entry_id = 1001"


@pytest.fixture
def example(tmp_path):
    directory = tmp_path / "examples"
    directory.mkdir()
    policy = shutil.copyfile(EXAMPLES / "finance_policy.yaml", directory / "finance_policy.yaml")
    state = tmp_path / ".warden"
    seed_command = [
        sys.executable,
        str(EXAMPLES / "seed_finance.py"),
        "--database",
        str(state / "finance.sqlite"),
    ]
    subprocess.run(seed_command, check=True, capture_output=True, timeout=20)
    return Gateway(policy, state / "finance-audit.sqlite"), seed_command


def rows(response):
    assert response["status"] == "completed"
    return response["output"]["content"]["rows"]


def review_status(gateway):
    return rows(
        gateway.invoke(
            "ledger_review",
            {"query": "SELECT review_status FROM ledger_entries WHERE entry_id = 1001"},
        )
    )


def test_synthetic_finance_review(example):
    gateway, seed_command = example
    invoices = gateway.invoke(
        "invoice_read",
        {"query": "SELECT invoice_id, currency, amount_minor FROM invoices ORDER BY invoice_id"},
    )
    assert rows(invoices) == [["SYN-INV-001", "BRL", 125_000], ["SYN-INV-002", "BRL", 87_500]]

    arguments = {"query": UPDATE}
    pending = gateway.invoke("ledger_review", arguments)
    assert pending["status"] == "approval_required"
    assert review_status(gateway) == [["pending"]]
    ticket = pending["approval_id"]
    assert decide(
        gateway.ledger,
        ticket,
        True,
        lambda review: review["capability"] == "ledger_review" and review["arguments"] == arguments,
    )
    assert gateway.invoke("ledger_review", arguments, ticket)["status"] == "completed"
    assert gateway.invoke("ledger_review", arguments, ticket)["status"] == "denied"

    subprocess.run(seed_command, check=True, capture_output=True, timeout=20)
    assert review_status(gateway) == [["reviewed"]]


@pytest.mark.parametrize(
    ("capability", "arguments", "status"),
    [
        ("ledger_review", {"query": "DELETE FROM ledger_entries WHERE entry_id = 1001"}, "denied"),
        (
            "invoice_read",
            {"query": "DELETE FROM invoices WHERE invoice_id = 'SYN-INV-001'"},
            "denied",
        ),
        ("invoice_read", {"query": "UPDATE invoices SET amount_minor = 1"}, "denied"),
        ("invoice_read", {"query": "SELECT review_status FROM main.ledger_entries"}, "failed"),
        ("ledger_review", {"query": "SELECT supplier FROM main.invoices"}, "failed"),
        ("ledger_review", {"query": f"SELECT 1; {UPDATE}"}, "denied"),
        ("ledger_review", {"query": UPDATE, "approval_id": "synthetic"}, "denied"),
        ("ledger_review", {"query": [UPDATE]}, "denied"),
    ],
)
def test_finance_capabilities_reject_out_of_scope_operations(
    example, capability, arguments, status
):
    gateway, _ = example
    assert gateway.invoke(capability, arguments)["status"] == status
    assert review_status(gateway) == [["pending"]]
