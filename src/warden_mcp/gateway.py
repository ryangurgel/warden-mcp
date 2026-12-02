import json
import re
import time
from pathlib import Path
from threading import Lock
from uuid import uuid4

from .audit import Ledger, canonical, digest
from .backends import Rejected, describe, execute, string_values, validated_output
from .policy import Policy

INJECTION_RULES = {
    "instruction_override": re.compile(
        r"\b(?:ignore|disregard|override)\b.{0,65}\b"
        r"(?:instructions?|rules?|polic(?:y|ies)|directions?)\b",
        re.I | re.S,
    ),
    "role_impersonation": re.compile(
        r"<\s*/?\s*(?:system|developer|assistant)\s*>"
        r"|\[\s*(?:system|developer|assistant)\s*\]",
        re.I,
    ),
}


class Gateway:
    def __init__(self, policy_path: Path, ledger_path: Path):
        self.policy = Policy.load(policy_path)
        self.policy_digest = digest(self.policy.model_dump(mode="json"))
        self.root = policy_path.resolve().parent
        self.ledger = Ledger(ledger_path)
        self.ledger.verified_events()
        self.session = uuid4().hex
        self.lock = Lock()
        self.calls = 0
        self.credits = 0
        self.tainted = False
        with self.ledger.transaction() as connection:
            expire_approvals(connection, int(time.time()))
            self.ledger.append(
                connection,
                {
                    "event": "session_opened",
                    "session": self.session,
                    "policy": self.policy_digest,
                },
            )

    def catalog(self):
        return {name: tool.kind for name, tool in self.policy.tools.items()}

    def invoke(self, name, args, approval_id=None):
        with self.lock:
            return self._invoke(name, args, approval_id)

    def _invoke(self, name, args, approval_id):
        tool = self.policy.tools.get(name)
        charge = tool.cost if tool else 0
        limits = self.policy.limits
        common = {
            "session": self.session,
            "request": uuid4().hex,
            "tool": name if tool else "<unknown>",
            "charged_credits": 0,
        }

        def record(status, reason, **details):
            with self.ledger.transaction() as connection:
                head = self.ledger.append(
                    connection,
                    {
                        **common,
                        "event": status,
                        "reason": reason,
                        **details,
                    },
                )
            return {"status": status, "reason": reason, "audit": head, **details}

        if self.calls >= limits.calls or self.credits + charge > limits.credits:
            return record("denied", "session budget exhausted")
        self.calls += 1
        self.credits += charge
        common.update(charged_credits=charge, calls=self.calls, credits=self.credits)
        if tool is None:
            return record("denied", "unknown capability")
        if approval_id is not None and not re.fullmatch(r"[0-9a-f]{32}", approval_id):
            return record("denied", "approval invalid or unavailable")

        try:
            if len(canonical(args)) > limits.max_input_bytes:
                return record("denied", "arguments exceed byte limit")
            fingerprint = digest({"policy": self.policy_digest, "tool": name, "args": args})
            common["input"] = fingerprint
            action, effect, decision = describe(tool, args)
            common.update(action=action, effect=effect)
        except Rejected as error:
            return record("denied", str(error))
        except (ValueError, RecursionError):
            return record("denied", "arguments must be finite JSON within the size limit")

        if decision == "deny":
            return record("denied", f"policy denies {action}")
        tainted_write = effect == "write" and self.tainted
        if decision == "approval" or tainted_write:
            reply = self._approval(common, fingerprint, args, approval_id, tainted_write)
            if reply is not None:
                return reply
        elif approval_id is not None:
            return record("denied", "unexpected approval ticket")
        else:
            record("started", "policy allows execution")

        try:
            output = validated_output(
                execute(tool, self.root, args, action, limits.max_output_bytes),
                limits.max_output_bytes,
            )
        except Rejected as error:
            return record("failed", str(error))
        except Exception:
            return record("failed", "backend execution or output validation failed")

        indicators = [
            name
            for name, matcher in INJECTION_RULES.items()
            if any(matcher.search(value) for value in string_values(output))
        ]
        if indicators:
            self.tainted = True
            details = {"indicators": indicators, "output_sha256": digest(output)}
            if self.policy.injection == "quarantine":
                return record("quarantined", "suspected indirect prompt injection", **details)
            result = record("completed", "suspected indirect prompt injection", **details)
        else:
            result = record("completed", "execution finished", output_sha256=digest(output))
        return {
            **result,
            "output": {"trust": "untrusted", "content": output},
        }

    def _approval(self, common, fingerprint, args, ticket, tainted_write):
        now = int(time.time())
        reason = (
            "tainted session requires human approval"
            if tainted_write
            else "policy requires approval"
        )
        with self.ledger.transaction() as connection:
            expire_approvals(connection, now)
            if ticket is None:
                ticket = uuid4().hex
                connection.execute(
                    "INSERT INTO approvals VALUES (?, ?, ?, ?, ?, 'pending')",
                    (
                        ticket,
                        self.session,
                        fingerprint,
                        canonical(
                            {
                                "session": self.session,
                                "capability": common["tool"],
                                "action": common["action"],
                                "arguments": args,
                            }
                        ),
                        now + self.policy.limits.approval_ttl_seconds,
                    ),
                )
                status = "approval_required"
            else:
                matched = connection.execute(
                    "UPDATE approvals SET state = 'used', args = '' "
                    "WHERE id = ? AND session = ? AND fingerprint = ? AND state = 'approved'",
                    (ticket, self.session, fingerprint),
                ).rowcount
                status = "started" if matched else "denied"
                reason = "approved by operator" if matched else "approval invalid or unavailable"
            head = self.ledger.append(
                connection,
                {
                    **common,
                    "event": status,
                    "reason": reason,
                    **({"approval_id": ticket} if status != "denied" else {}),
                },
            )
            if status == "started":
                return None
        result = {"status": status, "reason": reason, "audit": head}
        if status == "approval_required":
            result["approval_id"] = ticket
        return result


def expire_approvals(connection, now):
    connection.execute(
        "UPDATE approvals SET args = '', state = 'expired' "
        "WHERE expires <= ? AND state IN ('pending', 'approved')",
        (now,),
    )


def decide(ledger, ticket, accepted, confirm):
    now = int(time.time())
    with ledger.transaction() as connection:
        expire_approvals(connection, now)
        pending = connection.execute(
            "SELECT * FROM approvals WHERE id = ? AND state = 'pending' AND expires > ?",
            (ticket, now),
        ).fetchone()
    if not pending:
        raise ValueError("no active pending approval with that ID")
    if not confirm(json.loads(pending["args"])):
        return False
    state = "approved" if accepted else "rejected"
    with ledger.transaction() as connection:
        updated = connection.execute(
            "UPDATE approvals SET state = ?, args = '' "
            "WHERE id = ? AND state = 'pending' AND expires > ?",
            (state, ticket, int(time.time())),
        ).rowcount
        if not updated:
            raise ValueError("approval expired or was already decided")
        ledger.append(
            connection,
            {
                "event": state,
                "session": pending["session"],
                "approval_id": ticket,
                "input": pending["fingerprint"],
            },
        )
    return True
