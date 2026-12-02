# ADR 003 — Quarantine suspicious output and raise write approval

**Status** Accepted

## Context

Documents and tool results can contain instructions that impersonate a trusted role or ask an agent to ignore its instructions. A later write may be influenced by content returned by a different capability.

## Decision

Scan textual values in successful backend results for role impersonation and instruction overrides. By default, withhold flagged results and record the indicators and output digest. Label mode returns the flagged content with its untrusted designation. Every forwarded backend result is marked untrusted.

Either mode marks the entire MCP session after a detection. All subsequent writes that would otherwise be allowed require human approval for the rest of that session. Existing denials still apply. The ticket binds the review to the same session and exact request.

## Consequences

The session-wide response covers subsequent choices across tools. Pattern matching can flag legitimate instructions and miss novel, encoded or multimodal content. The scan runs after the backend produces a result, so it cannot undo a side effect that has already occurred. Use capability scope, backend permissions and human review as the controls on writes.
