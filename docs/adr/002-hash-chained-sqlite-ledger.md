# ADR 002 — Chain audit events in local SQLite

**Status** Accepted

## Context

Operators need an ordered record of policy decisions and execution attempts across sessions. The gateway should keep the audit store and the one-time approval state consistent without a separate service.

## Decision

Store events in local SQLite. Each event includes a sequence number and the previous event's SHA-256 hash. Hash the canonical JSON payload to derive the new head. A write transaction serializes appends and can consume an approval ticket in the same commit as the `started` event.

Commit `started` before invoking the backend. Append the result separately. Replay verifies the chain and prints the recorded events.

## Consequences

A crash can leave `started` as the last event for an attempt. It establishes that the gateway authorized execution and called or was about to call the backend. Inspect the backend before retrying an uncertain write.

Save the head reported by `warden-mcp verify --ledger PATH` in a separate trusted location. For that same snapshot, `warden-mcp verify --ledger PATH --expected-head HASH` compares the final verified hash with the saved checkpoint. Truncating the tail or rebuilding the chain changes that hash. A legitimate append also advances the head. Protect the ledger directory with OS permissions because a writable local ledger can be replaced and rehashed.
