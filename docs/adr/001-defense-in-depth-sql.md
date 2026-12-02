# ADR 001 — Layer SQLite authorization

**Status** Accepted

## Context

Warden accepts SQL from MCP clients. The gateway needs an operation to evaluate before requesting approval. SQLite is the authority on which table access and operations the statement actually requires.

## Decision

1. Parse exactly one statement in the SQLite dialect with SQLGlot. Classify supported AST roots as `select`, `insert`, `update` or `delete` and resolve the configured rule before execution. [SQLGlot parser documentation](https://sqlglot.com/sqlglot.html#sqlglot.parse)
2. Install SQLite's native authorizer on the connection. During statement preparation, it checks engine-reported actions against the table scope, function allowlist and authorized write operation. [SQLite authorizer](https://www.sqlite.org/c3ref/set_authorizer.html)
3. Open the configured database with `mode=ro` for reads. For a permitted write, open the existing database in read-write mode and keep the authorizer active during execution. [SQLite URI modes](https://www.sqlite.org/uri.html)

## Consequences

SQLGlot provides an operation for policy and audit. The authorizer enforces scope at the engine, even when a query has a supported root. The read-only connection independently protects the database from persistent writes on the read path. This keeps the backend specific to SQLite and grants access at table and operation granularity. Operators control the database file and schema.
