# warden-mcp

**Zero-Trust Policy Firewall & Audit Proxy for AI Agents and MCP Servers**

Put a default-deny policy between your MCP client and SQLite, local documents, fixed HTTPS endpoints, allowlisted commands, or selected tools on trusted upstream MCP servers.

![Warden architecture and live terminal demo showing quarantine, a denied SQL update and a verified audit chain](docs/demo.gif)

The demo runs a real MCP client against the gateway over stdio. Its deterministic client reads a document containing an instruction override, then submits a scripted write attempt. Warden quarantines the document, blocks the update, reads back the original row and verifies the audit chain.

## Quick start

Requires Python 3.11 or later and [uv](https://docs.astral.sh/uv/).

```sh
uv sync --locked
uv run --locked warden-mcp demo
uv run --locked python examples/seed.py
uv run --locked warden-mcp serve --policy examples/policy.yaml --ledger .warden/audit.sqlite
```

Run `serve` from an MCP client as a stdio subprocess. Replace the example directory with the absolute path to this checkout. Example configuration for clients that use `mcpServers`:

```json
{
  "mcpServers": {
    "warden": {
      "command": "uv",
      "args": [
        "--directory", "/absolute/path/to/warden-mcp",
        "run", "--locked", "warden-mcp", "serve",
        "--policy", "examples/policy.yaml",
        "--ledger", ".warden/audit.sqlite"
      ]
    }
  }
}
```

Call `catalog` to see the configured capability names and kinds. The `invoke` tool takes `capability`, `arguments`, and an optional `approval_id`. These examples work with the seeded policy:

```json
{"capability":"documents","arguments":{"path":"handoff.txt"}}
{"capability":"inventory","arguments":{"query":"SELECT status FROM items WHERE id = 7"}}
{"capability":"inventory","arguments":{"query":"UPDATE items SET status = 'reviewed' WHERE id = 7"}}
```

The update returns `approval_required` and a ticket. From a trusted terminal with access to the same ledger, review the arguments and type `approve` at the prompt. Use `reject` to decline. Resubmit the same capability and arguments with `approval_id` on the original MCP connection. Tickets expire, are scoped to the session, policy and exact JSON arguments, and can start execution once. Both submissions count toward the session budget.

```sh
uv run --locked warden-mcp approve --ledger .warden/audit.sqlite TICKET
uv run --locked warden-mcp verify --ledger .warden/audit.sqlite
uv run --locked warden-mcp replay --ledger .warden/audit.sqlite --session SESSION_ID
```

## Policy and controls

[The example policy](examples/policy.yaml) allows document reads and SQLite `SELECT`, requires approval for `UPDATE`, and denies `INSERT` and `DELETE`. Missing SQL rules default to deny. Operator-controlled relative paths resolve from the policy directory. Edit the YAML and restart the server to apply changes.

| Kind | Input | Controls |
| --- | --- | --- |
| `sql` | `{"query":"…"}` | SQLGlot parses one SQLite statement. SQLite independently applies a table and function allowlist through its authorizer. Read access uses a read-only connection. |
| `file` | `{"path":"…"}` | Bounded UTF-8 reads inside a resolved root. Keep that root and its parent directories outside the agent's write access. |
| `command` | `{"command":"…"}` | Bash AST for syntax review on all platforms. Warden executes a configured absolute binary with an exact allowlisted argument vector and without a shell. Use a trusted binary with bounded runtime and no background children. |
| `http` | `{}` for GET, optional `{"json":…}` otherwise | One configured HTTPS URL and method, certificate verification, no redirects or inherited HTTP proxies. Configure sites you trust. Methods other than GET are always classified as writes. |
| `mcp` | Upstream tool argument object | A configured local executable is launched over stdio for each call. Warden routes to one configured upstream tool and applies policy to the operator-declared effect. |

Additional YAML capability examples, with paths to be supplied by the operator:

```yaml
  version_check:
    kind: command
    executable: /absolute/path/to/git
    arguments: [[--version]]
    effect: read
    decision: allow
  published_status:
    kind: http
    url: https://example.org/status
    method: GET
    effect: read
    decision: allow
  remote_summary:
    kind: mcp
    executable: /absolute/path/to/upstream-server
    args: []
    upstream_tool: summarize
    effect: read
    decision: approval
```

- **Untrusted content.** Text values from backends are scanned for instruction override and role impersonation patterns. Quarantine withholds the response and marks the session. In `label` mode, the response is returned as untrusted alongside the detection. Any detection raises otherwise permitted writes to human approval for the rest of the session. Heuristics can miss novel, encoded or multimodal instructions.
- **Budgets.** One stdio process is one session. Warden serializes invocations, counts attempts including policy denials and charges configured integer credits per capability. Credits represent operator-defined weights. Budget state resets when the client starts a fresh process. The client host controls process creation.
- **Audit and replay.** A SQLite ledger chains canonical JSON events with SHA-256. Execution is logged before a backend can act. A crash may leave a started event without a terminal outcome. Replay verifies and prints recorded events without executing tools. The events contain input/output hashes and decision metadata. Pending approval records contain raw arguments for operator review. Warden clears them after a decision or when a later approval operation or server startup cleans up expired tickets. Give the ledger directory OS-level access controls and use `verify --expected-head HASH` with a separately retained, current checkpoint to detect truncation or a rewritten chain.

## Trust boundary

Run Warden under an account the agent cannot impersonate. Protect policy, ledger, approval CLI, trusted executables and backend access independently using OS controls. An MCP client that can reach the same database, filesystem, endpoints or tools directly can bypass the gateway. SQLite files and configured upstreams are trusted operator assets. Upstream tools and command binaries can perform side effects according to their own permissions. The gateway scopes access to configured capabilities, with no row-level SQL policy, MCP resource or prompt forwarding, or native model billing integration. Store the ledger on local storage. For HTTP or MCP actions whose response failed, review the upstream outcome before retrying.

## Development

```sh
uv sync --locked
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked pytest
uv build
```

Regenerate the checked-in 8-second cover from the live demo with `uv run --locked python scripts/render_demo.py`. See [SECURITY.md](SECURITY.md) for reporting guidance. Released under the [MIT License](LICENSE).
