import argparse
import json
import logging
import sqlite3
import sys
from pathlib import Path

import anyio
import yaml

from .audit import IntegrityError, Ledger
from .gateway import Gateway, decide
from .server import build_server


def main():
    # SQLGlot fallback warnings include user-supplied query text.
    logging.getLogger("sqlglot").setLevel(logging.ERROR)
    parser = argparse.ArgumentParser(prog="warden-mcp")
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve", help="run the MCP server over stdio")
    serve.add_argument("--policy", type=Path, required=True)
    serve.add_argument("--ledger", type=Path, required=True)
    for name, explanation in [
        ("verify", "verify the audit chain"),
        ("replay", "print verified events without executing tools"),
        ("approve", "review and approve a pending request interactively"),
        ("reject", "review and reject a pending request interactively"),
    ]:
        child = commands.add_parser(name, help=explanation)
        child.add_argument("--ledger", type=Path, required=True)
        if name in {"verify", "replay"}:
            child.add_argument("--expected-head")
        if name == "replay":
            child.add_argument("--session")
        if name in {"approve", "reject"}:
            child.add_argument("ticket")
    commands.add_parser("demo", help="run a local end-to-end MCP demonstration")
    args = parser.parse_args()
    try:
        if args.command == "demo":
            from .demo import run

            anyio.run(run)
        elif args.command == "serve":
            args.ledger.parent.mkdir(parents=True, exist_ok=True)
            build_server(Gateway(args.policy, args.ledger)).run(transport="stdio")
        else:
            if not args.ledger.is_file():
                raise ValueError(f"ledger does not exist: {args.ledger}")
            ledger = Ledger(args.ledger)
            expected = getattr(args, "expected_head", None)
            events, head = ledger.verified_events(expected)
            if args.command == "verify":
                print(f"Verified {len(events)} event(s)  head {head}")
            elif args.command == "replay":
                for event in events:
                    if args.session is None or event["session"] == args.session:
                        print(json.dumps(event, ensure_ascii=True))
            else:
                if not sys.stdin.isatty():
                    raise ValueError("an interactive terminal is required")
                return (
                    0
                    if decide(
                        ledger,
                        args.ticket,
                        args.command == "approve",
                        lambda payload: confirm(payload, args.command),
                    )
                    else 1
                )
    except (ValueError, OSError, sqlite3.Error, yaml.YAMLError, IntegrityError) as error:
        print(f"warden-mcp: {error}", file=sys.stderr)
        return 1
    return 0


def confirm(payload, command):
    # Escape control characters from untrusted input before displaying it in a terminal.
    print(json.dumps(payload, indent=2, ensure_ascii=True))
    try:
        return input(f"Type {command} to confirm: ").strip() == command
    except EOFError:
        return False


if __name__ == "__main__":
    raise SystemExit(main())
