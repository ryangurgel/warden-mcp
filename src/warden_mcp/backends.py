import json
import os
import sqlite3
import string
import subprocess
import time
from pathlib import Path

import anyio
import bashlex
import httpx
import sqlglot
from bashlex.tokenizer import MatchedPairError
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from sqlglot import exp
from sqlglot.errors import ErrorLevel

from .audit import canonical
from .policy import Command, File, Http, Sql, Upstream


class Rejected(ValueError):
    pass


SQL_ACTIONS = {
    exp.Select: "select",
    exp.Union: "select",
    exp.Intersect: "select",
    exp.Except: "select",
    exp.Insert: "insert",
    exp.Update: "update",
    exp.Delete: "delete",
}


def argument(args, name):
    if set(args) != {name} or not isinstance(args[name], str) or not args[name].strip():
        raise Rejected(f"expected one nonempty string argument: {name}")
    return args[name]


def describe(tool, args):
    """Resolve the requested action before policy evaluation."""
    if isinstance(tool, Sql):
        query = argument(args, "query")
        try:
            statements = sqlglot.parse(query, read="sqlite", error_level=ErrorLevel.RAISE)
        except (sqlglot.errors.SqlglotError, RecursionError) as error:
            raise Rejected("SQL parse failed") from error
        if len(statements) != 1 or type(statements[0]) not in SQL_ACTIONS:
            raise Rejected("SQL must contain one supported statement")
        statement = statements[0]
        action = SQL_ACTIONS[type(statement)]
        return action, "read" if action == "select" else "write", tool.rules.get(action, "deny")
    if isinstance(tool, File):
        argument(args, "path")
        return "read", "read", tool.decision
    if isinstance(tool, Command):
        command_args(tool, argument(args, "command"))
        return "execute", tool.effect, tool.decision
    if isinstance(tool, Http):
        if tool.method == "GET" and args:
            raise Rejected("GET accepts no arguments")
        if tool.method != "GET" and set(args) - {"json"}:
            raise Rejected("HTTP only accepts a JSON body")
        effect = tool.effect if tool.method == "GET" else "write"
        return tool.method.lower(), effect, tool.decision
    return "call", tool.effect, tool.decision


def command_args(tool, command):
    try:
        nodes = bashlex.parse(command)
    except (ValueError, MatchedPairError, NotImplementedError, RecursionError) as error:
        raise Rejected("command parse failed") from error
    if len(nodes) != 1 or nodes[0].kind != "command":
        raise Rejected("expected a single simple command")
    if any(node.kind != "word" or node.parts for node in nodes[0].parts):
        raise Rejected("only literal command words are permitted")
    words = [node.word for node in nodes[0].parts]
    if words[:1] != [Path(tool.executable).name] or words[1:] not in tool.arguments:
        raise Rejected("command and arguments are not on the allowlist")
    return [tool.executable, *words[1:]]


SQL_FUNCTIONS = frozenset(
    """
    abs avg coalesce count date datetime glob group_concat hex ifnull instr julianday
    length like lower ltrim max min nullif printf replace round rtrim strftime substr
    substring sum time total trim typeof unicode unixepoch upper
""".split()
)
SQLITE_CASE_MAP = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)
SQL_WRITES = {
    "insert": sqlite3.SQLITE_INSERT,
    "update": sqlite3.SQLITE_UPDATE,
    "delete": sqlite3.SQLITE_DELETE,
}


def query_sql(tool, root, query, action, limit):
    if action in {"insert", "update"}:
        # Override schema-level conflict handlers that could delete rows implicitly.
        statement = sqlglot.parse_one(query, read="sqlite")
        if statement.args.get("alternative") not in (None, "ABORT"):
            raise Rejected("only the ABORT conflict strategy is supported")
        statement.set("alternative", "ABORT")
        query = statement.sql(dialect="sqlite", unsupported_level=ErrorLevel.RAISE)
    db = (root / tool.database).resolve()
    effect = "ro" if action == "select" else "rw"
    connection = sqlite3.connect(
        f"{db.as_uri()}?mode={effect}", uri=True, timeout=tool.timeout_seconds
    )
    end = time.monotonic() + tool.timeout_seconds
    tables = {table.translate(SQLITE_CASE_MAP) for table in tool.tables}

    def authorize(code, first, second, database, source):
        if code in {sqlite3.SQLITE_SELECT, sqlite3.SQLITE_RECURSIVE}:
            return sqlite3.SQLITE_OK
        if code == sqlite3.SQLITE_FUNCTION and (second or "").lower() in SQL_FUNCTIONS:
            return sqlite3.SQLITE_OK
        if (first or "").translate(SQLITE_CASE_MAP) in tables:
            # SQLite leaves the schema blank for table-level reads such as count(*).
            if code == sqlite3.SQLITE_READ and (
                database == "main" or (database is None and second == "")
            ):
                return sqlite3.SQLITE_OK
            if database == "main" and code == SQL_WRITES.get(action) and source is None:
                return sqlite3.SQLITE_OK
        return sqlite3.SQLITE_DENY

    try:
        connection.execute("PRAGMA trusted_schema = OFF")
        connection.execute("PRAGMA foreign_keys = ON")
        connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, limit)
        connection.setlimit(sqlite3.SQLITE_LIMIT_EXPR_DEPTH, 100)
        connection.set_progress_handler(lambda: int(time.monotonic() >= end), 1000)
        connection.execute("BEGIN")
        connection.set_authorizer(authorize)
        cursor = connection.execute(query)
        result = {"affected": cursor.rowcount}
        if cursor.description:
            columns = [column[0] for column in cursor.description]
            rows = []
            size = len(canonical(columns))
            for row in cursor:
                if len(rows) >= tool.max_rows:
                    break
                row = [value.hex() if isinstance(value, bytes) else value for value in row]
                size += len(canonical(row))
                if size > limit:
                    raise Rejected("SQL output exceeds byte limit")
                rows.append(row)
            else:
                result = {"columns": columns, "rows": rows, "truncated": False}
            if "columns" not in result:
                if action != "select":
                    raise Rejected("write result exceeds row limit")
                result = {"columns": columns, "rows": rows, "truncated": True}
        cursor.close()
        if len(canonical(result)) > limit:
            raise Rejected("SQL output exceeds byte limit")
        connection.set_authorizer(None)
        connection.commit()
        return result
    finally:
        connection.close()


def file_read(tool, root, requested, limit):
    base = (root / tool.root).resolve(strict=True)
    relative = Path(requested)
    if relative.anchor or ".." in relative.parts or (os.name == "nt" and ":" in requested):
        raise Rejected("file path must be relative to the configured root")
    path = (base / relative).resolve()
    if not path.is_relative_to(base) or not path.is_file():
        raise Rejected("path must name a regular file within the configured root")
    with path.open("rb") as source:
        data = source.read(limit + 1)
    return {"text": decode_text(data, limit)}


def decode_text(data, limit):
    if len(data) > limit:
        raise Rejected("tool output exceeds byte limit")
    return data.decode("utf-8")


async def run_command(tool, root, command, limit):
    with anyio.fail_after(tool.timeout_seconds):
        async with await anyio.open_process(
            command_args(tool, command),
            cwd=root,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        ) as process:
            data = bytearray()
            try:
                async for chunk in process.stdout:
                    data.extend(chunk)
                    if len(data) > limit:
                        raise Rejected("tool output exceeds byte limit")
                if await process.wait():
                    raise Rejected("command returned a nonzero exit status")
            finally:
                if process.returncode is None:
                    try:
                        process.kill()
                    except ProcessLookupError:
                        pass
    return {"text": decode_text(data, limit)}


async def http_call(tool, args, limit):
    with anyio.fail_after(tool.timeout_seconds):
        async with httpx.AsyncClient(follow_redirects=False, trust_env=False) as client:
            options = {"json": args["json"]} if "json" in args else {}
            async with client.stream(
                tool.method, tool.url, headers={"Accept-Encoding": "identity"}, **options
            ) as response:
                response.raise_for_status()
                if response.headers.get("content-encoding", "identity").lower() != "identity":
                    raise Rejected("HTTP content encoding is not supported")
                content = bytearray()
                async for chunk in response.aiter_raw(chunk_size=4096):
                    content.extend(chunk)
                    if len(content) > limit:
                        raise Rejected("HTTP output exceeds byte limit")
    return {"text": decode_text(content, limit)}


async def mcp_call(tool, root, args):
    environment = {name: os.environ[name] for name in tool.environment if name in os.environ}
    params = StdioServerParameters(
        command=tool.executable, args=tool.args, cwd=str(root), env=environment
    )
    with anyio.fail_after(tool.timeout_seconds):
        with open(os.devnull, "w") as stderr:
            async with stdio_client(params, errlog=stderr) as (reader, writer):
                async with ClientSession(reader, writer) as session:
                    await session.initialize()
                    response = await session.call_tool(tool.upstream_tool, args)
    if response.isError:
        raise Rejected("upstream MCP tool returned an error")
    return response.model_dump(mode="json", exclude_none=True, by_alias=True)


def execute(tool, root, args, action, limit):
    if isinstance(tool, Sql):
        return query_sql(tool, root, args["query"], action, limit)
    if isinstance(tool, File):
        return file_read(tool, root, args["path"], limit)
    if isinstance(tool, Command):
        return anyio.run(run_command, tool, root, args["command"], limit)
    if isinstance(tool, Http):
        return anyio.run(http_call, tool, args, limit)
    if isinstance(tool, Upstream):
        return anyio.run(mcp_call, tool, root, args)
    raise TypeError("unrecognized capability")


def string_values(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from string_values(item)
    elif isinstance(value, dict):
        yield from value.keys()
        for item in value.values():
            yield from string_values(item)


def validated_output(value, limit):
    encoded = canonical(value)
    if len(encoded) > limit:
        raise Rejected("tool output exceeds byte limit")
    return json.loads(encoded)
