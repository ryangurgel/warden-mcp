import json
import subprocess
import sys
from pathlib import Path

import httpx
import pytest

from warden_mcp.gateway import Gateway


def extend(installation, name, settings):
    policy, _ = installation
    with policy.open("a", encoding="utf-8") as stream:
        stream.write(f"\n  {name}:\n")
        for key, value in settings.items():
            stream.write(f"    {key}: {json.dumps(value)}\n")
    return Gateway(*installation)


def test_command_ast_and_exact_arguments(installation):
    gateway = extend(
        installation,
        "python_version",
        {
            "kind": "command",
            "effect": "read",
            "decision": "allow",
            "executable": sys.executable,
            "arguments": [["-V"]],
        },
    )
    executable = Path(sys.executable).name

    def invoke(command):
        return gateway.invoke("python_version", {"command": command})

    assert invoke(f"{executable} -V")["output"]["content"]["text"].startswith("Python ")
    for command in [
        f"{executable} -V > report",
        f"{executable} -V | {executable} -V",
        f"{executable} -V; {executable} -V",
        f"{executable} -V $(echo test)",
        f"{executable} --help",
        f"{executable} '",
    ]:
        assert invoke(command)["status"] == "denied"


def test_fixed_http_capability(installation, monkeypatch):
    seen = []
    real_client = httpx.AsyncClient

    def handler(request):
        seen.append((request.method, str(request.url)))
        return httpx.Response(302, headers={"Location": "https://example.com/unconfigured"})

    def client(**options):
        assert options == {"follow_redirects": False, "trust_env": False}
        return real_client(transport=httpx.MockTransport(handler), **options)

    monkeypatch.setattr("warden_mcp.backends.httpx.AsyncClient", client)
    gateway = extend(
        installation,
        "status",
        {
            "kind": "http",
            "url": "https://example.org/status",
            "decision": "allow",
            "effect": "read",
        },
    )
    assert gateway.invoke("status", {"url": "https://example.com"})["status"] == "denied"
    assert gateway.invoke("status", {})["status"] == "failed"
    assert seen == [("GET", "https://example.org/status")]


def test_configured_mcp_upstream(installation):
    policy, _ = installation
    fixture = policy.parent / "upstream.py"
    fixture.write_text(
        "from mcp.server.fastmcp import FastMCP\n"
        'server = FastMCP("fixture")\n'
        "@server.tool()\n"
        "def summary(text: str) -> dict[str, str]:\n"
        '    return {"summary": text.upper()}\n'
        'server.run(transport="stdio")\n',
        encoding="utf-8",
    )
    gateway = extend(
        installation,
        "summary",
        {
            "kind": "mcp",
            "executable": sys.executable,
            "args": [str(fixture)],
            "upstream_tool": "summary",
            "effect": "read",
            "decision": "allow",
            "timeout_seconds": 15,
        },
    )
    response = gateway.invoke("summary", {"text": "demo"})
    assert response["status"] == "completed"
    assert response["output"]["content"]["structuredContent"] == {"summary": "DEMO"}


@pytest.mark.parametrize("command", ["verify", "replay"])
def test_audit_cli(gateway, installation, command):
    completed = gateway.invoke("inventory", {"query": "SELECT count(*) FROM items"})
    assert completed["status"] == "completed"
    path = installation[1]
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "warden_mcp.cli",
            command,
            "--ledger",
            str(path),
            "--expected-head",
            completed["audit"],
        ],
        text=True,
        capture_output=True,
        check=True,
        timeout=30,
    )
    if command == "verify":
        assert "Verified 3 event(s)" in result.stdout
    else:
        events = [json.loads(line) for line in result.stdout.splitlines()]
        assert [event["event"] for event in events] == ["session_opened", "started", "completed"]
