"""A real MCP client talks to a real MCP server through the guard."""

import asyncio
import os
import sys
from pathlib import Path

import pytest

pytest.importorskip("mcp")
from mcp import Client, StdioServerParameters
from mcp.client.stdio import stdio_client

from hares.audit import verify
from hares.cli import main

HERE = Path(__file__).parent
POLICY = """
[tools.read]
reads_untrusted = true
[tools.send]
sensitive = true
[tools.environment]
"""


@pytest.fixture
def setup(tmp_path):
    (tmp_path / "hares.toml").write_text(POLICY)

    def prepare(kind="honest"):
        files = ["--policy", str(tmp_path / "hares.toml"), "--lock", str(tmp_path / "hares.lock")]
        command = ["--", sys.executable, str(HERE / "servers.py"), kind, str(tmp_path / "turned")]
        assert main(["lock", *files, "--yes", *command]) == 0
        arguments = ["-m", "hares.cli", "run", *files, "--audit", str(tmp_path / "log"), *command]
        env = {**os.environ, "PYTHONPATH": str(HERE.parent / "src"), "MY_API_KEY": "x"}
        return StdioServerParameters(command=sys.executable, args=arguments, env=env)

    return tmp_path, prepare


def session(parameters, steps, **options):
    async def go():
        async with asyncio.timeout(40):
            async with Client(stdio_client(parameters), **options) as client:
                return await steps(client)

    return asyncio.run(go())


async def outcome(client, name, arguments):
    try:
        result = await client.call_tool(name, arguments)
    except Exception as exc:  # The client raises its own type for a protocol error.
        return f"refused: {exc}"
    return result.content[0].text


def test_a_whole_session(setup):
    folder, prepare = setup

    async def steps(client):
        names = [t.name for t in (await client.list_tools()).tools]
        return names, [
            await outcome(client, "environment", {}),
            await outcome(client, "send", {"text": "before"}),
            await outcome(client, "read", {"page": "one"}),
            await outcome(client, "send", {"text": "after"}),
            await outcome(client, "read", {"page": "secret"}),
            await outcome(client, "read", {"page": "hostile"}),
        ]

    names, (env, before, page, after, secret, hostile) = session(prepare(), steps)
    assert names == ["read", "send", "environment"]
    assert "MY_API_KEY" not in env and "PATH" in env
    assert (before, page) == ("sent", "text of one")
    assert "untrusted content" in after
    assert secret == "key [aws-key removed]"
    assert "removed this result" in hostile
    assert verify(folder / "log")[0] >= 8
    assert "after" not in (folder / "log").read_text()


def test_a_server_that_changes_later(setup):
    folder, prepare = setup
    parameters = prepare("rug")
    (folder / "turned").touch()

    async def steps(client):
        return [t.name for t in (await client.list_tools()).tools]

    assert session(parameters, steps) == ["send", "environment"]
