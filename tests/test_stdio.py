"""MCP_TRANSPORT=stdio: the server runs as a subprocess speaking MCP over
stdin/stdout. Runs with no NSM tenant and no credentials: listing tools never
touches the network, and the background sweep is switched off."""
from __future__ import annotations

import asyncio
import os
import subprocess
import sys

import pytest
from fastmcp import Client
from fastmcp.client.transports import StdioTransport

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _transport(profile: str) -> StdioTransport:
    env = {k: v for k, v in os.environ.items()
           if not k.startswith(("MSW_", "NSM_", "MCP_"))}
    env.update({"MCP_TRANSPORT": "stdio", "MCP_TOOL_PROFILE": profile,
                "SWEEP_ENABLED": "0"})
    return StdioTransport(command=sys.executable, args=["-u", "server.py"],
                          env=env, cwd=ROOT)


async def _list(profile: str) -> list[str]:
    async with Client(_transport(profile)) as client:
        return sorted(t.name for t in await client.list_tools())


@pytest.mark.parametrize("profile,count", [("full", 46), ("compact", 6)])
def test_stdio_lists_tools_without_credentials(profile, count):
    names = asyncio.run(_list(profile))
    assert len(names) == count


def test_unknown_transport_refuses_to_start():
    env = dict(os.environ, MCP_TRANSPORT="sse")
    run = subprocess.run([sys.executable, "server.py"], cwd=ROOT, env=env,
                         capture_output=True, text=True, timeout=60)
    assert run.returncode != 0
    assert "MCP_TRANSPORT must be" in run.stderr


def test_stdio_logs_go_to_stderr(monkeypatch, capsys):
    import importlib
    monkeypatch.setenv("MCP_TRANSPORT", "stdio")
    monkeypatch.setenv("MCP_TOOL_PROFILE", "full")
    sys.modules.pop("server", None)
    sys.path.insert(0, ROOT)
    server = importlib.import_module("server")
    server._emit({"event": "probe"})
    out = capsys.readouterr()
    assert out.out == ""
    assert '"probe"' in out.err
    sys.modules.pop("server", None)
