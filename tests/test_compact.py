"""Compact tool profile (MCP_TOOL_PROFILE=compact). Runs with no NSM tenant:
importing server never touches the network, and dispatch is checked by
replacing the full-profile functions with recorders."""
from __future__ import annotations

import asyncio
import importlib
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

MANIFEST_CEILING_TOKENS = 5000


def _load(profile: str):
    os.environ["MCP_TOOL_PROFILE"] = profile
    for name in ("server", "compact"):
        sys.modules.pop(name, None)
    return importlib.import_module("server")


def _tools(server):
    return asyncio.run(server.mcp.list_tools())


@pytest.fixture
def full():
    return _load("full")


@pytest.fixture
def compact_server():
    yield _load("compact")
    os.environ.pop("MCP_TOOL_PROFILE", None)


def test_full_profile_is_unchanged(full):
    names = {t.name for t in _tools(full)}
    assert len(names) == 46
    assert not any(n.startswith("sonicwall_") for n in names)


def test_compact_profile_surface(compact_server):
    names = {t.name for t in _tools(compact_server)}
    assert names == {"sonicwall_fleet", "sonicwall_site", "sonicwall_changes",
                     "sonicwall_telemetry", "sonicwall_hosts", "sonicwall_help"}


def test_compact_manifest_fits_ceiling(compact_server):
    payload = json.dumps([
        {"name": t.name, "description": t.description or "", "inputSchema": t.parameters}
        for t in _tools(compact_server)
    ])
    # Same pessimistic estimate NetClaw's manifest tests use (3.4 chars/token).
    assert len(payload) / 3.4 <= MANIFEST_CEILING_TOKENS


def test_every_full_tool_is_reachable_exactly_once(full):
    import compact
    full_names = {t.name for t in _tools(full)}
    mapped = [fn for reports in compact.GROUPS.values() for fn, _ in reports.values()]
    assert sorted(mapped) == sorted(full_names)


def test_compact_schemas_are_single_primitive_types(compact_server):
    for t in _tools(compact_server):
        for name, prop in t.parameters.get("properties", {}).items():
            assert prop.get("type") in ("string", "integer"), (t.name, name, prop)


def _call(server, tool, **args):
    return asyncio.run(server.mcp.call_tool(tool, args))


def _record(monkeypatch, server, fn_name):
    seen = {}
    original = getattr(server, fn_name)

    def recorder(**kwargs):
        seen.update(kwargs)
        return {"data_status": "ok"}

    recorder.__signature__ = __import__("inspect").signature(original)
    monkeypatch.setattr(server, fn_name, recorder)
    return seen


def test_dispatch_passes_only_given_arguments(monkeypatch, compact_server):
    seen = _record(monkeypatch, compact_server, "license_posture")
    _call(compact_server, "sonicwall_fleet", report="licenses", service="IPS")
    assert seen == {"service": "IPS"}


def test_hours_zero_keeps_report_default(monkeypatch, compact_server):
    seen = _record(monkeypatch, compact_server, "what_changed")
    _call(compact_server, "sonicwall_changes", report="what_changed", site_or_serial="fw1")
    assert seen == {"site_or_serial": "fw1"}


def test_site_alias_for_site_status(monkeypatch, compact_server):
    seen = _record(monkeypatch, compact_server, "site_status")
    _call(compact_server, "sonicwall_site", view="status", site_or_serial="Springfield")
    assert seen == {"site": "Springfield"}


def test_device_detail_takes_site(monkeypatch, compact_server):
    seen = _record(monkeypatch, compact_server, "device_detail")
    _call(compact_server, "sonicwall_fleet", report="device_detail", site="Springfield")
    assert seen == {"site_or_serial": "Springfield"}


def test_unknown_report_is_an_error(compact_server):
    from fastmcp.exceptions import ToolError
    with pytest.raises(ToolError, match="unknown report"):
        _call(compact_server, "sonicwall_fleet", report="nope")


def test_inapplicable_argument_is_an_error(compact_server):
    from fastmcp.exceptions import ToolError
    with pytest.raises(ToolError, match="does not apply"):
        _call(compact_server, "sonicwall_fleet", report="ha_pairs", model="TZ")


def test_missing_required_argument_is_an_error(compact_server):
    from fastmcp.exceptions import ToolError
    with pytest.raises(ToolError, match="requires: serial_a"):
        _call(compact_server, "sonicwall_changes", report="config_diff")


def test_help_returns_full_docstring(compact_server):
    result = _call(compact_server, "sonicwall_help", report="licenses")
    data = result.structured_content
    assert data["tool"] == "sonicwall_fleet"
    assert "service" in data["parameters"]
    assert data["description"]


def test_bad_profile_value_refuses_to_start():
    with pytest.raises(SystemExit):
        _load("tiny")
    os.environ.pop("MCP_TOOL_PROFILE", None)
