"""Compact tool profile: the same read tools behind six grouped tools.

Every MCP client loads each tool's name, description and parameter schema into
the model's context before the first question. The full profile's 46 tools cost
roughly 14,000 tokens of that context; this profile exposes the same reads as
five grouped tools plus a help tool, for agents that run many servers side by
side (some cap each server's manifest at 5,000 tokens).

Turn it on with MCP_TOOL_PROFILE=compact. The default stays "full".

Nothing here talks to NSM. Each grouped tool looks up the named report in the
table below and calls the existing tool function in server.py with only the
arguments that function accepts, so the read-only client, the data_status
envelope, provenance, truncation and secret projection are all unchanged.
"""
from __future__ import annotations

import inspect

from fastmcp.exceptions import ToolError

# group -> report name -> (function in server.py, one-line summary)
# A report name is the full-profile tool name without its group's prefix.
GROUPS: dict[str, dict[str, tuple[str, str]]] = {
    "sonicwall_fleet": {
        "list_devices": ("list_devices", "inventory; filters site, model, group, online"),
        "device_detail": ("device_detail", "full posture for one firewall or site (site)"),
        "summary": ("fleet_summary", "one-screen fleet posture card"),
        "firmware": ("firmware_report", "SonicOS version counts, outliers, vulnerable count"),
        "firmware_upgrades": ("firmware_upgrade_availability", "newer SonicOS on offer; release_type"),
        "offline": ("offline_devices", "who is offline, why, since when"),
        "drift": ("drift_summary", "config modified / out of sync / deploy pending"),
        "deploy_failures": ("deploy_failures", "why NSM could not deploy; category"),
        "vulnerabilities": ("vulnerability_report", "devices with published PSIRT advisories"),
        "licenses": ("license_posture", "licence status and expiry; service, status"),
        "templates": ("template_compliance", "NSM templates applied where; template"),
        "ha_pairs": ("ha_pairs", "HA pairs, failed-over or degraded flagged"),
        "by_location": ("sites_by_location", "device counts per region, city, country"),
        "by_group": ("fleet_by_group", "posture rolled up per device group"),
        "health_flags": ("device_health_flags", "ATP/analytics off, restart required; flag"),
        "security_matrix": ("security_services_matrix", "which services are on/off per firewall"),
        "security_gaps": ("fleet_security_services", "service state joined to licences; service, site"),
    },
    "sonicwall_site": {
        "status": ("site_status", "is this site up? one-word verdict"),
        "health_check": ("site_health_check", "one composed health verdict from the live reads"),
        "live_status": ("site_live_status", "live uptime, connections, firmware; flags stale cache"),
        "interfaces": ("site_interfaces", "interfaces, zones, VLANs, LAN summary"),
        "wan_status": ("site_wan_status", "WAN links with failover roles"),
        "wan_health": ("site_wan_health", "which circuit is carrying traffic now"),
        "vpn_tunnels": ("site_vpn_tunnels", "site-to-site VPN policies (never the PSK)"),
        "nat_policies": ("site_nat_policies", "NAT policies; search"),
        "access_rules": ("site_access_rules", "rulebase with hit counts; search, from_zone, to_zone, action"),
        "unused_rules": ("site_unused_rules", "never-hit or disabled rule candidates; min_age_days"),
        "security_services": ("site_security_services", "licence and signature freshness, live"),
        "management_exposure": ("site_management_exposure", "admin-plane hardening graded"),
        "ssl_vpn_config": ("site_ssl_vpn_config", "SSL-VPN on, WAN-exposed, MFA?"),
        "ssl_vpn_sessions": ("site_ssl_vpn_sessions", "who is connected now (personal data)"),
        "connected_hosts": ("site_connected_hosts", "DHCP leases or ARP; source=dhcp|arp"),
        "wifi": ("site_wifi", "radios, SonicPoints, clients, RF scores"),
        "event_log": ("site_event_log", "on-box event log; search, category, limit"),
    },
    "sonicwall_changes": {
        "what_changed": ("what_changed", "one timeline of changes in a window; hours"),
        "config_history": ("config_history", "stored config versions, who and when; hours"),
        "commits": ("nsm_commits", "commits NSM pushed, failures first; hours, status"),
        "config_diff": ("config_diff", "changed key NAMES between versions, never values; serial_a/b, hash_a/b"),
    },
    "sonicwall_telemetry": {
        "system_events": ("site_system_events", "attacks, scans, setting changes; hours, search, event_type"),
        "attacks": ("site_attack_summary", "top attackers, targets, ports, countries; hours"),
        "traffic": ("site_traffic_report", "top apps/sources/destinations/users; hours, table, top"),
        "threats": ("site_threat_report", "viruses, intrusions, spyware, botnet; hours"),
        "is_traffic_blocked": ("is_traffic_blocked", "has a drop been recorded? src, dst, port, hours"),
    },
    "sonicwall_hosts": {
        "find": ("find_host", "find an IP/MAC/hostname/vendor fleet-wide; query"),
        "summary": ("fleet_host_summary", "host counts per site, vendor breakdown"),
        "lan_audit": ("lan_subnet_audit", "LANs on default or non-standard ranges; standard_cidr"),
    },
}

# Grouped-tool parameters that map onto a differently named function parameter.
ALIASES = {"site_or_serial": ("site",)}

_INTROS = {
    "sonicwall_fleet": "SonicWall fleet posture from NSM's tenant record (cached, <=60s old).",
    "sonicwall_site": "Per-site reads, live from one firewall. site_or_serial is required.",
    "sonicwall_changes": "NSM change management for one firewall or the tenant.",
    "sonicwall_telemetry": "NSM-collected analytics for one firewall (as fresh as its last check-in). site_or_serial is required.",
    "sonicwall_hosts": "Fleet-wide host search from the background sweep.",
}

_TAIL = ("Read-only. Answers carry data_status ok|unavailable; unavailable is never "
         "a zero. Call sonicwall_help(report) for a report's full detail.")


def _description(group: str, key: str) -> str:
    items = "; ".join(f"{name}: {summary}" for name, (_, summary) in GROUPS[group].items())
    return f"{_INTROS[group]} {key} is one of: {items}. {_TAIL}"


def _resolve(group: str, report: str) -> str:
    entry = GROUPS[group].get(report.strip())
    if entry is None:
        raise ToolError(
            f"unknown report '{report}' for {group}; valid: {', '.join(GROUPS[group])}"
        )
    return entry[0]


def _args(scope: dict) -> dict:
    """The caller's arguments from a grouped tool's locals(), minus the
    selector and the closed-over module."""
    return {k: v for k, v in scope.items() if k not in ("report", "view", "m")}


def dispatch(module, group: str, report: str, given: dict):
    """Call the full-profile function for `report` with only the arguments it
    accepts. An argument left at its grouped-tool default is not passed, so the
    function's own default applies (hours=0 means 'that report's default')."""
    fn = getattr(module, _resolve(group, report))
    accepted = inspect.signature(fn).parameters
    kwargs: dict = {}
    for name, value in given.items():
        if value in ("", 0):
            continue
        target = name if name in accepted else next(
            (a for a in ALIASES.get(name, ()) if a in accepted), None)
        if target is None:
            raise ToolError(
                f"'{name}' does not apply to report '{report}'; it takes: "
                f"{', '.join(accepted) or 'no arguments'}"
            )
        kwargs[target] = value
    missing = [p.name for p in accepted.values()
               if p.default is inspect.Parameter.empty and p.name not in kwargs]
    if missing:
        raise ToolError(f"report '{report}' requires: {', '.join(missing)}")
    return fn(**kwargs)


def apply(mcp, module) -> None:
    """Swap the full tool surface for the compact one on `mcp`."""
    provider = getattr(mcp, "local_provider", None)
    remove = provider.remove_tool if provider is not None else mcp.remove_tool
    for group in GROUPS:
        for fn_name, _ in GROUPS[group].values():
            remove(fn_name)

    m = module

    @mcp.tool(name="sonicwall_fleet", description=_description("sonicwall_fleet", "report"))
    def sonicwall_fleet(report: str, site: str = "", model: str = "", group: str = "",
                        online: str = "", service: str = "", status: str = "",
                        release_type: str = "", template: str = "", category: str = "",
                        region: str = "", city: str = "", country: str = "",
                        flag: str = "") -> dict:
        args = _args(locals())
        if report.strip() == "device_detail":  # device_detail takes site_or_serial
            args["site_or_serial"] = args.pop("site")
        return dispatch(m, "sonicwall_fleet", report, args)

    @mcp.tool(name="sonicwall_site", description=_description("sonicwall_site", "view"))
    def sonicwall_site(view: str, site_or_serial: str, search: str = "",
                       from_zone: str = "", to_zone: str = "", action: str = "",
                       min_age_days: int = 0, source: str = "", category: str = "",
                       limit: int = 0) -> dict:
        args = _args(locals())
        return dispatch(m, "sonicwall_site", view, args)

    @mcp.tool(name="sonicwall_changes", description=_description("sonicwall_changes", "report"))
    def sonicwall_changes(report: str, site_or_serial: str = "", hours: int = 0,
                          status: str = "", serial_a: str = "", hash_a: str = "",
                          serial_b: str = "", hash_b: str = "") -> dict:
        args = _args(locals())
        return dispatch(m, "sonicwall_changes", report, args)

    @mcp.tool(name="sonicwall_telemetry", description=_description("sonicwall_telemetry", "report"))
    def sonicwall_telemetry(report: str, site_or_serial: str, hours: int = 0,
                            search: str = "", event_type: str = "", src: str = "",
                            dst: str = "", port: str = "", table: str = "",
                            top: int = 0) -> dict:
        args = _args(locals())
        return dispatch(m, "sonicwall_telemetry", report, args)

    @mcp.tool(name="sonicwall_hosts", description=_description("sonicwall_hosts", "report"))
    def sonicwall_hosts(report: str, query: str = "", standard_cidr: str = "") -> dict:
        args = _args(locals())
        return dispatch(m, "sonicwall_hosts", report, args)

    @mcp.tool(name="sonicwall_help")
    def sonicwall_help(report: str = "") -> dict:
        """Full description and parameters of one report (e.g. 'licenses' or
        'access_rules'), or every grouped tool's report list when empty."""
        if not report:
            return {"data_status": "ok",
                    "groups": {g: list(r) for g, r in GROUPS.items()}}
        for group, reports in GROUPS.items():
            if report in reports:
                fn = getattr(m, reports[report][0])
                params = {p.name: (None if p.default is inspect.Parameter.empty else p.default)
                          for p in inspect.signature(fn).parameters.values()}
                return {"data_status": "ok", "tool": group, "report": report,
                        "parameters": params,
                        "description": inspect.cleandoc(fn.__doc__ or "")}
        raise ToolError(f"unknown report '{report}'; call sonicwall_help() for the list")
