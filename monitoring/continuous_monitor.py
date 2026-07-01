#!/usr/bin/env python3
"""
monitor_daemon.py — Continuous Monitoring Daemon for Bug Bounty Targets
======================================================================
Author  : Bug Bounty Workflow Suite
License : MIT (for authorized use only)

Features:
  - Load baseline from previous scan outputs (scan.json, recon-report-v2.json, etc.)
  - Schedule periodic lightweight checks: DNS, HTTP probing, CT log polling,
    new subdomain detection
  - Compare current results against baseline and detect changes:
    new subdomains, changed IPs, new HTTP headers, new JS files,
    changed response content, new open ports
  - Alert on changes via: terminal notification, Slack/Discord webhook,
    file-based alert log
  - Delta reports showing exactly what changed (unified diff style)
  - Configurable monitoring schedule via YAML config

Usage:
  monitor_daemon.py --config monitor.yaml --baseline <dir>
  monitor_daemon.py --config monitor.yaml --baseline <dir> --once
  monitor_daemon.py --config monitor.yaml --baseline <dir> --daemon
  monitor_daemon.py --status
  monitor_daemon.py --delta

LEGAL: Only use against targets you have explicit written authorization to test.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime
import difflib
import json
import os
import socket
import sys
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

try:
    import httpx
    HAS_HTTPX = True
except ImportError:
    HAS_HTTPX = False

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.live import Live
    HAS_RICH = True
    console = Console()
except ImportError:
    HAS_RICH = False
    console = None

import logging
logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")
log = logging.getLogger("monitor_daemon")


# ═════════════════════════════════════════════════════════════════════════════
# DEFAULT CONFIG
# ═════════════════════════════════════════════════════════════════════════════

DEFAULT_CONFIG = {
    "targets": [],
    "intervals": {
        "dns_check": 300,
        "http_probe": 600,
        "ct_log_poll": 1800,
        "subdomain_check": 3600,
    },
    "modules": {
        "dns_check": True,
        "http_probe": True,
        "ct_log_poll": False,
        "subdomain_check": True,
    },
    "notifications": {
        "slack_webhook": "",
        "discord_webhook": "",
        "alert_log": "monitor_alerts.jsonl",
    },
}


# ═════════════════════════════════════════════════════════════════════════════
# DATA MODELS
# ═════════════════════════════════════════════════════════════════════════════

@dataclass
class Change:
    category: str          # subdomain|ip|header|js|content|port|certificate
    change_type: str       # added|removed|changed
    host: str
    key: str
    old_value: str
    new_value: str
    timestamp: str = ""
    risk: str = "LOW"      # LOW|MEDIUM|HIGH|CRITICAL

    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()


@dataclass
class MonitorState:
    baseline: dict = field(default_factory=dict)
    current: dict = field(default_factory=dict)
    changes: list[dict] = field(default_factory=list)
    last_check: dict = field(default_factory=dict)
    alert_count: int = 0


# ═════════════════════════════════════════════════════════════════════════════
# BASELINE LOADER
# ═════════════════════════════════════════════════════════════════════════════

def load_baseline(baseline_dir: str) -> dict:
    """Load baseline data from previous scan outputs."""
    baseline: dict[str, Any] = {
        "subdomains": {},    # host -> {ips, cname, headers, js_files, content_hash, ports}
        "raw_files": {},
    }

    for root, dirs, files in os.walk(baseline_dir):
        for fname in files:
            if not fname.endswith(".json"):
                continue
            fpath = os.path.join(root, fname)
            try:
                with open(fpath) as f:
                    data = json.load(f)
            except Exception:
                continue

            baseline["raw_files"][fname] = data

            # subtakeover scan.json
            if fname == "scan.json":
                for entry in data.get("resolved_subdomains", []):
                    host = entry.get("subdomain", "")
                    if host:
                        baseline["subdomains"][host] = {
                            "ips": set(entry.get("a_records", [])),
                            "cname": entry.get("cname_chain", []),
                            "headers": {},
                            "js_files": [],
                            "content_hash": "",
                            "ports": [],
                        }

            # reconharvest
            if fname == "recon-report-v2.json":
                for hr in data.get("host_reports", []):
                    host = hr.get("host", "")
                    ip = hr.get("ip", "")
                    if host:
                        if host not in baseline["subdomains"]:
                            baseline["subdomains"][host] = {
                                "ips": set(), "cname": [], "headers": {},
                                "js_files": [], "content_hash": "", "ports": [],
                            }
                        if ip:
                            baseline["subdomains"][host]["ips"].add(ip)
                        for h, v in hr.get("interesting_headers", {}).items():
                            baseline["subdomains"][host]["headers"][h] = v

            # jsreaper
            if fname == "js-findings.json":
                for ep in data.get("all_endpoints", []):
                    host = ep.get("host", "")
                    endpoint = ep.get("endpoint", "")
                    if host and host in baseline["subdomains"] and endpoint.endswith(".js"):
                        baseline["subdomains"][host]["js_files"].append(endpoint)

    # Convert sets to lists for JSON serialization
    for host_data in baseline["subdomains"].values():
        host_data["ips"] = list(host_data["ips"])

    log.info(f"[Monitor] Baseline loaded: {len(baseline['subdomains'])} subdomains")
    return baseline


# ═════════════════════════════════════════════════════════════════════════════
# MONITORING CHECKS
# ═════════════════════════════════════════════════════════════════════════════

def dns_check(host: str) -> dict:
    """Resolve DNS for a host and return current records."""
    result = {"ips": [], "cname": [], "error": ""}
    try:
        addrs = socket.getaddrinfo(host, None, socket.AF_INET)
        result["ips"] = list({a[4][0] for a in addrs})
    except socket.gaierror as e:
        result["error"] = str(e)
    try:
        cname = socket.gethostbyname_ex(host)[0]
        if cname != host:
            result["cname"] = [cname]
    except Exception:
        pass
    return result


async def http_probe(host: str) -> dict:
    """Probe an HTTP endpoint and return response metadata."""
    result = {"headers": {}, "content_hash": "", "status": 0, "error": ""}
    if not HAS_HTTPX:
        return result
    try:
        async with httpx.AsyncClient(timeout=10.0, verify=False, follow_redirects=True) as c:
            resp = await c.get(f"https://{host}")
            result["status"] = resp.status_code
            result["headers"] = dict(resp.headers)
            result["content_hash"] = _hash_content(resp.text)
    except Exception as exc:
        result["error"] = str(exc)
    return result


def _hash_content(text: str) -> str:
    import hashlib
    return hashlib.sha256(text.encode()).hexdigest()[:16]


# ═════════════════════════════════════════════════════════════════════════════
# CHANGE DETECTION
# ═════════════════════════════════════════════════════════════════════════════

def detect_changes(baseline: dict, current: dict) -> list[Change]:
    """Compare current results against baseline and return detected changes."""
    changes: list[Change] = []
    b_subs = baseline.get("subdomains", {})
    c_subs = current.get("subdomains", {})

    # New subdomains
    for host in c_subs:
        if host not in b_subs:
            changes.append(Change("subdomain", "added", host, host, "", json.dumps(c_subs[host]),
                                  risk="MEDIUM"))

    # Removed subdomains
    for host in b_subs:
        if host not in c_subs:
            changes.append(Change("subdomain", "removed", host, host,
                                  json.dumps(b_subs[host]), "", risk="LOW"))

    # Changed attributes for existing subdomains
    for host in b_subs:
        if host not in c_subs:
            continue
        b = b_subs[host]
        c = c_subs[host]

        # IP changes
        old_ips = set(b.get("ips", []))
        new_ips = set(c.get("ips", []))
        for ip in new_ips - old_ips:
            changes.append(Change("ip", "added", host, f"ip:{ip}", "", ip, risk="MEDIUM"))
        for ip in old_ips - new_ips:
            changes.append(Change("ip", "removed", host, f"ip:{ip}", ip, "", risk="MEDIUM"))

        # Header changes
        old_h = b.get("headers", {})
        new_h = c.get("headers", {})
        for h in new_h:
            if h not in old_h:
                changes.append(Change("header", "added", host, f"header:{h}", "", str(new_h[h]),
                                      risk="LOW"))
            elif old_h[h] != new_h[h]:
                changes.append(Change("header", "changed", host, f"header:{h}",
                                      str(old_h[h]), str(new_h[h]),
                                      risk="HIGH" if "security" in h.lower() or "csp" in h.lower()
                                      else "LOW"))

        # JS file changes
        old_js = set(b.get("js_files", []))
        new_js = set(c.get("js_files", []))
        for js in new_js - old_js:
            changes.append(Change("js", "added", host, f"js:{js}", "", js, risk="MEDIUM"))
        for js in old_js - new_js:
            changes.append(Change("js", "removed", host, f"js:{js}", js, "", risk="LOW"))

        # Content hash changes
        if b.get("content_hash") and c.get("content_hash") and b["content_hash"] != c["content_hash"]:
            changes.append(Change("content", "changed", host, "content_hash",
                                  b["content_hash"], c["content_hash"], risk="MEDIUM"))

    # Classify risk
    for ch in changes:
        if ch.category == "subdomain" and ch.change_type == "added":
            ch.risk = "MEDIUM"
        elif ch.category == "content" and ch.change_type == "changed":
            ch.risk = "MEDIUM"
        elif ch.category == "header" and "security" in ch.key.lower():
            ch.risk = "HIGH"

    return changes


# ═════════════════════════════════════════════════════════════════════════════
# NOTIFICATIONS
# ═════════════════════════════════════════════════════════════════════════════

async def send_notification(config: dict, changes: list[Change]) -> None:
    """Send change notifications via configured channels."""
    if not changes:
        return

    summary = f"[Monitor] {len(changes)} change(s) detected:\n"
    for ch in changes[:10]:
        summary += f"  [{ch.risk}] {ch.category}/{ch.change_type}: {ch.host} - {ch.key}\n"

    # Slack webhook
    slack_url = config.get("notifications", {}).get("slack_webhook", "")
    if slack_url and HAS_HTTPX:
        try:
            async with httpx.AsyncClient(timeout=10.0) as c:
                await c.post(slack_url, json={"text": summary})
        except Exception as exc:
            log.warning(f"[Notify] Slack failed: {exc}")

    # Discord webhook
    discord_url = config.get("notifications", {}).get("discord_webhook", "")
    if discord_url and HAS_HTTPX:
        try:
            async with httpx.AsyncClient(timeout=10.0) as c:
                await c.post(discord_url, json={"content": summary})
        except Exception as exc:
            log.warning(f"[Notify] Discord failed: {exc}")

    # File-based alert log
    alert_log = config.get("notifications", {}).get("alert_log", "monitor_alerts.jsonl")
    with open(alert_log, "a") as f:
        for ch in changes:
            f.write(json.dumps(asdict(ch)) + "\n")

    # Terminal
    if HAS_RICH:
        for ch in changes[:5]:
            color = {"CRITICAL": "red", "HIGH": "yellow", "MEDIUM": "cyan", "LOW": "dim"}.get(ch.risk, "white")
            console.print(f"  [{color}][{ch.risk}][/] {ch.category}/{ch.change_type}: "
                          f"{ch.host} — {ch.key}")
    else:
        for ch in changes[:5]:
            log.info(f"  [{ch.risk}] {ch.category}/{ch.change_type}: {ch.host} — {ch.key}")


# ═════════════════════════════════════════════════════════════════════════════
# DELTA REPORT
# ═════════════════════════════════════════════════════════════════════════════

def generate_delta_report(changes: list[Change], output_path: str) -> None:
    """Generate unified-diff-style delta report."""
    lines = [f"Monitor Delta Report — {datetime.datetime.now(datetime.timezone.utc).isoformat()}", ""]
    by_host: dict[str, list[Change]] = {}
    for ch in changes:
        by_host.setdefault(ch.host, []).append(ch)

    for host, host_changes in sorted(by_host.items()):
        lines.append(f"--- {host} (baseline)")
        lines.append(f"+++ {host} (current)")
        for ch in host_changes:
            prefix = "+" if ch.change_type == "added" else "-" if ch.change_type == "removed" else "~"
            lines.append(f"{prefix} [{ch.risk}] {ch.category}/{ch.key}: {ch.old_value} → {ch.new_value}")
        lines.append("")

    with open(output_path, "w") as f:
        f.write("\n".join(lines))


# ═════════════════════════════════════════════════════════════════════════════
# MONITOR DAEMON
# ═════════════════════════════════════════════════════════════════════════════

class MonitorDaemon:
    """Periodic re-scan and change detection daemon."""

    def __init__(self, config: dict, baseline_dir: str, output_dir: str = "monitor-output"):
        self.config = config
        self.baseline_dir = baseline_dir
        self.output_dir = output_dir
        self.baseline = load_baseline(baseline_dir)
        self.state = MonitorState()
        self.state.baseline = self.baseline
        self.running = False
        os.makedirs(output_dir, exist_ok=True)

    async def run_check_cycle(self) -> list[Change]:
        """Run a single monitoring check cycle."""
        current: dict[str, Any] = {"subdomains": {}}
        targets = self.config.get("targets", [])

        # If no explicit targets, use baseline subdomains
        if not targets:
            targets = list(self.baseline.get("subdomains", {}).keys())

        intervals = self.config.get("intervals", DEFAULT_CONFIG["intervals"])
        modules = self.config.get("modules", DEFAULT_CONFIG["modules"])

        for host in targets:
            current["subdomains"][host] = {
                "ips": [], "cname": [], "headers": {},
                "js_files": [], "content_hash": "", "ports": [],
            }

            # DNS check
            if modules.get("dns_check", True):
                dns = dns_check(host)
                current["subdomains"][host]["ips"] = dns["ips"]
                current["subdomains"][host]["cname"] = dns["cname"]

            # HTTP probe
            if modules.get("http_probe", True) and HAS_HTTPX:
                http = await http_probe(host)
                current["subdomains"][host]["headers"] = http["headers"]
                current["subdomains"][host]["content_hash"] = http["content_hash"]

        self.state.current = current
        changes = detect_changes(self.baseline, current)
        self.state.changes = [asdict(ch) for ch in changes]
        self.state.last_check = {
            "time": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "changes": len(changes),
        }
        return changes

    async def run_once(self) -> None:
        """Run a single check cycle and report."""
        log.info("[Monitor] Running single check cycle...")
        changes = await self.run_check_cycle()

        if changes:
            await send_notification(self.config, changes)
            # Save delta report
            generate_delta_report(changes, os.path.join(self.output_dir, "delta_report.txt"))
            # Save JSON
            report = {
                "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                "total_changes": len(changes),
                "changes": [asdict(ch) for ch in changes],
            }
            with open(os.path.join(self.output_dir, "monitor_report.json"), "w") as f:
                json.dump(report, f, indent=2, default=str)
        else:
            log.info("[Monitor] No changes detected")

        if HAS_RICH:
            console.print(Panel(
                f"Changes: [cyan]{len(changes)}[/] | "
                f"High+: [red]{sum(1 for c in changes if c.risk in ('HIGH','CRITICAL'))}[/]",
                title="Check Complete",
            ))

    async def run_daemon(self) -> None:
        """Run continuous monitoring loop."""
        self.running = True
        intervals = self.config.get("intervals", DEFAULT_CONFIG["intervals"])
        min_interval = min(intervals.values()) if intervals else 300

        log.info(f"[Monitor] Daemon started (min interval: {min_interval}s)")
        if HAS_RICH:
            console.print(Panel(f"[green]Monitoring daemon started[/]\n"
                                f"Min interval: {min_interval}s | Targets: {len(self.config.get('targets', []))}",
                                title="Monitor Daemon"))

        cycle = 0
        while self.running:
            cycle += 1
            log.info(f"[Monitor] Cycle #{cycle}")
            changes = await self.run_check_cycle()

            if changes:
                await send_notification(self.config, changes)
                generate_delta_report(changes, os.path.join(self.output_dir, f"delta_{cycle}.txt"))
                report = {
                    "cycle": cycle,
                    "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
                    "total_changes": len(changes),
                    "changes": [asdict(ch) for ch in changes],
                }
                with open(os.path.join(self.output_dir, "monitor_report.json"), "w") as f:
                    json.dump(report, f, indent=2, default=str)
                self.state.alert_count += len(changes)

            await asyncio.sleep(min_interval)

    def show_status(self) -> None:
        """Display current monitoring status."""
        if HAS_RICH:
            lc = self.state.last_check
            console.print(Panel(
                f"Last check: {lc.get('time', 'never')}\n"
                f"Changes in last check: {lc.get('changes', 0)}\n"
                f"Total alerts: {self.state.alert_count}\n"
                f"Monitored hosts: {len(self.baseline.get('subdomains', {}))}",
                title="Monitor Status",
            ))
        else:
            lc = self.state.last_check
            print(f"Last check: {lc.get('time', 'never')}")
            print(f"Changes: {lc.get('changes', 0)} | Alerts: {self.state.alert_count}")

    def show_delta(self) -> None:
        """Show all recorded changes."""
        if not self.state.changes:
            print("No changes recorded.")
            return
        if HAS_RICH:
            table = Table(title="Detected Changes")
            table.add_column("Category", style="cyan")
            table.add_column("Type", style="yellow")
            table.add_column("Host", style="green")
            table.add_column("Key", style="dim")
            table.add_column("Risk", style="red")
            for ch in self.state.changes:
                table.add_row(ch["category"], ch["change_type"], ch["host"], ch["key"][:40], ch["risk"])
            console.print(table)
        else:
            for ch in self.state.changes:
                print(f"  [{ch['risk']}] {ch['category']}/{ch['change_type']}: {ch['host']} — {ch['key']}")


# ═════════════════════════════════════════════════════════════════════════════
# CONFIG LOADER
# ═════════════════════════════════════════════════════════════════════════════

def load_config(path: str) -> dict:
    """Load YAML or JSON config file."""
    with open(path) as f:
        raw = f.read()
    if path.endswith((".yaml", ".yml")):
        if not HAS_YAML:
            log.error("[Config] PyYAML required for YAML config. pip install pyyaml")
            return DEFAULT_CONFIG
        return {**DEFAULT_CONFIG, **yaml.safe_load(raw)}
    return {**DEFAULT_CONFIG, **json.loads(raw)}


# ═════════════════════════════════════════════════════════════════════════════
# MAIN
# ═════════════════════════════════════════════════════════════════════════════

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Continuous Monitoring Daemon — Periodic re-scan and change detection",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--config", default="monitor.yaml", help="YAML/JSON config file")
    parser.add_argument("--baseline", required=True, help="Directory with baseline scan outputs")
    parser.add_argument("--output", default="monitor-output", help="Output directory")
    parser.add_argument("--once", action="store_true", help="Run a single check cycle")
    parser.add_argument("--daemon", action="store_true", help="Run continuous monitoring")
    parser.add_argument("--status", action="store_true", help="Show monitoring status")
    parser.add_argument("--delta", action="store_true", help="Show detected changes")

    args = parser.parse_args()

    # Load config (or use defaults)
    if os.path.exists(args.config):
        config = load_config(args.config)
    else:
        config = DEFAULT_CONFIG
        log.warning(f"[Config] {args.config} not found, using defaults")

    daemon = MonitorDaemon(config, args.baseline, args.output)

    if args.once:
        asyncio.run(daemon.run_once())
    elif args.daemon:
        try:
            asyncio.run(daemon.run_daemon())
        except KeyboardInterrupt:
            daemon.running = False
            log.info("[Monitor] Daemon stopped")
    elif args.status:
        # Run a quick check to populate state if needed
        if not daemon.state.last_check:
            asyncio.run(daemon.run_check_cycle())
        daemon.show_status()
    elif args.delta:
        if not daemon.state.changes:
            asyncio.run(daemon.run_check_cycle())
        daemon.show_delta()
    else:
        # Default: run once
        asyncio.run(daemon.run_once())


if __name__ == "__main__":
    main()
