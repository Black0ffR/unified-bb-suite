#!/usr/bin/env python3
"""
scope_manager.py — Centralized Scope Management & Enforcement Service
======================================================================
Author  : Bug Bounty Workflow Suite
License : MIT (for authorized use only)

Features:
  - Parse scope from HackerOne, Bugcrowd, Intigriti, YesWeHack program JSON/YAML
  - Custom scope files with include/exclude patterns (wildcards, regex, CIDR)
  - SQLite scope database: scope_rules, known_assets, violations
  - Importable ScopeChecker class for other tools
  - HTTP API mode via unix socket for non-Python tools
  - Auto-discover assets from scan outputs
  - Violation logging and alerting
  - CIDR IP range support in addition to domain patterns

Usage:
  scope_manager.py --init <platform_json> [--db scope.db]
  scope_manager.py --check <host>
  scope_manager.py --serve [--socket /tmp/scope.sock]
  scope_manager.py --import-findings <json_file>
  scope_manager.py --violations
  scope_manager.py --list-assets

LEGAL: Only use against targets you have explicit written authorization to test.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime
import ipaddress
import json
import os
import re
import socket
import sqlite3
import struct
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
    from rich.progress import Progress, SpinnerColumn, TextColumn
    HAS_RICH = True
    console = Console()
except ImportError:
    HAS_RICH = False
    console = None

import logging
logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")
log = logging.getLogger("scope_manager")


# ═════════════════════════════════════════════════════════════════════════════
# DATABASE SCHEMA
# ═════════════════════════════════════════════════════════════════════════════

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scope_rules (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    pattern     TEXT    NOT NULL,
    rule_type   TEXT    NOT NULL DEFAULT 'domain',  -- domain|wildcard|regex|cidr
    direction   TEXT    NOT NULL DEFAULT 'include',  -- include|exclude
    platform    TEXT    DEFAULT 'custom',
    asset_type  TEXT    DEFAULT 'url',               -- url|cidr|domain
    description TEXT    DEFAULT '',
    created_at  TEXT    DEFAULT (datetime('now')),
    UNIQUE(pattern, rule_type, direction)
);

CREATE TABLE IF NOT EXISTS known_assets (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    host        TEXT    NOT NULL,
    ip          TEXT    DEFAULT '',
    source      TEXT    DEFAULT 'manual',
    first_seen  TEXT    DEFAULT (datetime('now')),
    in_scope    INTEGER DEFAULT 1,
    UNIQUE(host)
);

CREATE TABLE IF NOT EXISTS violations (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    host        TEXT    NOT NULL,
    tool        TEXT    DEFAULT '',
    detail      TEXT    DEFAULT '',
    timestamp   TEXT    DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_scope_pattern ON scope_rules(pattern);
CREATE INDEX IF NOT EXISTS idx_known_host    ON known_assets(host);
CREATE INDEX IF NOT EXISTS idx_violations_ts  ON violations(timestamp);
"""


# ═════════════════════════════════════════════════════════════════════════════
# SCOPE CHECKER — importable from other tools
# ═════════════════════════════════════════════════════════════════════════════

class ScopeChecker:
    """Reusable scope checker that other tools can import.
    Usage:
        from scope_manager import ScopeChecker
        checker = ScopeChecker("scope.db")
        if checker.is_in_scope("sub.target.com"):
            ...
    """

    def __init__(self, db_path: str = "scope.db"):
        self.db_path = db_path
        self._conn: sqlite3.Connection | None = None
        self._rules: list[dict] = []
        self._cidr_cache: list[tuple[ipaddress.IPv4Network, str]] = []
        self._load_rules()

    def _connect(self) -> sqlite3.Connection:
        if self._conn is None:
            self._conn = sqlite3.connect(self.db_path)
            self._conn.row_factory = sqlite3.Row
        return self._conn

    def _load_rules(self) -> None:
        if not os.path.exists(self.db_path):
            return
        conn = self._connect()
        rows = conn.execute("SELECT * FROM scope_rules").fetchall()
        self._rules = [dict(r) for r in rows]
        self._cidr_cache = []
        for r in self._rules:
            if r["rule_type"] == "cidr":
                try:
                    net = ipaddress.IPv4Network(r["pattern"], strict=False)
                    self._cidr_cache.append((net, r["direction"]))
                except ValueError:
                    pass

    def is_in_scope(self, host: str) -> bool:
        """Check if a host (domain or IP) is within the defined scope."""
        if not self._rules:
            return True  # No rules = allow all

        included = False

        for rule in self._rules:
            pattern = rule["pattern"]
            rtype = rule["rule_type"]
            direction = rule["direction"]

            matched = False
            if rtype == "domain":
                matched = (host == pattern or host.endswith("." + pattern))
            elif rtype == "wildcard":
                regex = re.compile(pattern.replace(".", r"\.").replace("*", ".*") + "$")
                matched = bool(regex.match(host))
            elif rtype == "regex":
                try:
                    matched = bool(re.search(pattern, host))
                except re.error:
                    pass
            elif rtype == "cidr":
                try:
                    addr = ipaddress.ip_address(host)
                    for net, net_dir in self._cidr_cache:
                        if net_dir == direction and addr in net:
                            matched = True
                            break
                except ValueError:
                    pass

            if matched and direction == "include":
                included = True
            elif matched and direction == "exclude":
                return False

        return included

    def log_violation(self, host: str, tool: str = "", detail: str = "") -> None:
        """Log an out-of-scope violation."""
        conn = self._connect()
        conn.execute(
            "INSERT INTO violations (host, tool, detail) VALUES (?, ?, ?)",
            (host, tool, detail),
        )
        conn.commit()

    def add_asset(self, host: str, ip: str = "", source: str = "manual") -> bool:
        """Add a known asset and check if it's in scope."""
        in_scope = self.is_in_scope(host)
        conn = self._connect()
        try:
            conn.execute(
                "INSERT OR REPLACE INTO known_assets (host, ip, source, in_scope) VALUES (?, ?, ?, ?)",
                (host, ip, source, 1 if in_scope else 0),
            )
            conn.commit()
        except Exception:
            pass
        if not in_scope:
            self.log_violation(host, source, f"Asset out of scope: {host}")
        return in_scope


# ═════════════════════════════════════════════════════════════════════════════
# PLATFORM PARSERS
# ═════════════════════════════════════════════════════════════════════════════

def parse_hackerone(data: dict) -> list[dict]:
    """Parse HackerOne program scope JSON."""
    rules = []
    for scope in data.get("relationships", {}).get("structured_scopes", {}).get("data", []):
        attr = scope.get("attributes", {})
        asset = attr.get("asset_identifier", "")
        atype = attr.get("asset_type", "url")
        eligible = attr.get("eligible_for_bounty", False)
        rules.append({
            "pattern": asset,
            "rule_type": "wildcard" if "*" in asset else "cidr" if "/" in asset else "domain",
            "direction": "include" if eligible else "exclude",
            "platform": "hackerone",
            "asset_type": atype,
            "description": attr.get("instruction", ""),
        })
    return rules


def parse_bugcrowd(data: dict) -> list[dict]:
    """Parse Bugcrowd program scope JSON."""
    rules = []
    for target in data.get("targets", []):
        rules.append({
            "pattern": target.get("target", ""),
            "rule_type": "wildcard" if "*" in target.get("target", "") else "domain",
            "direction": "include" if target.get("type") == "inclusive" else "exclude",
            "platform": "bugcrowd",
            "asset_type": "url",
            "description": target.get("category", ""),
        })
    return rules


def parse_intigriti(data: dict) -> list[dict]:
    """Parse Intigriti program scope JSON."""
    rules = []
    for domain in data.get("domains", []):
        endpoint = domain.get("endpoint", "")
        rules.append({
            "pattern": endpoint,
            "rule_type": "wildcard" if "*" in endpoint else "domain",
            "direction": "include" if domain.get("type") == "in_scope" else "exclude",
            "platform": "intigriti",
            "asset_type": "url",
            "description": domain.get("description", ""),
        })
    return rules


def parse_yeswehack(data: dict) -> list[dict]:
    """Parse YesWeHack program scope JSON."""
    rules = []
    for scope in data.get("scopes", []):
        scope_val = scope.get("scope", "")
        rules.append({
            "pattern": scope_val,
            "rule_type": "wildcard" if "*" in scope_val else "domain",
            "direction": "include" if scope.get("eligible") else "exclude",
            "platform": "yeswehack",
            "asset_type": "url",
            "description": scope.get("description", ""),
        })
    return rules


def parse_custom(data: dict) -> list[dict]:
    """Parse custom scope file with include/exclude lists."""
    rules = []
    for item in data.get("include", []):
        p = item if isinstance(item, str) else item.get("pattern", "")
        rtype = item.get("type", "domain") if isinstance(item, dict) else (
            "cidr" if "/" in p else "wildcard" if "*" in p else "domain"
        )
        rules.append({"pattern": p, "rule_type": rtype, "direction": "include",
                       "platform": "custom", "asset_type": "url",
                       "description": item.get("description", "") if isinstance(item, dict) else ""})
    for item in data.get("exclude", []):
        p = item if isinstance(item, str) else item.get("pattern", "")
        rtype = item.get("type", "domain") if isinstance(item, dict) else (
            "cidr" if "/" in p else "wildcard" if "*" in p else "domain"
        )
        rules.append({"pattern": p, "rule_type": rtype, "direction": "exclude",
                       "platform": "custom", "asset_type": "url",
                       "description": item.get("description", "") if isinstance(item, dict) else ""})
    return rules


PLATFORM_PARSERS = {
    "hackerone": parse_hackerone,
    "bugcrowd": parse_bugcrowd,
    "intigriti": parse_intigriti,
    "yeswehack": parse_yeswehack,
    "custom": parse_custom,
}


# ═════════════════════════════════════════════════════════════════════════════
# DATABASE HELPERS
# ═════════════════════════════════════════════════════════════════════════════

def init_db(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(db_path)
    conn.executescript(SCHEMA_SQL)
    conn.commit()
    return conn


def load_scope_file(path: str) -> dict:
    """Load a scope JSON or YAML file."""
    with open(path) as f:
        raw = f.read()
    if path.endswith((".yaml", ".yml")):
        if not HAS_YAML:
            log.error("[Scope] PyYAML required for YAML files. pip install pyyaml")
            return {}
        return yaml.safe_load(raw)
    return json.loads(raw)


def detect_platform(data: dict) -> str:
    """Auto-detect the bug bounty platform from JSON structure."""
    if "relationships" in data and "structured_scopes" in json.dumps(data):
        return "hackerone"
    if "targets" in data:
        return "bugcrowd"
    if "domains" in data and any("endpoint" in d for d in data.get("domains", []) if isinstance(d, dict)):
        return "intigriti"
    if "scopes" in data:
        return "yeswehack"
    if "include" in data or "exclude" in data:
        return "custom"
    return "custom"


def import_rules(conn: sqlite3.Connection, rules: list[dict]) -> int:
    """Insert scope rules into the database."""
    count = 0
    for r in rules:
        try:
            conn.execute(
                "INSERT OR IGNORE INTO scope_rules (pattern, rule_type, direction, platform, asset_type, description) "
                "VALUES (?, ?, ?, ?, ?, ?)",
                (r["pattern"], r["rule_type"], r["direction"], r.get("platform", "custom"),
                 r.get("asset_type", "url"), r.get("description", "")),
            )
            count += 1
        except Exception as exc:
            log.warning(f"[Scope] Failed to insert rule {r['pattern']}: {exc}")
    conn.commit()
    return count


# ═════════════════════════════════════════════════════════════════════════════
# ASSET AUTO-DISCOVERY FROM SCAN OUTPUTS
# ═════════════════════════════════════════════════════════════════════════════

def extract_hosts_from_findings(data: dict) -> list[tuple[str, str]]:
    """Extract (host, ip) tuples from various tool output formats."""
    hosts: list[tuple[str, str]] = []
    seen: set[str] = set()

    # subtakeover scan.json
    for entry in data.get("resolved_subdomains", []):
        h = entry.get("subdomain", "")
        ips = entry.get("a_records", [])
        if h and h not in seen:
            seen.add(h)
            hosts.append((h, ips[0] if ips else ""))

    # reconharvest recon-report-v2.json
    for hr in data.get("host_reports", []):
        h = hr.get("host", "")
        ip = hr.get("ip", "")
        if h and h not in seen:
            seen.add(h)
            hosts.append((h, ip))

    # jsreaper / generic findings with host field
    for item in data.get("all_secrets", []) + data.get("all_endpoints", []):
        h = item.get("host", "") if isinstance(item, dict) else ""
        if h and h not in seen:
            seen.add(h)
            hosts.append((h, ""))

    # bb_omega unified_findings
    for f in data.get("findings", []):
        h = f.get("host", f.get("url", ""))
        if isinstance(h, str) and h and h not in seen:
            seen.add(h)
            hosts.append((h, ""))

    # Flat list of hosts
    for h in data.get("hosts", []):
        if isinstance(h, str) and h not in seen:
            seen.add(h)
            hosts.append((h, ""))

    return hosts


# ═════════════════════════════════════════════════════════════════════════════
# HTTP API SERVER (UNIX SOCKET)
# ═════════════════════════════════════════════════════════════════════════════

async def handle_api(reader: asyncio.StreamReader, writer: asyncio.StreamWriter,
                     checker: ScopeChecker) -> None:
    """Handle a single API request on the unix socket."""
    try:
        data = await asyncio.wait_for(reader.read(4096), timeout=5.0)
        request = json.loads(data.decode())
        action = request.get("action", "")

        if action == "check":
            host = request.get("host", "")
            result = checker.is_in_scope(host)
            response = {"host": host, "in_scope": result}
        elif action == "add_asset":
            host = request.get("host", "")
            ip = request.get("ip", "")
            source = request.get("source", "api")
            result = checker.add_asset(host, ip, source)
            response = {"host": host, "in_scope": result}
        elif action == "violations":
            conn = checker._connect()
            rows = conn.execute(
                "SELECT * FROM violations ORDER BY timestamp DESC LIMIT 100"
            ).fetchall()
            response = {"violations": [dict(r) for r in rows]}
        else:
            response = {"error": f"Unknown action: {action}"}

        writer.write(json.dumps(response).encode())
        await writer.drain()
    except Exception as exc:
        try:
            writer.write(json.dumps({"error": str(exc)}).encode())
            await writer.drain()
        except Exception:
            pass
    finally:
        writer.close()


async def serve_api(socket_path: str, db_path: str) -> None:
    """Start the scope-check HTTP API on a unix socket."""
    checker = ScopeChecker(db_path)
    if os.path.exists(socket_path):
        os.unlink(socket_path)

    server = await asyncio.start_unix_server(
        lambda r, w: handle_api(r, w, checker), path=socket_path
    )
    log.info(f"[Scope] API serving on {socket_path}")
    if HAS_RICH:
        console.print(Panel(f"[green]Scope API listening on[/] {socket_path}", title="Scope Manager"))

    async with server:
        await server.serve_forever()


# ═════════════════════════════════════════════════════════════════════════════
# REPORTING
# ═════════════════════════════════════════════════════════════════════════════

def generate_report(conn: sqlite3.Connection, output_dir: str) -> None:
    """Generate JSON and HTML scope reports."""
    os.makedirs(output_dir, exist_ok=True)
    rules = [dict(r) for r in conn.execute("SELECT * FROM scope_rules").fetchall()]
    assets = [dict(r) for r in conn.execute("SELECT * FROM known_assets").fetchall()]
    violations = [dict(r) for r in conn.execute("SELECT * FROM violations ORDER BY timestamp DESC").fetchall()]

    report = {
        "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "total_rules": len(rules),
        "total_assets": len(assets),
        "in_scope_assets": sum(1 for a in assets if a.get("in_scope")),
        "total_violations": len(violations),
        "rules": rules,
        "assets": assets,
        "violations": violations,
    }

    # JSON report
    json_path = os.path.join(output_dir, "scope-report.json")
    with open(json_path, "w") as f:
        json.dump(report, f, indent=2, default=str)

    # HTML report
    html_path = os.path.join(output_dir, "scope-report.html")
    html = f"""<!DOCTYPE html>
<html><head><title>Scope Report</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;background:#1a1a2e;color:#e0e0e0}}
h1{{color:#00d4ff}}h2{{color:#ff6b6b;border-bottom:1px solid #333;padding-bottom:4px}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}}
th,td{{border:1px solid #333;padding:6px 10px;text-align:left;font-size:0.85rem}}
th{{background:#16213e;color:#00d4ff}}tr:nth-child(even){{background:#0f3460}}
.inscope{{color:#4caf50}}.outscope{{color:#f44336}}.violation{{color:#ff9800}}
</style></head><body>
<h1>Scope Report</h1>
<p>Generated: {report['timestamp']}</p>
<h2>Summary</h2>
<p>Rules: {report['total_rules']} | Assets: {report['total_assets']}
| In-Scope: {report['in_scope_assets']} | Violations: {report['total_violations']}</p>
<h2>Scope Rules</h2><table><tr><th>Pattern</th><th>Type</th><th>Direction</th><th>Platform</th></tr>
{''.join(f'<tr><td>{r["pattern"]}</td><td>{r["rule_type"]}</td><td>{r["direction"]}</td><td>{r["platform"]}</td></tr>' for r in rules)}
</table>
<h2>Known Assets</h2><table><tr><th>Host</th><th>IP</th><th>Source</th><th>In Scope</th></tr>
{''.join(f'<tr><td>{a["host"]}</td><td>{a["ip"]}</td><td>{a["source"]}</td><td class="{"inscope" if a.get("in_scope") else "outscope"}">{"Yes" if a.get("in_scope") else "No"}</td></tr>' for a in assets)}
</table>
<h2>Violations</h2><table><tr><th>Host</th><th>Tool</th><th>Detail</th><th>Time</th></tr>
{''.join(f'<tr class="violation"><td>{v["host"]}</td><td>{v["tool"]}</td><td>{v["detail"]}</td><td>{v["timestamp"]}</td></tr>' for v in violations)}
</table></body></html>"""
    with open(html_path, "w") as f:
        f.write(html)

    log.info(f"[Report] Written {json_path} and {html_path}")


# ═════════════════════════════════════════════════════════════════════════════
# CLI
# ═════════════════════════════════════════════════════════════════════════════

def cmd_init(args: argparse.Namespace) -> None:
    """Initialize the scope database from a platform JSON/YAML file."""
    conn = init_db(args.db)
    data = load_scope_file(args.init)
    if not data:
        log.error("[Init] Failed to load scope file")
        return
    platform = args.platform or detect_platform(data)
    parser = PLATFORM_PARSERS.get(platform, parse_custom)
    rules = parser(data)
    count = import_rules(conn, rules)
    log.info(f"[Init] Imported {count} scope rules from {platform}")
    if HAS_RICH:
        table = Table(title=f"Scope Rules ({platform})")
        table.add_column("Pattern", style="cyan")
        table.add_column("Type", style="yellow")
        table.add_column("Direction", style="green")
        for r in rules:
            table.add_row(r["pattern"], r["rule_type"], r["direction"])
        console.print(table)


def cmd_check(args: argparse.Namespace) -> None:
    """Check if a host is in scope."""
    checker = ScopeChecker(args.db)
    result = checker.is_in_scope(args.check)
    if HAS_RICH:
        color = "green" if result else "red"
        console.print(f"[{color}]{'IN SCOPE' if result else 'OUT OF SCOPE'}[/]: {args.check}")
    else:
        print(f"{'IN SCOPE' if result else 'OUT OF SCOPE'}: {args.check}")
    if not result:
        checker.log_violation(args.check, detail="Manual check")
    sys.exit(0 if result else 1)


def cmd_serve(args: argparse.Namespace) -> None:
    """Start the scope-check API server."""
    asyncio.run(serve_api(args.socket, args.db))


def cmd_import_findings(args: argparse.Namespace) -> None:
    """Import hosts from scan output files."""
    conn = init_db(args.db)
    checker = ScopeChecker(args.db)
    data = load_scope_file(args.import_findings)
    hosts = extract_hosts_from_findings(data)
    in_scope_count = 0
    out_count = 0
    for host, ip in hosts:
        if checker.add_asset(host, ip, source="scan_import"):
            in_scope_count += 1
        else:
            out_count += 1
    log.info(f"[Import] {len(hosts)} hosts: {in_scope_count} in-scope, {out_count} out-of-scope")
    if HAS_RICH:
        console.print(f"[green]{in_scope_count} in-scope[/], [red]{out_count} out-of-scope[/]")


def cmd_violations(args: argparse.Namespace) -> None:
    """Show logged violations."""
    conn = sqlite3.connect(args.db)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT * FROM violations ORDER BY timestamp DESC LIMIT 200").fetchall()
    if not rows:
        print("No violations recorded.")
        return
    if HAS_RICH:
        table = Table(title="Scope Violations")
        table.add_column("Host", style="red")
        table.add_column("Tool", style="yellow")
        table.add_column("Detail")
        table.add_column("Time", style="dim")
        for r in rows:
            table.add_row(r["host"], r["tool"], r["detail"][:80], r["timestamp"])
        console.print(table)
    else:
        for r in rows:
            print(f"  {r['host']} | {r['tool']} | {r['detail']} | {r['timestamp']}")


def cmd_list_assets(args: argparse.Namespace) -> None:
    """List all known assets and their scope status."""
    conn = sqlite3.connect(args.db)
    conn.row_factory = sqlite3.Row
    rows = conn.execute("SELECT * FROM known_assets ORDER BY host").fetchall()
    if HAS_RICH:
        table = Table(title="Known Assets")
        table.add_column("Host", style="cyan")
        table.add_column("IP", style="dim")
        table.add_column("Source")
        table.add_column("In Scope")
        for r in rows:
            color = "green" if r["in_scope"] else "red"
            table.add_row(r["host"], r["ip"], r["source"], f"[{color}]{'Yes' if r['in_scope'] else 'No'}[/]")
        console.print(table)
    else:
        for r in rows:
            print(f"  {r['host']} | {r['ip']} | {r['source']} | {'IN' if r['in_scope'] else 'OUT'}")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Scope Manager — Centralized scope management and enforcement",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--db", default="scope.db", help="SQLite database path")
    parser.add_argument("--init", metavar="FILE", help="Initialize from platform JSON/YAML scope file")
    parser.add_argument("--platform", choices=list(PLATFORM_PARSERS.keys()),
                        help="Override platform detection")
    parser.add_argument("--check", metavar="HOST", help="Check if a host is in scope")
    parser.add_argument("--serve", action="store_true", help="Start API server on unix socket")
    parser.add_argument("--socket", default="/tmp/scope.sock", help="Unix socket path for API")
    parser.add_argument("--import-findings", metavar="FILE", help="Import hosts from scan output JSON")
    parser.add_argument("--violations", action="store_true", help="Show scope violations")
    parser.add_argument("--list-assets", action="store_true", help="List all known assets")
    parser.add_argument("--report", metavar="DIR", help="Generate JSON+HTML report to directory")

    args = parser.parse_args()

    if args.init:
        cmd_init(args)
    elif args.check:
        cmd_check(args)
    elif args.serve:
        cmd_serve(args)
    elif args.import_findings:
        cmd_import_findings(args)
    elif args.violations:
        cmd_violations(args)
    elif args.list_assets:
        cmd_list_assets(args)

    if args.report:
        conn = init_db(args.db)
        generate_report(conn, args.report)

    if not any([args.init, args.check, args.serve, args.import_findings,
                args.violations, args.list_assets, args.report]):
        parser.print_help()


if __name__ == "__main__":
    main()
