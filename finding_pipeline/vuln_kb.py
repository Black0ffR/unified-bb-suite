#!/usr/bin/env python3
"""
vuln_kb.py — Vulnerability Knowledge Base
==========================================
Author  : Bug Bounty Workflow Suite
License : MIT (for authorized use only)

Features:
  - SQLite-backed local knowledge base for past findings, techniques, and bypasses
  - Tables: findings, techniques, bypasses
  - Import findings from nuclei-harvest, correlator, or any tool output JSON
  - Search by technology, vulnerability class, WAF type, technique, keyword
  - Suggest relevant techniques and bypasses during triage based on target technology
  - Statistics: most common finding types, success rates, technology-specific patterns
  - Export as Markdown reference document
  - Dual JSON + HTML report output

Usage:
  vuln_kb.py --import <json>
  vuln_kb.py --search <query>
  vuln_kb.py --suggest <technology>
  vuln_kb.py --stats
  vuln_kb.py --export-md
  vuln_kb.py --add-finding

LEGAL: Only use against targets you have explicit written authorization to test.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime
import json
import os
import sqlite3
import sys
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from typing import Any

try:
    import httpx
    HAS_HTTPX = True
except ImportError:
    HAS_HTTPX = False

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    HAS_RICH = True
    console = Console()
except ImportError:
    HAS_RICH = False
    console = None

import logging
logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")
log = logging.getLogger("vuln_kb")


# ═════════════════════════════════════════════════════════════════════════════
# DATABASE SCHEMA
# ═════════════════════════════════════════════════════════════════════════════

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS findings (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    host        TEXT    NOT NULL,
    vuln_type   TEXT    NOT NULL,
    technique   TEXT    DEFAULT '',
    payload     TEXT    DEFAULT '',
    bypass      TEXT    DEFAULT '',
    outcome     TEXT    DEFAULT '',
    notes       TEXT    DEFAULT '',
    technology  TEXT    DEFAULT '',
    severity    TEXT    DEFAULT 'MEDIUM',
    cvss        REAL    DEFAULT 0.0,
    source_tool TEXT    DEFAULT '',
    created_at  TEXT    DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS techniques (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    vuln_class  TEXT    NOT NULL,
    description TEXT    DEFAULT '',
    tools_used  TEXT    DEFAULT '',
    success_rate REAL   DEFAULT 0.0,
    notes       TEXT    DEFAULT '',
    created_at  TEXT    DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS bypasses (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    waf_type        TEXT    NOT NULL,
    technique       TEXT    DEFAULT '',
    payload_template TEXT   DEFAULT '',
    success_rate    REAL    DEFAULT 0.0,
    notes           TEXT    DEFAULT '',
    created_at      TEXT    DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_findings_host      ON findings(host);
CREATE INDEX IF NOT EXISTS idx_findings_vuln_type  ON findings(vuln_type);
CREATE INDEX IF NOT EXISTS idx_findings_technology ON findings(technology);
CREATE INDEX IF NOT EXISTS idx_techniques_vuln_cls ON techniques(vuln_class);
CREATE INDEX IF NOT EXISTS idx_bypasses_waf_type   ON bypasses(waf_type);
"""

DEFAULT_DB = os.path.expanduser("~/.bb-vuln-kb.db")

# Technology-to-vuln-class heuristics for suggestions
TECH_VULN_MAP = {
    "wordpress": ["xss", "rce", "plugin-vuln", "auth-bypass", "sqli", "file-upload"],
    "drupal": ["rce", "sqli", "auth-bypass", "xss", "deserialization"],
    "jira": ["ssrf", "idor", "auth-bypass", "xss", "info-disclosure"],
    "nginx": ["misconfiguration", "path-traversal", "header-injection"],
    "apache": ["path-traversal", "ssrf", "misconfiguration", "xss"],
    "node": ["prototype-pollution", "ssrf", "xss", "sqli", "deserialization"],
    "java": ["deserialization", "sqli", "ssrf", "xxe", "rce"],
    "php": ["rce", "sqli", "lfi", "rfi", "xss", "file-upload"],
    "django": ["sqli", "xss", "ssrf", "auth-bypass"],
    "flask": ["ssti", "ssrf", "xss", "auth-bypass"],
    "rails": ["sqli", "deserialization", "ssrf", "idor"],
    "aws": ["ssrf", "misconfiguration", "info-disclosure", "bucket-takeover"],
    "cloudflare": ["bypass", "origin-exposure", "waf-bypass"],
    "iis": ["path-traversal", "rce", "auth-bypass", "xss"],
    "aspnet": ["deserialization", "path-traversal", "xss", "sqli"],
}


# ═════════════════════════════════════════════════════════════════════════════
# DATA MODELS
# ═════════════════════════════════════════════════════════════════════════════

@dataclass
class Finding:
    host: str
    vuln_type: str
    technique: str = ""
    payload: str = ""
    bypass: str = ""
    outcome: str = ""
    notes: str = ""
    technology: str = ""
    severity: str = "MEDIUM"
    cvss: float = 0.0
    source_tool: str = ""


@dataclass
class Technique:
    vuln_class: str
    description: str = ""
    tools_used: str = ""
    success_rate: float = 0.0
    notes: str = ""


@dataclass
class Bypass:
    waf_type: str
    technique: str = ""
    payload_template: str = ""
    success_rate: float = 0.0
    notes: str = ""


# ═════════════════════════════════════════════════════════════════════════════
# KNOWLEDGE BASE ENGINE
# ═════════════════════════════════════════════════════════════════════════════

class VulnKnowledgeBase:
    """SQLite-backed vulnerability knowledge base."""

    def __init__(self, db_path: str = DEFAULT_DB):
        self.db_path = db_path
        self._init_db()

    def _init_db(self) -> None:
        conn = sqlite3.connect(self.db_path)
        conn.executescript(SCHEMA_SQL)
        conn.commit()
        conn.close()

    def _conn(self) -> sqlite3.Connection:
        return sqlite3.connect(self.db_path)

    # ── Findings CRUD ──────────────────────────────────────────────────────

    def add_finding(self, f: Finding) -> int:
        conn = self._conn()
        cur = conn.execute(
            "INSERT INTO findings (host,vuln_type,technique,payload,bypass,outcome,notes,"
            "technology,severity,cvss,source_tool) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (f.host, f.vuln_type, f.technique, f.payload, f.bypass, f.outcome, f.notes,
             f.technology, f.severity, f.cvss, f.source_tool),
        )
        conn.commit()
        fid = cur.lastrowid
        conn.close()
        return fid or 0

    def import_json(self, path: str) -> int:
        """Import findings from a JSON file (any tool output or list of findings)."""
        try:
            with open(path) as fh:
                data = json.load(fh)
        except Exception as exc:
            log.error(f"[KB] Failed to load {path}: {exc}")
            return 0

        # Normalize to a list of finding dicts
        items: list[dict] = []
        if isinstance(data, list):
            items = data
        elif isinstance(data, dict):
            # Try common keys
            for key in ("findings", "results", "resolved_subdomains", "all_secrets",
                        "entities", "chains", "prioritized_queue"):
                if key in data and isinstance(data[key], list):
                    items.extend(data[key])
            # If still empty, treat the dict itself as a single finding
            if not items:
                items = [data]

        count = 0
        for item in items:
            if not isinstance(item, dict):
                continue
            f = Finding(
                host=item.get("host", item.get("url", item.get("subdomain", item.get("value", "")))),
                vuln_type=item.get("vuln_type", item.get("type", item.get("title", item.get("vuln_class", "unknown")))),
                technique=item.get("technique", ""),
                payload=item.get("payload", item.get("value", ""))[:500],
                bypass=item.get("bypass", ""),
                outcome=item.get("outcome", item.get("severity", "")),
                notes=item.get("notes", item.get("detail", item.get("evidence", item.get("description", ""))))[:1000],
                technology=item.get("technology", item.get("tech", "")),
                severity=item.get("severity", "MEDIUM"),
                cvss=item.get("cvss", item.get("cvss_combined", 0.0)),
                source_tool=item.get("source", item.get("source_tool", "")),
            )
            if f.host or f.vuln_type != "unknown":
                self.add_finding(f)
                count += 1
        log.info(f"[KB] Imported {count} findings from {path}")
        return count

    def search(self, query: str, limit: int = 50) -> list[dict]:
        """Search across all tables by keyword."""
        conn = self._conn()
        conn.row_factory = sqlite3.Row
        like = f"%{query}%"
        results: list[dict] = []

        # Search findings
        rows = conn.execute(
            "SELECT * FROM findings WHERE host LIKE ? OR vuln_type LIKE ? OR technique LIKE ? "
            "OR payload LIKE ? OR bypass LIKE ? OR technology LIKE ? OR notes LIKE ? "
            "ORDER BY created_at DESC LIMIT ?",
            (like, like, like, like, like, like, like, limit),
        ).fetchall()
        for r in rows:
            results.append({"table": "findings", **dict(r)})

        # Search techniques
        rows = conn.execute(
            "SELECT * FROM techniques WHERE vuln_class LIKE ? OR description LIKE ? "
            "OR tools_used LIKE ? LIMIT ?",
            (like, like, like, limit),
        ).fetchall()
        for r in rows:
            results.append({"table": "techniques", **dict(r)})

        # Search bypasses
        rows = conn.execute(
            "SELECT * FROM bypasses WHERE waf_type LIKE ? OR technique LIKE ? "
            "OR payload_template LIKE ? LIMIT ?",
            (like, like, like, limit),
        ).fetchall()
        for r in rows:
            results.append({"table": "bypasses", **dict(r)})

        conn.close()
        return results

    def suggest(self, technology: str) -> dict:
        """Suggest relevant techniques and bypasses for a target technology."""
        tech_lower = technology.lower().strip()
        conn = self._conn()
        conn.row_factory = sqlite3.Row

        # Heuristic vuln classes from map
        suggested_classes = TECH_VULN_MAP.get(tech_lower, [])

        # Find past findings for this technology
        tech_findings = conn.execute(
            "SELECT vuln_type, COUNT(*) as cnt, AVG(cvss) as avg_cvss "
            "FROM findings WHERE technology LIKE ? GROUP BY vuln_type ORDER BY cnt DESC",
            (f"%{tech_lower}%",),
        ).fetchall()

        # Find matching techniques
        tech_results = []
        if suggested_classes:
            placeholders = ",".join("?" * len(suggested_classes))
            tech_results = [dict(r) for r in conn.execute(
                f"SELECT * FROM techniques WHERE vuln_class IN ({placeholders})",
                suggested_classes,
            ).fetchall()]

        # Find bypasses for WAFs common to this tech
        waf_keywords = ["cloudflare", "akamai", "incapsula", "sucuri", "imperva", "aws"]
        bypass_results = []
        for wk in waf_keywords:
            rows = conn.execute(
                "SELECT * FROM bypasses WHERE waf_type LIKE ?", (f"%{wk}%",),
            ).fetchall()
            bypass_results.extend(dict(r) for r in rows)

        conn.close()

        return {
            "technology": technology,
            "suggested_vuln_classes": suggested_classes,
            "past_findings": [dict(r) for r in tech_findings],
            "matching_techniques": tech_results,
            "relevant_bypasses": bypass_results,
        }

    def stats(self) -> dict:
        """Compute statistics on the knowledge base."""
        conn = self._conn()
        conn.row_factory = sqlite3.Row

        total_findings = conn.execute("SELECT COUNT(*) FROM findings").fetchone()[0]
        total_techniques = conn.execute("SELECT COUNT(*) FROM techniques").fetchone()[0]
        total_bypasses = conn.execute("SELECT COUNT(*) FROM bypasses").fetchone()[0]

        # Most common finding types
        common_types = [dict(r) for r in conn.execute(
            "SELECT vuln_type, COUNT(*) as cnt FROM findings GROUP BY vuln_type ORDER BY cnt DESC LIMIT 20"
        ).fetchall()] if total_findings else []

        # Severity distribution
        sev_dist = dict(conn.execute(
            "SELECT severity, COUNT(*) FROM findings GROUP BY severity"
        ).fetchall()) if total_findings else {}

        # Technology-specific patterns
        tech_patterns = [dict(r) for r in conn.execute(
            "SELECT technology, COUNT(*) as cnt, GROUP_CONCAT(DISTINCT vuln_type) as vuln_types "
            "FROM findings WHERE technology != '' GROUP BY technology ORDER BY cnt DESC LIMIT 15"
        ).fetchall()] if total_findings else []

        # Technique success rates
        tech_rates = [dict(r) for r in conn.execute(
            "SELECT vuln_class, success_rate, tools_used FROM techniques "
            "WHERE success_rate > 0 ORDER BY success_rate DESC LIMIT 15"
        ).fetchall()] if total_techniques else []

        # Bypass success rates
        bypass_rates = [dict(r) for r in conn.execute(
            "SELECT waf_type, technique, success_rate FROM bypasses "
            "WHERE success_rate > 0 ORDER BY success_rate DESC LIMIT 15"
        ).fetchall()] if total_bypasses else []

        conn.close()
        return {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "total_findings": total_findings,
            "total_techniques": total_techniques,
            "total_bypasses": total_bypasses,
            "common_vuln_types": common_types,
            "severity_distribution": sev_dist,
            "technology_patterns": tech_patterns,
            "technique_success_rates": tech_rates,
            "bypass_success_rates": bypass_rates,
        }

    def add_technique(self, t: Technique) -> int:
        conn = self._conn()
        cur = conn.execute(
            "INSERT INTO techniques (vuln_class,description,tools_used,success_rate,notes) "
            "VALUES (?,?,?,?,?)",
            (t.vuln_class, t.description, t.tools_used, t.success_rate, t.notes),
        )
        conn.commit()
        tid = cur.lastrowid
        conn.close()
        return tid or 0

    def add_bypass(self, b: Bypass) -> int:
        conn = self._conn()
        cur = conn.execute(
            "INSERT INTO bypasses (waf_type,technique,payload_template,success_rate,notes) "
            "VALUES (?,?,?,?,?)",
            (b.waf_type, b.technique, b.payload_template, b.success_rate, b.notes),
        )
        conn.commit()
        bid = cur.lastrowid
        conn.close()
        return bid or 0

    # ── Export ─────────────────────────────────────────────────────────────

    def export_markdown(self, output_path: str) -> None:
        """Export the entire knowledge base as a Markdown reference document."""
        conn = self._conn()
        conn.row_factory = sqlite3.Row
        lines = [
            "# Vulnerability Knowledge Base",
            f"_Generated: {datetime.datetime.now(datetime.timezone.utc).isoformat()}_",
            "",
        ]

        # Findings
        findings = conn.execute("SELECT * FROM findings ORDER BY created_at DESC").fetchall()
        lines.append(f"## Findings ({len(findings)})")
        lines.append("")
        for f in findings:
            d = dict(f)
            lines.append(f"### {d['vuln_type']} — {d['host']}")
            lines.append(f"- **Severity:** {d['severity']} | **CVSS:** {d['cvss']}")
            if d.get("technology"):
                lines.append(f"- **Technology:** {d['technology']}")
            if d.get("technique"):
                lines.append(f"- **Technique:** {d['technique']}")
            if d.get("payload"):
                lines.append(f"- **Payload:** `{d['payload'][:200]}`")
            if d.get("bypass"):
                lines.append(f"- **Bypass:** {d['bypass']}")
            if d.get("outcome"):
                lines.append(f"- **Outcome:** {d['outcome']}")
            if d.get("notes"):
                lines.append(f"- **Notes:** {d['notes'][:300]}")
            if d.get("source_tool"):
                lines.append(f"- **Source:** {d['source_tool']}")
            lines.append("")

        # Techniques
        techniques = conn.execute("SELECT * FROM techniques ORDER BY vuln_class").fetchall()
        lines.append(f"## Techniques ({len(techniques)})")
        lines.append("")
        for t in techniques:
            d = dict(t)
            lines.append(f"### {d['vuln_class']}")
            if d.get("description"):
                lines.append(f"- **Description:** {d['description']}")
            if d.get("tools_used"):
                lines.append(f"- **Tools:** {d['tools_used']}")
            if d.get("success_rate"):
                lines.append(f"- **Success Rate:** {d['success_rate']:.0%}")
            lines.append("")

        # Bypasses
        bypasses = conn.execute("SELECT * FROM bypasses ORDER BY waf_type").fetchall()
        lines.append(f"## Bypasses ({len(bypasses)})")
        lines.append("")
        for b in bypasses:
            d = dict(b)
            lines.append(f"### {d['waf_type']}")
            if d.get("technique"):
                lines.append(f"- **Technique:** {d['technique']}")
            if d.get("payload_template"):
                lines.append(f"- **Payload Template:** `{d['payload_template'][:200]}`")
            if d.get("success_rate"):
                lines.append(f"- **Success Rate:** {d['success_rate']:.0%}")
            lines.append("")

        conn.close()
        with open(output_path, "w") as f:
            f.write("\n".join(lines))
        log.info(f"[KB] Markdown exported to {output_path}")


# ═════════════════════════════════════════════════════════════════════════════
# REPORT GENERATORS
# ═════════════════════════════════════════════════════════════════════════════

def generate_html_report(stats: dict, output_path: str) -> None:
    """Generate an HTML knowledge base report."""
    type_rows = "".join(
        f'<tr><td>{t["vuln_type"]}</td><td>{t["cnt"]}</td></tr>'
        for t in stats["common_vuln_types"]
    )
    tech_rows = "".join(
        f'<tr><td>{p["technology"]}</td><td>{p["cnt"]}</td><td>{p["vuln_types"][:100]}</td></tr>'
        for p in stats["technology_patterns"]
    )
    sev_items = " | ".join(f"{k}: {v}" for k, v in stats["severity_distribution"].items())
    html = f"""<!DOCTYPE html>
<html><head><title>Vuln KB Report</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;background:#1a1a2e;color:#e0e0e0}}
h1{{color:#00d4ff}}h2{{color:#ff6b6b;border-bottom:1px solid #333;padding-bottom:4px}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}}
th,td{{border:1px solid #333;padding:6px 10px;text-align:left;font-size:0.85rem}}
th{{background:#16213e;color:#00d4ff}}tr:nth-child(even){{background:#0f3460}}
</style></head><body>
<h1>Vulnerability Knowledge Base</h1>
<p>Findings: {stats['total_findings']} | Techniques: {stats['total_techniques']} |
Bypasses: {stats['total_bypasses']}</p>
<p>Severity Distribution: {sev_items or 'N/A'}</p>
<h2>Most Common Vulnerability Types</h2><table>
<tr><th>Vuln Type</th><th>Count</th></tr>
{type_rows or '<tr><td colspan="2">No findings yet</td></tr>'}</table>
<h2>Technology-Specific Patterns</h2><table>
<tr><th>Technology</th><th>Count</th><th>Vuln Types</th></tr>
{tech_rows or '<tr><td colspan="3">No data yet</td></tr>'}</table>
</body></html>"""
    with open(output_path, "w") as f:
        f.write(html)


# ═════════════════════════════════════════════════════════════════════════════
# INTERACTIVE ADD-FINDING
# ═════════════════════════════════════════════════════════════════════════════

def interactive_add_finding(kb: VulnKnowledgeBase) -> None:
    """Prompt user to add a finding interactively."""
    def _prompt(label: str, default: str = "") -> str:
        try:
            val = input(f"  {label} [{'('+default+')' if default else ''}]: ").strip()
            return val or default
        except (EOFError, KeyboardInterrupt):
            return default

    print("\n--- Add New Finding ---")
    host = _prompt("Host")
    vuln_type = _prompt("Vulnerability Type")
    if not host and not vuln_type:
        print("  Aborted: host or vuln_type required.")
        return
    f = Finding(
        host=host,
        vuln_type=vuln_type,
        technique=_prompt("Technique"),
        payload=_prompt("Payload"),
        bypass=_prompt("Bypass"),
        outcome=_prompt("Outcome"),
        notes=_prompt("Notes"),
        technology=_prompt("Technology"),
        severity=_prompt("Severity", "MEDIUM"),
        cvss=float(_prompt("CVSS", "0.0")),
        source_tool=_prompt("Source Tool", "manual"),
    )
    fid = kb.add_finding(f)
    print(f"  Added finding #{fid}")


# ═════════════════════════════════════════════════════════════════════════════
# MAIN
# ═════════════════════════════════════════════════════════════════════════════

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Vulnerability Knowledge Base — Local searchable KB for findings, techniques, and bypasses",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--db", default=DEFAULT_DB, help="SQLite database path")
    parser.add_argument("--import", dest="import_json", metavar="JSON", help="Import findings from JSON file")
    parser.add_argument("--search", metavar="QUERY", help="Search the knowledge base")
    parser.add_argument("--suggest", metavar="TECH", help="Suggest techniques/bypasses for a technology")
    parser.add_argument("--stats", action="store_true", help="Show knowledge base statistics")
    parser.add_argument("--export-md", metavar="FILE", help="Export as Markdown reference document")
    parser.add_argument("--add-finding", action="store_true", help="Interactively add a finding")
    parser.add_argument("--add-technique", nargs=5, metavar=("CLASS", "DESC", "TOOLS", "RATE", "NOTES"),
                        help="Add a technique")
    parser.add_argument("--add-bypass", nargs=5, metavar=("WAF", "TECH", "PAYLOAD", "RATE", "NOTES"),
                        help="Add a bypass")
    parser.add_argument("--output", default="vuln_kb_report", help="Output directory for reports")

    args = parser.parse_args()
    kb = VulnKnowledgeBase(args.db)

    if args.import_json:
        count = kb.import_json(args.import_json)
        if HAS_RICH:
            console.print(f"[green]Imported {count} findings[/]")
        else:
            print(f"Imported {count} findings")

    elif args.search:
        results = kb.search(args.search)
        if HAS_RICH:
            if not results:
                console.print(f"[yellow]No results for '{args.search}'[/]")
            else:
                table = Table(title=f"Search: {args.search}")
                table.add_column("Table", style="dim")
                table.add_column("Key Info", style="cyan")
                table.add_column("Details", style="white")
                for r in results[:30]:
                    tbl = r.get("table", "")
                    if tbl == "findings":
                        key = f"{r.get('vuln_type','')} @ {r.get('host','')}"
                        det = f"sev={r.get('severity','')} tech={r.get('technology','')}"
                    elif tbl == "techniques":
                        key = r.get("vuln_class", "")
                        det = f"tools={r.get('tools_used','')} rate={r.get('success_rate',0):.0%}"
                    else:
                        key = f"{r.get('waf_type','')} → {r.get('technique','')}"
                        det = r.get("payload_template", "")[:60]
                    table.add_row(tbl, key, det)
                console.print(table)
        else:
            for r in results[:30]:
                print(f"  [{r.get('table')}] {r}")

        # Write search results as JSON
        os.makedirs(args.output, exist_ok=True)
        with open(os.path.join(args.output, "search_results.json"), "w") as f:
            json.dump(results, f, indent=2, default=str)

    elif args.suggest:
        suggestion = kb.suggest(args.suggest)
        if HAS_RICH:
            console.print(Panel(
                f"Technology: [cyan]{args.suggest}[/]\n"
                f"Suggested vuln classes: [yellow]{', '.join(suggestion['suggested_vuln_classes']) or 'N/A'}[/]\n"
                f"Past findings: {len(suggestion['past_findings'])} | "
                f"Techniques: {len(suggestion['matching_techniques'])} | "
                f"Bypasses: {len(suggestion['relevant_bypasses'])}",
                title="Suggestion",
            ))
        else:
            print(f"Tech: {args.suggest}")
            print(f"  Suggested: {', '.join(suggestion['suggested_vuln_classes']) or 'N/A'}")
            print(f"  Past: {len(suggestion['past_findings'])} | "
                  f"Techniques: {len(suggestion['matching_techniques'])} | "
                  f"Bypasses: {len(suggestion['relevant_bypasses'])}")

        os.makedirs(args.output, exist_ok=True)
        with open(os.path.join(args.output, "suggestions.json"), "w") as f:
            json.dump(suggestion, f, indent=2, default=str)

    elif args.stats:
        s = kb.stats()
        if HAS_RICH:
            console.print(Panel(
                f"Findings: [cyan]{s['total_findings']}[/] | "
                f"Techniques: [yellow]{s['total_techniques']}[/] | "
                f"Bypasses: [green]{s['total_bypasses']}[/]\n"
                f"Severity: {', '.join(f'{k}={v}' for k, v in s['severity_distribution'].items()) or 'N/A'}",
                title="KB Statistics",
            ))
            if s["common_vuln_types"]:
                table = Table(title="Top Vuln Types")
                table.add_column("Type", style="cyan")
                table.add_column("Count", style="yellow")
                for t in s["common_vuln_types"][:15]:
                    table.add_row(t["vuln_type"], str(t["cnt"]))
                console.print(table)
        else:
            print(f"Findings: {s['total_findings']} | Techniques: {s['total_techniques']} | "
                  f"Bypasses: {s['total_bypasses']}")

        # Write reports
        os.makedirs(args.output, exist_ok=True)
        with open(os.path.join(args.output, "kb_stats.json"), "w") as f:
            json.dump(s, f, indent=2, default=str)
        generate_html_report(s, os.path.join(args.output, "kb_report.html"))

    elif args.export_md:
        kb.export_markdown(args.export_md)
        if HAS_RICH:
            console.print(f"[green]Markdown exported to {args.export_md}[/]")

    elif args.add_finding:
        interactive_add_finding(kb)

    elif args.add_technique:
        cls, desc, tools, rate, notes = args.add_technique
        tid = kb.add_technique(Technique(cls, desc, tools, float(rate), notes))
        if HAS_RICH:
            console.print(f"[green]Added technique #{tid}[/]")

    elif args.add_bypass:
        waf, tech, payload, rate, notes = args.add_bypass
        bid = kb.add_bypass(Bypass(waf, tech, payload, float(rate), notes))
        if HAS_RICH:
            console.print(f"[green]Added bypass #{bid}[/]")

    else:
        parser.print_help()


if __name__ == "__main__":
    main()
