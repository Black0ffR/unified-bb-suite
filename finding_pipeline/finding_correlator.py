#!/usr/bin/env python3
"""
correlator.py — Cross-Tool Finding Correlation & Knowledge Graph Builder
========================================================================
Author  : Bug Bounty Workflow Suite
License : MIT (for authorized use only)

Features:
  - Parse findings from ALL tool outputs in the workflow suite
  - Build an entity graph: hosts, IPs, domains, credentials, endpoints, vulns
  - Detect cross-tool attack chains beyond nuclei-harvest's 3 built-in chains
  - Calculate combined CVSS scores for chains
  - Output: correlation graph (JSON + Graphviz DOT), impact chains, dedup report
  - Export to Neo4j CSV format

Attack chains detected:
  * Cloud bucket + discovered credentials = possible data access
  * CORS misconfiguration + OAuth vulnerability = cross-origin token theft
  * JS secret + cloud metadata SSRF = credential chain
  * Exposed Git + hardcoded secret in source = full compromise
  * Subdomain takeover + header audit finding = amplified impact
  * Parameter discovery + API IDOR = privilege escalation chain

Usage:
  correlator.py --findings-dir <dir> --output <dir>
  correlator.py --findings-dir <dir> --chains-only
  correlator.py --findings-dir <dir> --graph
  correlator.py --findings-dir <dir> --dedup
  correlator.py --findings-dir <dir> --neo4j-csv

LEGAL: Only use against targets you have explicit written authorization to test.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from pathlib import Path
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
    from rich.tree import Tree
    HAS_RICH = True
    console = Console()
except ImportError:
    HAS_RICH = False
    console = None

import logging
logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")
log = logging.getLogger("correlator")


# ═════════════════════════════════════════════════════════════════════════════
# ENTITY TYPES
# ═════════════════════════════════════════════════════════════════════════════

@dataclass
class Entity:
    id: str
    type: str          # host|ip|domain|credential|endpoint|vulnerability|cloud_resource
    value: str
    source: str = ""   # tool that discovered it
    severity: str = ""
    metadata: dict = field(default_factory=dict)


@dataclass
class Edge:
    source_id: str
    target_id: str
    relation: str      # resolves_to|has_credential|has_vuln|hosts|contains|chains_with
    metadata: dict = field(default_factory=dict)


@dataclass
class AttackChain:
    name: str
    description: str
    entities: list[str]      # entity IDs in the chain
    severity: str            # combined severity
    cvss_combined: float     # combined CVSS score
    evidence: str
    chain_type: str = ""


@dataclass
class CorrelationReport:
    target: str = ""
    scan_time: str = ""
    findings_dir: str = ""
    total_entities: int = 0
    total_edges: int = 0
    total_chains: int = 0
    entities: list[dict] = field(default_factory=list)
    edges: list[dict] = field(default_factory=list)
    chains: list[dict] = field(default_factory=list)
    dedup_summary: dict = field(default_factory=dict)


# ═════════════════════════════════════════════════════════════════════════════
# FINDING PARSERS — one per tool output format
# ═════════════════════════════════════════════════════════════════════════════

def _safe_load(path: str) -> dict | list:
    """Load JSON file, return empty dict on error."""
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return {}


def parse_subtakeover(data: dict) -> tuple[list[Entity], list[Edge]]:
    """Parse subtakeover scan.json."""
    entities, edges = [], []
    for entry in data.get("resolved_subdomains", []):
        host = entry.get("subdomain", "")
        eid = f"host:{host}"
        entities.append(Entity(eid, "host", host, "subtakeover",
                               "HIGH" if entry.get("takeover_possible") else "LOW"))
        for ip in entry.get("a_records", []):
            ipid = f"ip:{ip}"
            entities.append(Entity(ipid, "ip", ip, "subtakeover"))
            edges.append(Edge(eid, ipid, "resolves_to"))
        for cname in entry.get("cname_chain", []):
            cid = f"host:{cname}"
            entities.append(Entity(cid, "host", cname, "subtakeover"))
            edges.append(Edge(eid, cid, "cname_to"))
    return entities, edges


def parse_reconharvest(data: dict) -> tuple[list[Entity], list[Edge]]:
    """Parse reconharvest recon-report-v2.json."""
    entities, edges = [], []
    for hr in data.get("host_reports", []):
        host = hr.get("host", "")
        ip = hr.get("ip", "")
        eid = f"host:{host}"
        entities.append(Entity(eid, "host", host, "reconharvest"))
        if ip:
            ipid = f"ip:{ip}"
            entities.append(Entity(ipid, "ip", ip, "reconharvest"))
            edges.append(Edge(eid, ipid, "resolves_to"))
    return entities, edges


def parse_jsreaper(data: dict) -> tuple[list[Entity], list[Edge]]:
    """Parse jsreaper js-findings.json."""
    entities, edges = [], []
    for s in data.get("all_secrets", []):
        host = s.get("host", "")
        stype = s.get("secret_type", "")
        val = s.get("value", "")
        eid = f"cred:{host}:{stype}"
        entities.append(Entity(eid, "credential", f"{stype}:{val}", "jsreaper",
                               s.get("severity", "MEDIUM"),
                               {"type": stype, "value": val}))
        if host:
            edges.append(Edge(f"host:{host}", eid, "has_credential"))
    for ep in data.get("all_endpoints", []):
        host = ep.get("host", "")
        endpoint = ep.get("endpoint", "")
        eid = f"endpoint:{host}{endpoint}"
        entities.append(Entity(eid, "endpoint", endpoint, "jsreaper",
                               metadata={"method": ep.get("method", "")}))
        if host:
            edges.append(Edge(f"host:{host}", eid, "hosts"))
    return entities, edges


def parse_generic_findings(data: dict, tool_name: str) -> tuple[list[Entity], list[Edge]]:
    """Generic parser for tools that output flat finding lists."""
    entities, edges = [], []
    findings = data.get("findings", data.get("results", []))
    if isinstance(data, list):
        findings = data
    for f in findings:
        if not isinstance(f, dict):
            continue
        host = f.get("host", f.get("url", ""))
        severity = f.get("severity", "MEDIUM")
        title = f.get("title", f.get("type", "finding"))
        eid = f"vuln:{tool_name}:{host}:{title}"[:120]
        entities.append(Entity(eid, "vulnerability", title, tool_name, severity,
                               {"detail": f.get("detail", f.get("evidence", ""))[:200]}))
        if host:
            host_clean = host.split("/")[2] if "://" in host else host
            edges.append(Edge(f"host:{host_clean}", eid, "has_vuln"))
    return entities, edges


def parse_cloudexpose(data: dict) -> tuple[list[Entity], list[Edge]]:
    """Parse cloudexpose cloud-findings.json."""
    entities, edges = [], []
    for f in data.get("findings", []):
        name = f.get("resource_name", "")
        rtype = f.get("resource_type", "")
        eid = f"cloud:{rtype}:{name}"
        entities.append(Entity(eid, "cloud_resource", f"{rtype}:{name}", "cloudexpose",
                               f.get("severity", "HIGH"),
                               {"allows_write": f.get("allows_write", False),
                                "allows_read": f.get("allows_read", False)}))
    return entities, edges


PARSER_MAP = {
    "scan.json": parse_subtakeover,
    "recon-report-v2.json": parse_reconharvest,
    "js-findings.json": parse_jsreaper,
    "cloud-findings.json": parse_cloudexpose,
}


# ═════════════════════════════════════════════════════════════════════════════
# CORRELATION ENGINE
# ═════════════════════════════════════════════════════════════════════════════

class CorrelationEngine:
    """Build entity graph and detect cross-tool attack chains."""

    def __init__(self):
        self.entities: dict[str, Entity] = {}
        self.edges: list[Edge] = []
        self.chains: list[AttackChain] = []

    def add_entities(self, entities: list[Entity], edges: list[Edge]) -> None:
        for e in entities:
            if e.id not in self.entities:
                self.entities[e.id] = e
            else:
                # Merge metadata
                existing = self.entities[e.id]
                if e.severity and (not existing.severity or
                                   self._sev_rank(e.severity) < self._sev_rank(existing.severity)):
                    existing.severity = e.severity
                existing.metadata.update(e.metadata)
        self.edges.extend(edges)

    def _sev_rank(self, s: str) -> int:
        return {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}.get(s, 5)

    def _find_by_type(self, etype: str) -> list[Entity]:
        return [e for e in self.entities.values() if e.type == etype]

    def _find_edges_from(self, source_id: str, relation: str = "") -> list[Edge]:
        return [e for e in self.edges
                if e.source_id == source_id and (not relation or e.relation == relation)]

    def _find_edges_to(self, target_id: str, relation: str = "") -> list[Edge]:
        return [e for e in self.edges
                if e.target_id == target_id and (not relation or e.relation == relation)]

    def _hosts_for_entity(self, entity_id: str) -> list[str]:
        """Find hosts connected to an entity (directly or transitively)."""
        hosts = set()
        for edge in self.edges:
            if edge.target_id == entity_id and edge.source_id.startswith("host:"):
                hosts.add(edge.source_id)
            if edge.source_id == entity_id and edge.target_id.startswith("host:"):
                hosts.add(edge.target_id)
        return list(hosts)

    def detect_chains(self) -> list[AttackChain]:
        """Detect all cross-tool attack chains."""
        self.chains = []
        self._chain_cloud_plus_creds()
        self._chain_cors_plus_oauth()
        self._chain_js_secret_plus_ssrf()
        self._chain_git_plus_secret()
        self._chain_subtakeover_plus_header()
        self._chain_param_plus_idor()
        return self.chains

    def _chain_cloud_plus_creds(self) -> None:
        """Cloud bucket + discovered credentials = possible data access."""
        clouds = self._find_by_type("cloud_resource")
        creds = self._find_by_type("credential")
        for cloud in clouds:
            cloud_hosts = self._hosts_for_entity(cloud.id)
            for cred in creds:
                cred_hosts = self._hosts_for_entity(cred.id)
                shared = set(cloud_hosts) & set(cred_hosts)
                if shared:
                    cvss = min(10.0, 7.5 + 2.0)  # Amplified
                    self.chains.append(AttackChain(
                        name="Cloud Bucket + Credentials Chain",
                        description=f"Cloud resource '{cloud.value}' on same host as credential '{cred.value}' — "
                                    f"credentials may grant access to cloud storage",
                        entities=[cloud.id, cred.id] + list(shared),
                        severity="CRITICAL", cvss_combined=cvss,
                        evidence=f"Cloud: {cloud.value}, Cred: {cred.value}, Shared hosts: {shared}",
                        chain_type="cloud_plus_creds",
                    ))

    def _chain_cors_plus_oauth(self) -> None:
        """CORS misconfiguration + OAuth vulnerability = cross-origin token theft."""
        cors_vulns = [e for e in self._find_by_type("vulnerability")
                      if "cors" in e.value.lower() or "cors" in e.metadata.get("detail", "").lower()]
        oauth_vulns = [e for e in self._find_by_type("vulnerability")
                       if "oauth" in e.value.lower() or e.source == "oauthprobe"]
        if cors_vulns and oauth_vulns:
            cors_hosts = set()
            for v in cors_vulns:
                cors_hosts.update(self._hosts_for_entity(v.id))
            for ov in oauth_vulns:
                oauth_hosts = set(self._hosts_for_entity(ov.id))
                shared = cors_hosts & oauth_hosts
                if shared:
                    self.chains.append(AttackChain(
                        name="CORS + OAuth Token Theft Chain",
                        description="CORS misconfiguration on same host as OAuth vulnerability — "
                                    "attacker can steal OAuth tokens cross-origin",
                        entities=[v.id for v in cors_vulns] + [ov.id] + list(shared),
                        severity="CRITICAL", cvss_combined=9.1,
                        evidence=f"CORS + OAuth on shared hosts: {shared}",
                        chain_type="cors_plus_oauth",
                    ))

    def _chain_js_secret_plus_ssrf(self) -> None:
        """JS secret + cloud metadata SSRF = credential chain."""
        js_creds = [e for e in self._find_by_type("credential") if e.source == "jsreaper"]
        ssrf_vulns = [e for e in self._find_by_type("vulnerability")
                      if "ssrf" in e.value.lower() or e.source == "ssrfprobe"]
        if js_creds and ssrf_vulns:
            self.chains.append(AttackChain(
                name="JS Secret + SSRF Credential Chain",
                description="Discovered secrets in JS combined with SSRF vulnerability — "
                            "SSRF can be used to access cloud metadata and chain to full credential compromise",
                entities=[c.id for c in js_creds] + [s.id for s in ssrf_vulns],
                severity="CRITICAL", cvss_combined=9.8,
                evidence=f"{len(js_creds)} JS secrets + {len(ssrf_vulns)} SSRF findings",
                chain_type="js_secret_plus_ssrf",
            ))

    def _chain_git_plus_secret(self) -> None:
        """Exposed Git + hardcoded secret in source = full compromise."""
        git_vulns = [e for e in self._find_by_type("vulnerability")
                     if "git" in e.value.lower() or e.source == "gitdump"]
        creds = [e for e in self._find_by_type("credential") if e.source == "gitdump"]
        if git_vulns or creds:
            git_hosts = set()
            for v in git_vulns:
                git_hosts.update(self._hosts_for_entity(v.id))
            for c in creds:
                git_hosts.update(self._hosts_for_entity(c.id))
            if git_vulns and creds:
                self.chains.append(AttackChain(
                    name="Exposed Git + Hardcoded Secret Chain",
                    description="Exposed .git repository containing hardcoded secrets — "
                                "full source code access plus credentials enables complete compromise",
                    entities=[v.id for v in git_vulns] + [c.id for c in creds],
                    severity="CRITICAL", cvss_combined=9.8,
                    evidence=f"Git exposure on {len(git_hosts)} hosts with {len(creds)} secrets",
                    chain_type="git_plus_secret",
                ))

    def _chain_subtakeover_plus_header(self) -> None:
        """Subdomain takeover + header audit finding = amplified impact."""
        takeover_vulns = [e for e in self._find_by_type("vulnerability")
                         if "takeover" in e.value.lower()]
        header_vulns = [e for e in self._find_by_type("vulnerability")
                       if e.source == "headeraudit" or "header" in e.value.lower()]
        if takeover_vulns and header_vulns:
            self.chains.append(AttackChain(
                name="Subdomain Takeover + Header Finding Chain",
                description="Subdomain takeover combined with security header misconfiguration — "
                            "taken-over subdomain inherits cookie scope and can exploit missing headers",
                entities=[v.id for v in takeover_vulns] + [v.id for v in header_vulns],
                severity="HIGH", cvss_combined=8.5,
                evidence=f"{len(takeover_vulns)} takeover + {len(header_vulns)} header findings",
                chain_type="subtakeover_plus_header",
            ))

    def _chain_param_plus_idor(self) -> None:
        """Parameter discovery + API IDOR = privilege escalation chain."""
        params = [e for e in self._find_by_type("endpoint") if e.source in ("paramfuzz", "jsreaper")]
        api_vulns = [e for e in self._find_by_type("vulnerability")
                     if "idor" in e.value.lower() or "api" in e.value.lower() or e.source == "apifuzz"]
        if params and api_vulns:
            self.chains.append(AttackChain(
                name="Parameter Discovery + API IDOR Chain",
                description="Discovered API parameters combined with IDOR/access control issues — "
                            "knowledge of hidden parameters amplifies IDOR exploitation",
                entities=[p.id for p in params[:5]] + [v.id for v in api_vulns],
                severity="HIGH", cvss_combined=8.2,
                evidence=f"{len(params)} endpoints + {len(api_vulns)} API vulns",
                chain_type="param_plus_idor",
            ))

    async def fetch_external_context(self, entity_id: str) -> dict:
        """Optionally fetch additional context from an external API (e.g., Shodan) using httpx."""
        if not HAS_HTTPX:
            return {}
        entity = self.entities.get(entity_id)
        if not entity or entity.type != "ip":
            return {}
        try:
            async with httpx.AsyncClient(timeout=10.0, verify=False) as c:
                resp = await c.get(f"https://internetdb.shodan.io/{entity.value}")
                if resp.status_code == 200:
                    return resp.json()
        except Exception:
            pass
        return {}

    def deduplicate(self) -> dict:
        """Deduplicate findings across tools."""
        seen: dict[str, list[str]] = defaultdict(list)
        dupes = 0
        for eid, entity in self.entities.items():
            # Create a fingerprint from type + normalized value
            fp = f"{entity.type}:{entity.value.lower().strip()}"
            seen[fp].append(eid)
        duplicates = {fp: ids for fp, ids in seen.items() if len(ids) > 1}
        return {"total_unique": len(seen), "total_duplicates": sum(len(v)-1 for v in duplicates.values()),
                "duplicate_groups": len(duplicates), "details": {k: v for k, v in list(duplicates.items())[:50]}}


# ═════════════════════════════════════════════════════════════════════════════
# OUTPUT GENERATORS
# ═════════════════════════════════════════════════════════════════════════════

def generate_dot(engine: CorrelationEngine, output_path: str) -> None:
    """Generate Graphviz DOT format."""
    lines = ['digraph findings {', '  rankdir=LR;', '  node [shape=box, style=filled];']
    type_colors = {"host": "#4CAF50", "ip": "#FF9800", "credential": "#F44336",
                   "vulnerability": "#E91E63", "cloud_resource": "#9C27B0", "endpoint": "#2196F3"}
    for eid, entity in engine.entities.items():
        label = entity.value.replace('"', '\\"')[:50]
        color = type_colors.get(entity.type, "#607D8B")
        lines.append(f'  "{eid}" [label="{label}", fillcolor="{color}", fontcolor="white"];')
    for edge in engine.edges:
        label = edge.relation.replace("_", " ")
        lines.append(f'  "{edge.source_id}" -> "{edge.target_id}" [label="{label}"];')
    lines.append('}')
    with open(output_path, "w") as f:
        f.write("\n".join(lines))
    log.info(f"[Graph] DOT written to {output_path}")


def generate_neo4j_csv(engine: CorrelationEngine, output_dir: str) -> None:
    """Export to Neo4j CSV format."""
    os.makedirs(output_dir, exist_ok=True)
    # Nodes
    with open(os.path.join(output_dir, "nodes.csv"), "w") as f:
        f.write("id:ID,type,value,source,severity,:LABEL\n")
        for eid, entity in engine.entities.items():
            val = entity.value.replace('"', '""')
            f.write(f'"{eid}","{entity.type}","{val}","{entity.source}","{entity.severity}","{entity.type}"\n')
    # Edges
    with open(os.path.join(output_dir, "edges.csv"), "w") as f:
        f.write(":START_ID,:END_ID,relation,:TYPE\n")
        for edge in engine.edges:
            f.write(f'"{edge.source_id}","{edge.target_id}","{edge.relation}","{edge.relation}"\n')
    log.info(f"[Neo4j] CSV files written to {output_dir}")


def generate_html_report(report: CorrelationReport, output_path: str) -> None:
    """Generate an HTML correlation report."""
    chain_rows = "".join(
        f'<tr><td>{c["name"]}</td><td class="{c["severity"].lower()}">{c["severity"]}</td>'
        f'<td>{c["cvss_combined"]}</td><td>{c["evidence"][:100]}</td></tr>'
        for c in report.chains
    )
    entity_rows = "".join(
        f'<tr><td>{e["type"]}</td><td>{e["value"][:60]}</td><td>{e["source"]}</td>'
        f'<td class="{e.get("severity","").lower()}">{e.get("severity","")}</td></tr>'
        for e in report.entities[:200]
    )
    html = f"""<!DOCTYPE html>
<html><head><title>Correlation Report</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;background:#1a1a2e;color:#e0e0e0}}
h1{{color:#00d4ff}}h2{{color:#ff6b6b;border-bottom:1px solid #333;padding-bottom:4px}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}}
th,td{{border:1px solid #333;padding:6px 10px;text-align:left;font-size:0.85rem}}
th{{background:#16213e;color:#00d4ff}}tr:nth-child(even){{background:#0f3460}}
.critical{{color:#f44336;font-weight:bold}}.high{{color:#ff9800}}.medium{{color:#ffd600}}.low{{color:#4caf50}}
</style></head><body>
<h1>Finding Correlation Report</h1>
<p>Entities: {report.total_entities} | Edges: {report.total_edges} | Chains: {report.total_chains}</p>
<h2>Attack Chains</h2><table><tr><th>Chain</th><th>Severity</th><th>CVSS</th><th>Evidence</th></tr>
{chain_rows or '<tr><td colspan="4">No chains detected</td></tr>'}</table>
<h2>Entities</h2><table><tr><th>Type</th><th>Value</th><th>Source</th><th>Severity</th></tr>
{entity_rows}</table></body></html>"""
    with open(output_path, "w") as f:
        f.write(html)


# ═════════════════════════════════════════════════════════════════════════════
# MAIN
# ═════════════════════════════════════════════════════════════════════════════

def scan_findings_dir(findings_dir: str) -> list[tuple[str, dict]]:
    """Scan a directory for tool output files and load them."""
    loaded = []
    for root, dirs, files in os.walk(findings_dir):
        for fname in files:
            if not fname.endswith(".json"):
                continue
            fpath = os.path.join(root, fname)
            data = _safe_load(fpath)
            if not data:
                continue
            loaded.append((fname, data))
    return loaded


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Finding Correlator — Cross-tool finding correlation and attack chain detection",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--findings-dir", required=True, help="Directory containing tool output JSON files")
    parser.add_argument("--output", default="correlated", help="Output directory")
    parser.add_argument("--chains-only", action="store_true", help="Only output attack chains")
    parser.add_argument("--graph", action="store_true", help="Generate Graphviz DOT file")
    parser.add_argument("--dedup", action="store_true", help="Only output deduplication report")
    parser.add_argument("--neo4j-csv", action="store_true", help="Export Neo4j CSV format")

    args = parser.parse_args()
    os.makedirs(args.output, exist_ok=True)

    engine = CorrelationEngine()
    loaded = scan_findings_dir(args.findings_dir)
    log.info(f"[Correlator] Found {len(loaded)} JSON files in {args.findings_dir}")

    for fname, data in loaded:
        parser_fn = PARSER_MAP.get(fname, None)
        if parser_fn:
            entities, edges = parser_fn(data)
            log.info(f"[Correlator] {fname}: {len(entities)} entities, {len(edges)} edges")
        else:
            # Try generic parser with filename as tool name
            tool_name = fname.replace(".json", "").replace("-findings", "").replace("_findings", "")
            entities, edges = parse_generic_findings(data, tool_name)
            if entities:
                log.info(f"[Correlator] {fname} (generic): {len(entities)} entities")
        engine.add_entities(entities, edges)

    log.info(f"[Correlator] Total: {len(engine.entities)} entities, {len(engine.edges)} edges")

    # Detect chains
    chains = engine.detect_chains()
    log.info(f"[Correlator] Detected {len(chains)} attack chains")

    # Dedup
    dedup = engine.deduplicate()

    # Build report
    report = CorrelationReport(
        scan_time=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        findings_dir=args.findings_dir,
        total_entities=len(engine.entities),
        total_edges=len(engine.edges),
        total_chains=len(chains),
        entities=[asdict(e) for e in engine.entities.values()],
        edges=[asdict(e) for e in engine.edges],
        chains=[asdict(c) for c in chains],
        dedup_summary=dedup,
    )

    # Output JSON
    json_path = os.path.join(args.output, "correlation-report.json")
    with open(json_path, "w") as f:
        json.dump(asdict(report), f, indent=2, default=str)

    # Output HTML
    generate_html_report(report, os.path.join(args.output, "correlation-report.html"))

    # Optional outputs
    if args.graph:
        generate_dot(engine, os.path.join(args.output, "findings-graph.dot"))

    if args.neo4j_csv:
        generate_neo4j_csv(engine, os.path.join(args.output, "neo4j"))

    # Chains-only mode
    if args.chains_only and HAS_RICH:
        if chains:
            table = Table(title="Attack Chains")
            table.add_column("Chain", style="cyan")
            table.add_column("Severity", style="red")
            table.add_column("CVSS", style="yellow")
            table.add_column("Evidence")
            for c in chains:
                table.add_row(c.name, c.severity, str(c.cvss_combined), c.evidence[:80])
            console.print(table)
        else:
            console.print("[yellow]No attack chains detected[/]")

    # Dedup mode
    if args.dedup and HAS_RICH:
        console.print(Panel(
            f"Unique: [green]{dedup['total_unique']}[/] | "
            f"Duplicates: [red]{dedup['total_duplicates']}[/] | "
            f"Groups: [yellow]{dedup['duplicate_groups']}[/]",
            title="Deduplication Summary",
        ))

    # Summary
    if HAS_RICH:
        console.print(Panel(
            f"Entities: [cyan]{report.total_entities}[/] | "
            f"Edges: [yellow]{report.total_edges}[/] | "
            f"Chains: [red]{report.total_chains}[/]\n"
            f"Output: {args.output}",
            title="Correlation Complete",
        ))
    else:
        print(f"Correlation: {report.total_entities} entities, {report.total_chains} chains → {args.output}")


if __name__ == "__main__":
    main()
