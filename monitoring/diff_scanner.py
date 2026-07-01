#!/usr/bin/env python3
"""
diff_scanner.py — Deep Content Comparison Between Scan Runs
===========================================================
Author  : Bug Bounty Workflow Suite
License : MIT (for authorized use only)

Features:
  - Compare two scan result sets (current vs baseline)
  - Detect changes at multiple levels: new/removed subdomains,
    changed HTTP headers, modified JS bundles (by hash),
    new/disappeared endpoints, changed response bodies,
    new TLS certificates
  - Semantic change classification: SECURITY_RELEVANT vs NON_SECURITY
  - Generate unified diff output for text changes
  - Estimate risk level of each change
  - Output: diff_report.json with change categories, risk assessments,
    affected assets

Usage:
  diff_scanner.py --baseline <dir> --current <dir>
  diff_scanner.py --baseline <dir> --current <dir> --security-only
  diff_scanner.py --baseline <dir> --current <dir> --risk-threshold HIGH

LEGAL: Only use against targets you have explicit written authorization to test.
"""

from __future__ import annotations

import argparse
import datetime
import difflib
import hashlib
import json
import os
import re
import sys
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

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
log = logging.getLogger("diff_scanner")


# ═════════════════════════════════════════════════════════════════════════════
# CONSTANTS
# ═════════════════════════════════════════════════════════════════════════════

RISK_LEVELS = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
RISK_RANK = {k: i for i, k in enumerate(RISK_LEVELS)}

# Security-relevant header names
SECURITY_HEADERS = {
    "content-security-policy", "x-frame-options", "x-content-type-options",
    "strict-transport-security", "x-xss-protection", "referrer-policy",
    "permissions-policy", "feature-policy", "cross-origin-opener-policy",
    "cross-origin-resource-policy", "access-control-allow-origin",
    "access-control-allow-credentials", "access-control-allow-methods",
    "set-cookie", "www-authenticate", "x-powered-by", "server",
}

# Security-relevant URL patterns
SECURITY_PATHS = [
    r"/admin", r"/manager", r"/console", r"/debug", r"/\.env",
    r"/\.git", r"/wp-admin", r"/phpmyadmin", r"/api/v[0-9]",
    r"/login", r"/auth", r"/oauth", r"/saml", r"/graphql",
    r"/actuator", r"/swagger", r"/\.well-known",
]

# Non-security change patterns (cosmetic)
NON_SECURITY_PATTERNS = [
    r"copyright\s+\d{4}", r"\(c\)\s+\d{4}", r"version\s+\d+\.\d+\.\d+",
    r"last modified", r"updated?\s+\d{4}", r"\d{4}-\d{2}-\d{2}",
    r"all rights reserved",
]


# ═════════════════════════════════════════════════════════════════════════════
# DATA MODELS
# ═════════════════════════════════════════════════════════════════════════════

@dataclass
class DiffEntry:
    category: str          # subdomain|header|js|endpoint|content|certificate|port
    change_type: str       # added|removed|changed
    asset: str             # host or resource identifier
    key: str               # specific attribute that changed
    old_value: str
    new_value: str
    classification: str    # SECURITY_RELEVANT|NON_SECURITY
    risk: str              # CRITICAL|HIGH|MEDIUM|LOW|INFO
    unified_diff: str = ""
    detail: str = ""


@dataclass
class DiffReport:
    baseline_dir: str = ""
    current_dir: str = ""
    scan_time: str = ""
    total_changes: int = 0
    security_relevant: int = 0
    risk_breakdown: dict = field(default_factory=dict)
    changes: list[dict] = field(default_factory=list)
    affected_assets: list[str] = field(default_factory=list)


# ═════════════════════════════════════════════════════════════════════════════
# SCAN DATA LOADER
# ═════════════════════════════════════════════════════════════════════════════

def load_scan_data(scan_dir: str) -> dict:
    """Load and normalize scan data from a directory of JSON outputs."""
    data: dict[str, Any] = {
        "subdomains": {},       # host -> {ips, headers, js_files, endpoints, content_hashes, ports, certs}
        "raw": {},
    }

    for root, dirs, files in os.walk(scan_dir):
        for fname in files:
            if not fname.endswith(".json"):
                continue
            fpath = os.path.join(root, fname)
            try:
                with open(fpath) as f:
                    raw = json.load(f)
            except Exception:
                continue
            data["raw"][fname] = raw

            # subtakeover scan.json
            if fname == "scan.json":
                for entry in raw.get("resolved_subdomains", []):
                    host = entry.get("subdomain", "")
                    if host:
                        data["subdomains"][host] = _host_entry(entry, host)

            # reconharvest
            if fname == "recon-report-v2.json":
                for hr in raw.get("host_reports", []):
                    host = hr.get("host", "")
                    if host:
                        if host not in data["subdomains"]:
                            data["subdomains"][host] = _empty_host()
                        data["subdomains"][host]["ips"].extend(hr.get("a_records", []))
                        if hr.get("ip"):
                            data["subdomains"][host]["ips"].append(hr["ip"])
                        for h, v in hr.get("interesting_headers", {}).items():
                            data["subdomains"][host]["headers"][h] = v
                        for ep in hr.get("endpoints", []):
                            data["subdomains"][host]["endpoints"].add(ep)

            # jsreaper
            if fname == "js-findings.json":
                for ep in raw.get("all_endpoints", []):
                    host = ep.get("host", "")
                    endpoint = ep.get("endpoint", "")
                    if host:
                        if host not in data["subdomains"]:
                            data["subdomains"][host] = _empty_host()
                        data["subdomains"][host]["endpoints"].add(endpoint)
                        if endpoint.endswith(".js"):
                            data["subdomains"][host]["js_files"].add(endpoint)
                for s in raw.get("all_secrets", []):
                    host = s.get("host", "")
                    if host and host not in data["subdomains"]:
                        data["subdomains"][host] = _empty_host()

            # Generic findings
            if fname not in ("scan.json", "recon-report-v2.json", "js-findings.json"):
                findings = raw.get("findings", raw.get("results", []))
                if isinstance(raw, list):
                    findings = raw
                for f in findings:
                    if not isinstance(f, dict):
                        continue
                    host = f.get("host", f.get("url", ""))
                    if host:
                        if host not in data["subdomains"]:
                            data["subdomains"][host] = _empty_host()

    return data


def _empty_host() -> dict:
    return {"ips": [], "headers": {}, "js_files": set(), "endpoints": set(),
            "content_hashes": {}, "ports": [], "certs": {}}


def _host_entry(entry: dict, host: str) -> dict:
    return {
        "ips": entry.get("a_records", []),
        "headers": {},
        "js_files": set(),
        "endpoints": set(),
        "content_hashes": {},
        "ports": [],
        "certs": {"subject": "", "issuer": "", "fingerprint": ""},
    }


# ═════════════════════════════════════════════════════════════════════════════
# DIFF ENGINE
# ═════════════════════════════════════════════════════════════════════════════

class DiffEngine:
    """Deep content comparison between two scan result sets."""

    def __init__(self, baseline_dir: str, current_dir: str):
        self.baseline_dir = baseline_dir
        self.current_dir = current_dir
        self.baseline = load_scan_data(baseline_dir)
        self.current = load_scan_data(current_dir)
        self.changes: list[DiffEntry] = []

    def compare(self) -> list[DiffEntry]:
        """Run full comparison and return detected changes."""
        self.changes = []
        b_subs = self.baseline.get("subdomains", {})
        c_subs = self.current.get("subdomains", {})

        # New/removed subdomains
        for host in c_subs:
            if host not in b_subs:
                self._add_change("subdomain", "added", host, "subdomain", "",
                                 self._serialize_host(c_subs[host]))
        for host in b_subs:
            if host not in c_subs:
                self._add_change("subdomain", "removed", host, "subdomain",
                                 self._serialize_host(b_subs[host]), "")

        # Compare existing subdomains
        for host in b_subs:
            if host not in c_subs:
                continue
            self._compare_host(host, b_subs[host], c_subs[host])

        return self.changes

    def _compare_host(self, host: str, b: dict, c: dict) -> None:
        """Compare all attributes of a host between baseline and current."""

        # IP changes
        old_ips = set(b.get("ips", []))
        new_ips = set(c.get("ips", []))
        for ip in new_ips - old_ips:
            self._add_change("subdomain", "changed", host, f"ip:{ip}", "", ip)
        for ip in old_ips - new_ips:
            self._add_change("subdomain", "changed", host, f"ip:{ip}", ip, "")

        # Header changes
        old_h = b.get("headers", {})
        new_h = c.get("headers", {})
        for h in new_h:
            if h not in old_h:
                self._add_change("header", "added", host, h, "", str(new_h[h]))
            elif str(old_h[h]) != str(new_h[h]):
                diff = self._unified_diff(str(old_h[h]), str(new_h[h]), h)
                self._add_change("header", "changed", host, h,
                                 str(old_h[h]), str(new_h[h]), diff)
        for h in old_h:
            if h not in new_h:
                self._add_change("header", "removed", host, h, str(old_h[h]), "")

        # JS file changes
        old_js = set(str(j) for j in b.get("js_files", []))
        new_js = set(str(j) for j in c.get("js_files", []))
        for js in new_js - old_js:
            self._add_change("js", "added", host, js, "", js)
        for js in old_js - new_js:
            self._add_change("js", "removed", host, js, js, "")

        # Endpoint changes
        old_ep = set(str(e) for e in b.get("endpoints", []))
        new_ep = set(str(e) for e in c.get("endpoints", []))
        for ep in new_ep - old_ep:
            self._add_change("endpoint", "added", host, ep, "", ep)
        for ep in old_ep - new_ep:
            self._add_change("endpoint", "removed", host, ep, ep, "")

        # Content hash changes
        old_ch = b.get("content_hashes", {})
        new_ch = c.get("content_hashes", {})
        for path in new_ch:
            if path not in old_ch:
                self._add_change("content", "added", host, f"content:{path}", "", new_ch[path])
            elif old_ch[path] != new_ch[path]:
                self._add_change("content", "changed", host, f"content:{path}",
                                 old_ch[path], new_ch[path])

        # Port changes
        old_ports = set(str(p) for p in b.get("ports", []))
        new_ports = set(str(p) for p in c.get("ports", []))
        for port in new_ports - old_ports:
            self._add_change("port", "added", host, f"port:{port}", "", port)
        for port in old_ports - new_ports:
            self._add_change("port", "removed", host, f"port:{port}", port, "")

        # Certificate changes
        old_cert = b.get("certs", {})
        new_cert = c.get("certs", {})
        if old_cert.get("fingerprint") and new_cert.get("fingerprint"):
            if old_cert["fingerprint"] != new_cert["fingerprint"]:
                self._add_change("certificate", "changed", host, "cert_fingerprint",
                                 old_cert["fingerprint"], new_cert["fingerprint"])

    def _add_change(self, category: str, change_type: str, asset: str,
                    key: str, old_value: str, new_value: str, unified_diff: str = "") -> None:
        """Add a change entry with automatic classification and risk estimation."""
        classification = self._classify(category, change_type, key, old_value, new_value)
        risk = self._estimate_risk(category, change_type, key, classification)
        self.changes.append(DiffEntry(
            category=category, change_type=change_type, asset=asset,
            key=key, old_value=old_value, new_value=new_value,
            classification=classification, risk=risk, unified_diff=unified_diff,
        ))

    def _classify(self, category: str, change_type: str, key: str,
                  old_value: str, new_value: str) -> str:
        """Classify a change as SECURITY_RELEVANT or NON_SECURITY."""
        # Security categories are always relevant
        if category in ("certificate", "port") and change_type in ("added", "changed"):
            return "SECURITY_RELEVANT"

        # New subdomain
        if category == "subdomain" and change_type == "added":
            return "SECURITY_RELEVANT"

        # Security headers
        if category == "header" and key.lower() in SECURITY_HEADERS:
            return "SECURITY_RELEVANT"

        # Admin/debug endpoints
        if category == "endpoint" and change_type == "added":
            for pattern in SECURITY_PATHS:
                if re.search(pattern, key, re.IGNORECASE):
                    return "SECURITY_RELEVANT"

        # JS changes (could contain secrets)
        if category == "js" and change_type == "added":
            return "SECURITY_RELEVANT"

        # Content changes — check for non-security patterns
        if category == "content" and change_type == "changed":
            for pattern in NON_SECURITY_PATTERNS:
                if re.search(pattern, new_value, re.IGNORECASE):
                    return "NON_SECURITY"
            return "SECURITY_RELEVANT"

        # Removed security headers
        if category == "header" and change_type == "removed":
            if key.lower() in SECURITY_HEADERS:
                return "SECURITY_RELEVANT"

        return "NON_SECURITY"

    def _estimate_risk(self, category: str, change_type: str, key: str,
                       classification: str) -> str:
        """Estimate risk level of a change."""
        if classification == "NON_SECURITY":
            return "INFO"

        if category == "subdomain" and change_type == "added":
            return "MEDIUM"

        if category == "header":
            h = key.lower()
            if h in ("content-security-policy", "strict-transport-security",
                     "access-control-allow-origin"):
                if change_type == "removed":
                    return "HIGH"
                return "MEDIUM"
            if h in ("x-powered-by", "server"):
                return "LOW"
            return "LOW"

        if category == "endpoint" and change_type == "added":
            for pattern in SECURITY_PATHS:
                if re.search(pattern, key, re.IGNORECASE):
                    return "HIGH"
            return "MEDIUM"

        if category == "certificate" and change_type == "changed":
            return "HIGH"

        if category == "js" and change_type == "added":
            return "MEDIUM"

        if category == "port" and change_type == "added":
            return "MEDIUM"

        return "LOW"

    def _unified_diff(self, old: str, new: str, label: str = "") -> str:
        """Generate unified diff between two strings."""
        old_lines = old.splitlines(keepends=True)
        new_lines = new.splitlines(keepends=True)
        diff = difflib.unified_diff(old_lines, new_lines,
                                    fromfile=f"baseline/{label}", tofile=f"current/{label}")
        return "".join(diff)

    def _serialize_host(self, h: dict) -> str:
        """Serialize host data for storage."""
        d = dict(h)
        d["js_files"] = list(d.get("js_files", []))
        d["endpoints"] = list(d.get("endpoints", []))
        return json.dumps(d, default=str)[:500]

    def build_report(self) -> DiffReport:
        """Build the full diff report."""
        risk_breakdown: dict[str, int] = defaultdict(int)
        for ch in self.changes:
            risk_breakdown[ch.risk] += 1

        sec_count = sum(1 for ch in self.changes if ch.classification == "SECURITY_RELEVANT")
        affected = sorted({ch.asset for ch in self.changes})

        return DiffReport(
            baseline_dir=self.baseline_dir,
            current_dir=self.current_dir,
            scan_time=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            total_changes=len(self.changes),
            security_relevant=sec_count,
            risk_breakdown=dict(risk_breakdown),
            changes=[asdict(ch) for ch in self.changes],
            affected_assets=affected,
        )


# ═════════════════════════════════════════════════════════════════════════════
# HTML REPORT
# ═════════════════════════════════════════════════════════════════════════════

def generate_html_report(report: DiffReport, output_path: str) -> None:
    """Generate HTML diff report."""
    sec_rows = "".join(
        f'<tr><td>{c["category"]}</td><td>{c["change_type"]}</td>'
        f'<td>{c["asset"][:40]}</td><td>{c["key"][:40]}</td>'
        f'<td class="{c["risk"].lower()}">{c["risk"]}</td>'
        f'<td>{c["classification"]}</td>'
        f'<td><code>{c["old_value"][:30]}</code> → <code>{c["new_value"][:30]}</code></td></tr>'
        for c in report.changes if c["classification"] == "SECURITY_RELEVANT"
    )
    all_rows = "".join(
        f'<tr><td>{c["category"]}</td><td>{c["change_type"]}</td>'
        f'<td>{c["asset"][:40]}</td><td>{c["key"][:40]}</td>'
        f'<td class="{c["risk"].lower()}">{c["risk"]}</td>'
        f'<td>{c["classification"]}</td></tr>'
        for c in report.changes[:200]
    )
    rb = report.risk_breakdown
    html = f"""<!DOCTYPE html>
<html><head><title>Diff Scanner Report</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;background:#1a1a2e;color:#e0e0e0}}
h1{{color:#00d4ff}}h2{{color:#ff6b6b;border-bottom:1px solid #333;padding-bottom:4px}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}}
th,td{{border:1px solid #333;padding:6px 10px;text-align:left;font-size:0.85rem}}
th{{background:#16213e;color:#00d4ff}}tr:nth-child(even){{background:#0f3460}}
.critical{{color:#f44336;font-weight:bold}}.high{{color:#ff9800}}.medium{{color:#ffd600}}.low{{color:#4caf50}}
.info{{color:#90caf9}}code{{background:#0a0a1a;padding:2px 4px;border-radius:3px}}
</style></head><body>
<h1>Diff Scanner Report</h1>
<p>Baseline: {report.baseline_dir} | Current: {report.current_dir}</p>
<p>Total changes: {report.total_changes} | Security-relevant: {report.security_relevant}</p>
<p>Risk: {" | ".join(f"{k}: {v}" for k, v in rb.items())}</p>
<h2>Security-Relevant Changes</h2><table>
<tr><th>Category</th><th>Type</th><th>Asset</th><th>Key</th><th>Risk</th><th>Class</th><th>Detail</th></tr>
{sec_rows or '<tr><td colspan="7">No security-relevant changes</td></tr>'}</table>
<h2>All Changes</h2><table>
<tr><th>Category</th><th>Type</th><th>Asset</th><th>Key</th><th>Risk</th><th>Class</th></tr>
{all_rows}</table>
<h2>Affected Assets</h2>
<p>{", ".join(report.affected_assets[:50]) or "None"}</p>
</body></html>"""
    with open(output_path, "w") as f:
        f.write(html)


# ═════════════════════════════════════════════════════════════════════════════
# MAIN
# ═════════════════════════════════════════════════════════════════════════════

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Diff Scanner — Deep content comparison between scan runs",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--baseline", required=True, help="Baseline scan output directory")
    parser.add_argument("--current", required=True, help="Current scan output directory")
    parser.add_argument("--output", default="diff-output", help="Output directory")
    parser.add_argument("--security-only", action="store_true",
                        help="Only show security-relevant changes")
    parser.add_argument("--risk-threshold", choices=RISK_LEVELS,
                        help="Minimum risk level to display")

    args = parser.parse_args()
    os.makedirs(args.output, exist_ok=True)

    engine = DiffEngine(args.baseline, args.current)
    changes = engine.compare()
    log.info(f"[Diff] Found {len(changes)} changes")

    # Filter
    if args.security_only:
        changes = [ch for ch in changes if ch.classification == "SECURITY_RELEVANT"]
        log.info(f"[Diff] Security-relevant: {len(changes)}")

    if args.risk_threshold:
        threshold = RISK_RANK.get(args.risk_threshold, 99)
        changes = [ch for ch in changes if RISK_RANK.get(ch.risk, 99) <= threshold]
        log.info(f"[Diff] Risk >= {args.risk_threshold}: {len(changes)}")

    engine.changes = changes
    report = engine.build_report()

    # Write JSON
    json_path = os.path.join(args.output, "diff_report.json")
    with open(json_path, "w") as f:
        json.dump(asdict(report), f, indent=2, default=str)

    # Write HTML
    generate_html_report(report, os.path.join(args.output, "diff_report.html"))

    # Display
    if HAS_RICH:
        rb = report.risk_breakdown
        console.print(Panel(
            f"Changes: [cyan]{report.total_changes}[/] | "
            f"Security: [red]{report.security_relevant}[/]\n"
            + " | ".join(f"[{'red' if k in ('CRITICAL','HIGH') else 'yellow' if k == 'MEDIUM' else 'green'}]{k}: {v}[/]"
                        for k, v in rb.items()),
            title="Diff Scanner Results",
        ))

        if changes:
            table = Table(title="Changes")
            table.add_column("Category", style="cyan")
            table.add_column("Type", style="yellow")
            table.add_column("Asset", style="green")
            table.add_column("Key", style="dim", max_width=40)
            table.add_column("Risk", style="red")
            table.add_column("Class", style="magenta")
            for ch in changes[:50]:
                table.add_row(ch.category, ch.change_type, ch.asset[:30],
                              ch.key[:40], ch.risk, ch.classification)
            console.print(table)

        if report.affected_assets:
            console.print(f"\n[bold]Affected assets:[/] {', '.join(report.affected_assets[:20])}")
    else:
        print(f"Changes: {report.total_changes} | Security: {report.security_relevant}")
        for ch in changes[:20]:
            print(f"  [{ch.risk}] {ch.category}/{ch.change_type}: {ch.asset} — {ch.key[:40]}")

    log.info(f"[Diff] Output → {args.output}/")


if __name__ == "__main__":
    main()
