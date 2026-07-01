#!/usr/bin/env python3
"""
triage_engine.py — Automated Finding Triage & Priority Classification
=====================================================================
Author  : Bug Bounty Workflow Suite
License : MIT (for authorized use only)

Features:
  - Load findings from all tool outputs (same parsers as correlator)
  - Classify findings by exploitability: EXPLOITABLE > LIKELY_EXPLOITABLE >
    POTENTIAL > INFORMATIONAL > FALSE_POSITIVE
  - Suppress known false positive patterns: WAF generic 403s, catch-all
    responses, CDN error pages, default install pages
  - Validate findings by re-checking via HTTP request
  - Prioritize findings for manual review with composite priority score
  - Learn from researcher feedback: --mark-fp stores the pattern for future
  - Output: triage_report.json with confidence scores, prioritized queue,
    suppressed findings with reasoning

Usage:
  triage_engine.py --findings-dir <dir>
  triage_engine.py --findings-dir <dir> --validate
  triage_engine.py --findings-dir <dir> --mark-fp <finding_id>
  triage_engine.py --findings-dir <dir> --top 10
  triage_engine.py --findings-dir <dir> --report

LEGAL: Only use against targets you have explicit written authorization to test.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime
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
log = logging.getLogger("triage_engine")


# ═════════════════════════════════════════════════════════════════════════════
# CONSTANTS
# ═════════════════════════════════════════════════════════════════════════════

EXPLOITABILITY_LEVELS = [
    "EXPLOITABLE", "LIKELY_EXPLOITABLE", "POTENTIAL",
    "INFORMATIONAL", "FALSE_POSITIVE",
]
EXPLOITABILITY_RANK = {k: i for i, k in enumerate(EXPLOITABILITY_LEVELS)}

SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

# Known false-positive patterns
FP_PATTERNS = [
    # WAF generic 403 responses
    {"match": "status_code", "value": 403, "body_contains": ["access denied", "forbidden", "waf", "firewall"],
     "reason": "WAF generic 403 block"},
    {"match": "status_code", "value": 403, "body_contains": ["cloudflare", "ray id"],
     "reason": "Cloudflare challenge / block page"},
    {"match": "status_code", "value": 403, "body_contains": ["akamai", "reference #"],
     "reason": "Akamai block page"},
    {"match": "status_code", "value": 403, "body_contains": ["incapsula", "incap_ses"],
     "reason": "Imperva/Incapsula block page"},
    # Catch-all responses (same body for every URL)
    {"match": "body_contains", "value": ["default page", "welcome to", "it works!"],
     "reason": "Default install page / catch-all response"},
    # CDN error pages
    {"match": "body_contains", "value": ["bad request", "request rejected"],
     "reason": "CDN/gateway error page"},
    {"match": "status_code", "value": 502, "body_contains": ["bad gateway", "nginx"],
     "reason": "CDN gateway error"},
    {"match": "status_code", "value": 503, "body_contains": ["service unavailable", "maintenance"],
     "reason": "Service unavailable / maintenance page"},
]

FP_DB_PATH = os.path.expanduser("~/.bb-triage-fp-patterns.json")


# ═════════════════════════════════════════════════════════════════════════════
# DATA MODELS
# ═════════════════════════════════════════════════════════════════════════════

@dataclass
class Finding:
    id: str
    title: str
    severity: str
    host: str
    url: str
    source: str
    detail: str = ""
    exploitability: str = "POTENTIAL"
    confidence: float = 0.5
    priority_score: float = 0.0
    suppressed: bool = False
    suppression_reason: str = ""
    validated: bool = False
    validation_detail: str = ""
    metadata: dict = field(default_factory=dict)


@dataclass
class TriageReport:
    scan_time: str = ""
    findings_dir: str = ""
    total_findings: int = 0
    suppressed_count: int = 0
    validated_count: int = 0
    exploitability_breakdown: dict = field(default_factory=dict)
    findings: list[dict] = field(default_factory=list)
    prioritized_queue: list[dict] = field(default_factory=list)
    suppressed_findings: list[dict] = field(default_factory=list)


# ═════════════════════════════════════════════════════════════════════════════
# FINDING PARSERS — reuse correlator patterns
# ═════════════════════════════════════════════════════════════════════════════

def _safe_load(path: str) -> dict | list:
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return {}


def _finding_id(source: str, host: str, title: str) -> str:
    raw = f"{source}:{host}:{title}"
    return hashlib.sha256(raw.encode()).hexdigest()[:12]


def parse_subtakeover(data: dict) -> list[Finding]:
    findings = []
    for entry in data.get("resolved_subdomains", []):
        host = entry.get("subdomain", "")
        if entry.get("takeover_possible"):
            findings.append(Finding(
                id=_finding_id("subtakeover", host, "subdomain_takeover"),
                title="Subdomain Takeover", severity="HIGH", host=host,
                url=f"https://{host}", source="subtakeover",
                detail=f"CNAME: {entry.get('cname_chain', [])}",
                exploitability="LIKELY_EXPLOITABLE", confidence=0.7,
            ))
    return findings


def parse_reconharvest(data: dict) -> list[Finding]:
    findings = []
    for hr in data.get("host_reports", []):
        host = hr.get("host", "")
        if hr.get("interesting_headers"):
            findings.append(Finding(
                id=_finding_id("reconharvest", host, "interesting_headers"),
                title="Interesting HTTP Headers", severity="LOW", host=host,
                url=f"https://{host}", source="reconharvest",
                detail=str(hr.get("interesting_headers", {}))[:200],
                exploitability="INFORMATIONAL", confidence=0.9,
            ))
    return findings


def parse_jsreaper(data: dict) -> list[Finding]:
    findings = []
    for s in data.get("all_secrets", []):
        host = s.get("host", "")
        stype = s.get("secret_type", "")
        findings.append(Finding(
            id=_finding_id("jsreaper", host, f"js_secret_{stype}"),
            title=f"JS Secret: {stype}", severity=s.get("severity", "MEDIUM"),
            host=host, url=f"https://{host}", source="jsreaper",
            detail=f"Type: {stype}, Value: {s.get('value', '')[:60]}",
            exploitability="POTENTIAL", confidence=0.6,
        ))
    return findings


def parse_cloudexpose(data: dict) -> list[Finding]:
    findings = []
    for f in data.get("findings", []):
        name = f.get("resource_name", "")
        findings.append(Finding(
            id=_finding_id("cloudexpose", name, "cloud_resource"),
            title=f"Exposed Cloud Resource: {name}",
            severity=f.get("severity", "HIGH"),
            host=name, url=name, source="cloudexpose",
            detail=f"Type: {f.get('resource_type', '')}, Write: {f.get('allows_write', False)}",
            exploitability="LIKELY_EXPLOITABLE" if f.get("allows_write") else "POTENTIAL",
            confidence=0.7,
        ))
    return findings


def parse_generic_findings(data: dict, tool_name: str) -> list[Finding]:
    findings = []
    items = data.get("findings", data.get("results", []))
    if isinstance(data, list):
        items = data
    for f in items:
        if not isinstance(f, dict):
            continue
        host = f.get("host", f.get("url", ""))
        title = f.get("title", f.get("type", "finding"))
        severity = f.get("severity", "MEDIUM")
        findings.append(Finding(
            id=_finding_id(tool_name, host, title),
            title=title, severity=severity, host=host,
            url=f.get("url", f"https://{host}"), source=tool_name,
            detail=f.get("detail", f.get("evidence", ""))[:200],
            confidence=0.5,
        ))
    return findings


PARSER_MAP = {
    "scan.json": parse_subtakeover,
    "recon-report-v2.json": parse_reconharvest,
    "js-findings.json": parse_jsreaper,
    "cloud-findings.json": parse_cloudexpose,
}


# ═════════════════════════════════════════════════════════════════════════════
# FALSE POSITIVE ENGINE
# ═════════════════════════════════════════════════════════════════════════════

def load_fp_db() -> list[dict]:
    if os.path.exists(FP_DB_PATH):
        try:
            with open(FP_DB_PATH) as f:
                return json.load(f)
        except Exception:
            pass
    return []


def save_fp_db(patterns: list[dict]) -> None:
    with open(FP_DB_PATH, "w") as f:
        json.dump(patterns, f, indent=2)


def check_fp(finding: Finding, custom_fp: list[dict]) -> tuple[bool, str]:
    """Check if a finding matches known false-positive patterns. Returns (is_fp, reason)."""
    all_patterns = FP_PATTERNS + custom_fp
    meta = finding.metadata
    status = meta.get("status_code", 0)
    body = meta.get("body", "").lower()

    for pattern in all_patterns:
        matched = True
        reason = pattern.get("reason", "Matches FP pattern")

        if pattern.get("match") == "status_code" and pattern.get("value") != status:
            matched = False
        if pattern.get("match") == "body_contains":
            keywords = pattern.get("value", [])
            if not any(kw.lower() in body for kw in keywords):
                matched = False
        if pattern.get("match") == "title_regex":
            try:
                if not re.search(pattern["value"], finding.title, re.IGNORECASE):
                    matched = False
            except re.error:
                matched = False
        if pattern.get("match") == "host_regex":
            try:
                if not re.search(pattern["value"], finding.host, re.IGNORECASE):
                    matched = False
            except re.error:
                matched = False
        if pattern.get("match") == "source" and pattern.get("value") != finding.source:
            matched = False

        # For combined patterns with body_contains alongside status_code
        if pattern.get("match") == "status_code" and pattern.get("body_contains"):
            if not any(kw.lower() in body for kw in pattern["body_contains"]):
                matched = False

        if matched:
            return True, reason

    return False, ""


# ═════════════════════════════════════════════════════════════════════════════
# TRIAGE ENGINE
# ═════════════════════════════════════════════════════════════════════════════

class TriageEngine:
    """Automated finding triage and priority classification."""

    def __init__(self, findings_dir: str, fp_db: list[dict] | None = None):
        self.findings_dir = findings_dir
        self.findings: list[Finding] = []
        self.custom_fp = fp_db or load_fp_db()

    def load_findings(self) -> int:
        """Load findings from all tool outputs in the directory."""
        self.findings = []
        for root, dirs, files in os.walk(self.findings_dir):
            for fname in files:
                if not fname.endswith(".json"):
                    continue
                fpath = os.path.join(root, fname)
                data = _safe_load(fpath)
                if not data:
                    continue
                parser_fn = PARSER_MAP.get(fname)
                if parser_fn:
                    parsed = parser_fn(data)
                else:
                    tool_name = fname.replace(".json", "").replace("-findings", "")
                    parsed = parse_generic_findings(data, tool_name)
                self.findings.extend(parsed)
        log.info(f"[Triage] Loaded {len(self.findings)} findings")
        return len(self.findings)

    def classify(self) -> None:
        """Classify each finding by exploitability level."""
        exploitability_keywords = {
            "EXPLOITABLE": [
                "rce", "remote code execution", "command injection",
                "sql injection", "sqli", "ssrf", "deserialization",
            ],
            "LIKELY_EXPLOITABLE": [
                "takeover", "xss", "cross-site scripting", "idor",
                "broken auth", "authentication bypass", "privilege escalation",
                "cloud resource", "allows_write", "git exposure", "exposed git",
            ],
            "POTENTIAL": [
                "secret", "credential", "api key", "token", "lfi",
                "path traversal", "cors", "open redirect", "misconfiguration",
            ],
            "INFORMATIONAL": [
                "info", "disclosure", "header", "version", "banner",
                "interesting", "default", "information",
            ],
        }

        for f in self.findings:
            if f.exploitability != "POTENTIAL":
                continue  # Already set by parser
            title_lower = f.title.lower() + " " + f.detail.lower()
            best_level = "INFORMATIONAL"
            for level, keywords in exploitability_keywords.items():
                if any(kw in title_lower for kw in keywords):
                    best_level = level
                    break
            # Don't downgrade from parser-set values
            if EXPLOITABILITY_RANK.get(best_level, 99) < EXPLOITABILITY_RANK.get(f.exploitability, 99):
                f.exploitability = best_level

    def suppress_fps(self) -> int:
        """Suppress findings matching known false-positive patterns."""
        count = 0
        for f in self.findings:
            is_fp, reason = check_fp(f, self.custom_fp)
            if is_fp:
                f.suppressed = True
                f.suppression_reason = reason
                f.exploitability = "FALSE_POSITIVE"
                count += 1
        log.info(f"[Triage] Suppressed {count} false positives")
        return count

    def calculate_priority(self) -> None:
        """Calculate priority score based on severity, exploitability, impact, confidence."""
        impact_map = {"CRITICAL": 1.0, "HIGH": 0.8, "MEDIUM": 0.5, "LOW": 0.3, "INFO": 0.1}
        for f in self.findings:
            if f.suppressed:
                f.priority_score = 0.0
                continue
            sev_score = impact_map.get(f.severity, 0.3)
            expl_score = 1.0 - (EXPLOITABILITY_RANK.get(f.exploitability, 3) / 4.0)
            conf_score = f.confidence
            f.priority_score = round((sev_score * 0.35 + expl_score * 0.35 + conf_score * 0.30) * 100, 1)

    async def validate_findings(self, max_concurrent: int = 10) -> int:
        """Re-check findings by sending HTTP requests to confirm they still exist."""
        if not HAS_HTTPX:
            log.warning("[Triage] httpx not available — skipping validation")
            return 0
        sem = asyncio.Semaphore(max_concurrent)
        validated = 0

        async def _validate(f: Finding) -> None:
            async with sem:
                try:
                    async with httpx.AsyncClient(timeout=10.0, verify=False, follow_redirects=True) as c:
                        resp = await c.get(f.url)
                        f.validated = True
                        f.metadata["validation_status"] = resp.status_code
                        if resp.status_code >= 500:
                            f.confidence *= 0.5
                            f.validation_detail = f"Server error: {resp.status_code}"
                        elif resp.status_code == 403:
                            f.confidence *= 0.6
                            f.validation_detail = "Access forbidden on re-check"
                        elif resp.status_code == 404:
                            f.confidence *= 0.3
                            f.validation_detail = "Resource not found on re-check"
                        else:
                            f.validation_detail = f"Confirmed: HTTP {resp.status_code}"
                except Exception as exc:
                    f.validation_detail = f"Validation failed: {type(exc).__name__}"
                    f.confidence *= 0.7

        unvalidated = [f for f in self.findings if not f.suppressed and f.url]
        await asyncio.gather(*[_validate(f) for f in unvalidated], return_exceptions=True)
        validated = sum(1 for f in self.findings if f.validated)
        log.info(f"[Triage] Validated {validated} findings via HTTP re-check")
        return validated

    def mark_fp(self, finding_id: str) -> bool:
        """Mark a finding as false positive and store the pattern for future suppression."""
        for f in self.findings:
            if f.id == finding_id:
                f.suppressed = True
                f.suppression_reason = "Manually marked as FP"
                f.exploitability = "FALSE_POSITIVE"
                # Store pattern
                pattern = {
                    "match": "source",
                    "value": f.source,
                    "title_regex": re.escape(f.title),
                    "reason": f"Manually marked FP: {f.title} from {f.source}",
                }
                self.custom_fp.append(pattern)
                save_fp_db(self.custom_fp)
                log.info(f"[Triage] Marked {finding_id} as FP and stored pattern")
                return True
        log.warning(f"[Triage] Finding {finding_id} not found")
        return False

    def get_prioritized(self, top_n: int = 0) -> list[Finding]:
        """Return findings sorted by priority score, highest first."""
        active = [f for f in self.findings if not f.suppressed]
        active.sort(key=lambda f: f.priority_score, reverse=True)
        if top_n > 0:
            return active[:top_n]
        return active

    def build_report(self) -> TriageReport:
        """Build the full triage report."""
        breakdown: dict[str, int] = defaultdict(int)
        for f in self.findings:
            breakdown[f.exploitability] += 1

        prioritized = self.get_prioritized()
        suppressed = [f for f in self.findings if f.suppressed]

        return TriageReport(
            scan_time=datetime.datetime.now(datetime.timezone.utc).isoformat(),
            findings_dir=self.findings_dir,
            total_findings=len(self.findings),
            suppressed_count=len(suppressed),
            validated_count=sum(1 for f in self.findings if f.validated),
            exploitability_breakdown=dict(breakdown),
            findings=[asdict(f) for f in self.findings],
            prioritized_queue=[asdict(f) for f in prioritized],
            suppressed_findings=[asdict(f) for f in suppressed],
        )


# ═════════════════════════════════════════════════════════════════════════════
# REPORT GENERATION
# ═════════════════════════════════════════════════════════════════════════════

def generate_html_report(report: TriageReport, output_path: str) -> None:
    """Generate an HTML triage report."""
    queue_rows = "".join(
        f'<tr><td>{f["id"]}</td><td>{f["title"][:60]}</td>'
        f'<td class="{f["severity"].lower()}">{f["severity"]}</td>'
        f'<td>{f["exploitability"]}</td><td>{f["confidence"]:.0%}</td>'
        f'<td class="score">{f["priority_score"]}</td>'
        f'<td>{f["host"][:40]}</td><td>{f.get("validation_detail","")}</td></tr>'
        for f in report.prioritized_queue[:100]
    )
    supp_rows = "".join(
        f'<tr><td>{f["id"]}</td><td>{f["title"][:60]}</td>'
        f'<td>{f["suppression_reason"]}</td></tr>'
        for f in report.suppressed_findings
    )
    bd = report.exploitability_breakdown
    html = f"""<!DOCTYPE html>
<html><head><title>Triage Report</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;background:#1a1a2e;color:#e0e0e0}}
h1{{color:#00d4ff}}h2{{color:#ff6b6b;border-bottom:1px solid #333;padding-bottom:4px}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}}
th,td{{border:1px solid #333;padding:6px 10px;text-align:left;font-size:0.85rem}}
th{{background:#16213e;color:#00d4ff}}tr:nth-child(even){{background:#0f3460}}
.critical{{color:#f44336;font-weight:bold}}.high{{color:#ff9800}}.medium{{color:#ffd600}}.low{{color:#4caf50}}
.info{{color:#90caf9}}.score{{color:#00e5ff;font-weight:bold}}
</style></head><body>
<h1>Auto-Triage Report</h1>
<p>Findings: {report.total_findings} | Suppressed: {report.suppressed_count} |
Validated: {report.validated_count}</p>
<h2>Exploitability Breakdown</h2>
<p>{" | ".join(f"{k}: {v}" for k, v in bd.items())}</p>
<h2>Prioritized Queue</h2><table>
<tr><th>ID</th><th>Title</th><th>Severity</th><th>Exploitability</th>
<th>Confidence</th><th>Score</th><th>Host</th><th>Validation</th></tr>
{queue_rows or '<tr><td colspan="8">No active findings</td></tr>'}</table>
<h2>Suppressed Findings</h2><table>
<tr><th>ID</th><th>Title</th><th>Reason</th></tr>
{supp_rows or '<tr><td colspan="3">No suppressed findings</td></tr>'}</table>
</body></html>"""
    with open(output_path, "w") as f:
        f.write(html)


# ═════════════════════════════════════════════════════════════════════════════
# MAIN
# ═════════════════════════════════════════════════════════════════════════════

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Auto-Triage Engine — Automated finding triage and priority classification",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--findings-dir", required=True, help="Directory containing tool output JSON files")
    parser.add_argument("--output", default="triaged", help="Output directory")
    parser.add_argument("--validate", action="store_true", help="Validate findings via HTTP re-check")
    parser.add_argument("--mark-fp", metavar="FINDING_ID", help="Mark a finding as false positive")
    parser.add_argument("--top", type=int, default=0, help="Show top N prioritized findings")
    parser.add_argument("--report", action="store_true", help="Generate JSON+HTML triage report")

    args = parser.parse_args()

    # Handle output as file or directory
    if args.output.endswith(".json"):
        # Output is a file
        json_path = args.output
        # Ensure parent directory exists
        parent = os.path.dirname(json_path) or "."
        if parent != ".":
            os.makedirs(parent, exist_ok=True)
    else:
        # Output is a directory (old behavior)
        os.makedirs(args.output, exist_ok=True)
        json_path = os.path.join(args.output, "triage_report.json")

