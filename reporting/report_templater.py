#!/usr/bin/env python3
"""
report_templater.py — Advanced Bug Bounty Report Generation
============================================================
Author  : Bug Bounty Workflow Suite
License : MIT (for authorized use only)

Features:
  - Load findings from nuclei-harvest or correlator output
  - Generate platform-specific reports:
    * HackerOne Markdown: title, severity, CVSS, steps to reproduce, impact, remediation
    * Bugcrowd formatted text: structured per their template
    * Intigriti format: with CVSS vector and OWASP classification
  - Auto-collect evidence: HTTP request/response pairs, curl commands, screenshots placeholder
  - Template variables: {{TARGET}}, {{FINDING}}, {{SEVERITY}}, {{CVSS}}, {{CURL}}, {{DATE}}
  - Custom templates via Jinja2 (or simple string replacement if Jinja2 unavailable)
  - Bulk report generation for multiple findings

Usage:
  report_templater.py --findings findings.json --platform hackerone
  report_templater.py --findings findings.json --platform bugcrowd --output reports/
  report_templater.py --findings findings.json --template custom.md.j2
  report_templater.py --findings findings.json --platform generic --bulk

LEGAL: Only use against targets you have explicit written authorization to test.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import re
import sys
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

try:
    import jinja2
    HAS_JINJA2 = True
except ImportError:
    HAS_JINJA2 = False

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
log = logging.getLogger("report_templater")


# ═════════════════════════════════════════════════════════════════════════════
# DATA MODELS
# ═════════════════════════════════════════════════════════════════════════════

@dataclass
class Evidence:
    request: str = ""
    response: str = ""
    curl_command: str = ""
    screenshot_path: str = ""


@dataclass
class ReportFinding:
    id: str
    title: str
    severity: str
    cvss_score: float = 0.0
    cvss_vector: str = ""
    owasp_category: str = ""
    target: str = ""
    url: str = ""
    description: str = ""
    steps_to_reproduce: str = ""
    impact: str = ""
    remediation: str = ""
    evidence: dict = field(default_factory=dict)
    references: list[str] = field(default_factory=list)
    date: str = ""
    source: str = ""

    def __post_init__(self):
        if not self.date:
            self.date = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
        if not self.cvss_vector and self.cvss_score > 0:
            self.cvss_vector = self._estimate_cvss_vector()

    def _estimate_cvss_vector(self) -> str:
        """Estimate a CVSS v3.1 vector from severity and finding type."""
        base = {
            "CRITICAL": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H",
            "HIGH": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
            "MEDIUM": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:N/A:N",
            "LOW": "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N",
            "INFO": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
        }
        return base.get(self.severity, base["MEDIUM"])

    def generate_curl(self) -> str:
        """Generate a curl command from evidence."""
        if self.evidence.get("curl"):
            return self.evidence["curl"]
        url = self.url or f"https://{self.target}"
        method = self.evidence.get("method", "GET")
        headers = self.evidence.get("request_headers", {})
        data = self.evidence.get("request_body", "")
        parts = [f"curl -X {method}"]
        for k, v in headers.items():
            parts.append(f"  -H '{k}: {v}'")
        if data:
            parts.append(f"  -d '{data[:200]}'")
        parts.append(f"  '{url}'")
        return " \\\n  ".join(parts)


# ═════════════════════════════════════════════════════════════════════════════
# FINDING LOADER
# ═════════════════════════════════════════════════════════════════════════════

OWASP_MAP = {
    "sqli": "A03:2021-Injection",
    "sql injection": "A03:2021-Injection",
    "xss": "A03:2021-Injection",
    "cross-site scripting": "A03:2021-Injection",
    "ssrf": "A10:2021-Server-Side Request Forgery",
    "broken auth": "A07:2021-Identification and Authentication Failures",
    "authentication bypass": "A07:2021-Identification and Authentication Failures",
    "idor": "A01:2021-Broken Access Control",
    "access control": "A01:2021-Broken Access Control",
    "lfi": "A01:2021-Broken Access Control",
    "path traversal": "A01:2021-Broken Access Control",
    "takeover": "A01:2021-Broken Access Control",
    "subdomain takeover": "A01:2021-Broken Access Control",
    "deserialization": "A08:2021-Software and Data Integrity Failures",
    "deser": "A08:2021-Software and Data Integrity Failures",
    "ssti": "A03:2021-Injection",
    "rce": "A03:2021-Injection",
    "secret": "A02:2021-Cryptographic Failures",
    "credential": "A02:2021-Cryptographic Failures",
    "cors": "A05:2021-Security Misconfiguration",
    "misconfiguration": "A05:2021-Security Misconfiguration",
    "cloud resource": "A05:2021-Security Misconfiguration",
    "info": "A05:2021-Security Misconfiguration",
    "disclosure": "A05:2021-Security Misconfiguration",
}


def load_findings(path: str) -> list[ReportFinding]:
    """Load findings from JSON file (nuclei-harvest, correlator, triage, or generic)."""
    with open(path) as f:
        data = json.load(f)

    findings: list[ReportFinding] = []
    items = []

    # nuclei-harvest format
    if "findings" in data:
        items = data["findings"]
    # correlator format
    elif "entities" in data:
        items = data["entities"]
    # triage format
    elif "prioritized_queue" in data:
        items = data["prioritized_queue"]
    # generic list
    elif isinstance(data, list):
        items = data

    for item in items:
        if not isinstance(item, dict):
            continue
        title = item.get("title", item.get("value", item.get("name", "Finding")))
        severity = item.get("severity", "MEDIUM").upper()
        if severity not in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"):
            severity = "MEDIUM"

        # OWASP classification
        owasp = ""
        title_lower = title.lower()
        detail_lower = item.get("detail", item.get("description", "")).lower()
        for key, cat in OWASP_MAP.items():
            if key in title_lower or key in detail_lower:
                owasp = cat
                break

        finding = ReportFinding(
            id=item.get("id", ""),
            title=title,
            severity=severity,
            cvss_score=float(item.get("cvss_combined", item.get("cvss_score", item.get("cvss", 0.0)))),
            cvss_vector=item.get("cvss_vector", ""),
            owasp_category=owasp,
            target=item.get("host", item.get("target", "")),
            url=item.get("url", f"https://{item.get('host', '')}"),
            description=item.get("detail", item.get("description", item.get("evidence", ""))),
            steps_to_reproduce="",
            impact="",
            remediation="",
            evidence=item.get("metadata", {}),
            source=item.get("source", ""),
        )
        findings.append(finding)

    log.info(f"[Report] Loaded {len(findings)} findings from {path}")
    return findings


# ═════════════════════════════════════════════════════════════════════════════
# PLATFORM TEMPLATES
# ═════════════════════════════════════════════════════════════════════════════

TEMPLATE_VARS = {
    "TARGET", "FINDING", "SEVERITY", "CVSS", "CVSS_VECTOR",
    "CURL", "DATE", "URL", "DESCRIPTION", "IMPACT", "REMEDIATION",
    "OWASP", "STEPS", "EVIDENCE_REQUEST", "EVIDENCE_RESPONSE",
}


def _substitute(template: str, finding: ReportFinding) -> str:
    """Simple variable substitution for when Jinja2 is unavailable."""
    mapping = {
        "{{TARGET}}": finding.target,
        "{{FINDING}}": finding.title,
        "{{SEVERITY}}": finding.severity,
        "{{CVSS}}": str(finding.cvss_score),
        "{{CVSS_VECTOR}}": finding.cvss_vector,
        "{{CURL}}": finding.generate_curl(),
        "{{DATE}}": finding.date,
        "{{URL}}": finding.url,
        "{{DESCRIPTION}}": finding.description,
        "{{IMPACT}}": finding.impact,
        "{{REMEDIATION}}": finding.remediation,
        "{{OWASP}}": finding.owasp_category,
        "{{STEPS}}": finding.steps_to_reproduce,
        "{{EVIDENCE_REQUEST}}": finding.evidence.get("request", ""),
        "{{EVIDENCE_RESPONSE}}": finding.evidence.get("response", ""),
    }
    result = template
    for var, val in mapping.items():
        result = result.replace(var, str(val))
    return result


def render_hackerone(finding: ReportFinding) -> str:
    """Generate HackerOne Markdown report."""
    curl = finding.generate_curl()
    return f"""# {finding.title}

## Severity
{finding.severity}

## CVSS
Score: {finding.cvss_score}
Vector: {finding.cvss_vector}

## Summary
{finding.description or f"A {finding.severity} severity vulnerability was discovered on {finding.target}."}

## Steps to Reproduce
{finding.steps_to_reproduce or f"1. Navigate to `{finding.url}`\n2. Observe the vulnerable behavior\n3. Confirm the vulnerability is exploitable"}

## Impact
{finding.impact or f"This vulnerability could allow an attacker to compromise the security of {finding.target}, potentially leading to unauthorized access or data exposure."}

## Evidence

### HTTP Request
```
{finding.evidence.get('request', 'See curl command below')}
```

### curl Command
```bash
{curl}
```

### Screenshot
[Screenshot placeholder: {finding.evidence.get('screenshot_path', 'Add screenshot here')}]

## Remediation
{finding.remediation or "Apply appropriate security patches and follow industry best practices for the affected component."}

## References
{chr(10).join(f'- {ref}' for ref in finding.references) or '- OWASP: https://owasp.org/'}

---
*Report generated on {finding.date} via BB Workflow Suite*
"""


def render_bugcrowd(finding: ReportFinding) -> str:
    """Generate Bugcrowd formatted report."""
    curl = finding.generate_curl()
    return f"""Title: {finding.title}
Severity: {finding.severity}
CVSS Score: {finding.cvss_score}

=== Description ===
{finding.description or f"A {finding.severity} severity vulnerability was identified on {finding.target}."}

=== Steps to Reproduce ===
{finding.steps_to_reproduce or f"1. Visit {finding.url}\n2. Observe the vulnerable endpoint\n3. Exploit the vulnerability"}

=== Impact ===
{finding.impact or f"An attacker could exploit this to compromise {finding.target}."}

=== Evidence ===
URL: {finding.url}
curl: {curl}

Request:
{finding.evidence.get('request', 'N/A')}

Response:
{finding.evidence.get('response', 'N/A')}

=== Remediation ===
{finding.remediation or "Implement appropriate security controls."}

=== References ===
{chr(10).join(ref for ref in finding.references) or 'https://owasp.org/'}

Reported: {finding.date}
"""


def render_intigriti(finding: ReportFinding) -> str:
    """Generate Intigriti format report."""
    curl = finding.generate_curl()
    return f"""# {finding.title}

## Vulnerability Information
| Field | Value |
|-------|-------|
| Severity | {finding.severity} |
| CVSS Score | {finding.cvss_score} |
| CVSS Vector | {finding.cvss_vector} |
| OWASP Classification | {finding.owasp_category or 'N/A'} |
| Target | {finding.target} |
| URL | {finding.url} |
| Date | {finding.date} |

## Description
{finding.description or f"A {finding.severity} vulnerability was discovered affecting {finding.target}."}

## Steps to Reproduce
{finding.steps_to_reproduce or f"1. Access {finding.url}\n2. Trigger the vulnerability\n3. Verify exploitability"}

## Impact
{finding.impact or f"This vulnerability poses a {finding.severity.lower()} risk to the application and its users."}

## Proof of Concept

**curl command:**
```bash
{curl}
```

**Request:**
```
{finding.evidence.get('request', 'N/A')}
```

**Response:**
```
{finding.evidence.get('response', 'N/A')}
```

**Screenshot:** {finding.evidence.get('screenshot_path', '[Attach screenshot]')}

## Remediation
{finding.remediation or "Apply security best practices and update affected components."}

## References
{chr(10).join(f'- {ref}' for ref in finding.references) or '- https://owasp.org/www-project-top-ten/'}

---
*Generated by BB Workflow Suite on {finding.date}*
"""


def render_generic(finding: ReportFinding) -> str:
    """Generate a generic Markdown report."""
    curl = finding.generate_curl()
    return f"""# {finding.title}

- **Severity:** {finding.severity}
- **CVSS:** {finding.cvss_score} ({finding.cvss_vector})
- **OWASP:** {finding.owasp_category or 'N/A'}
- **Target:** {finding.target}
- **URL:** {finding.url}
- **Date:** {finding.date}

## Description
{finding.description or f"Vulnerability discovered on {finding.target}."}

## Steps to Reproduce
{finding.steps_to_reproduce or f"1. Navigate to {finding.url}\n2. Observe vulnerability"}

## Impact
{finding.impact or f"{finding.severity} impact on {finding.target}."}

## Evidence
```bash
{curl}
```

## Remediation
{finding.remediation or "Apply appropriate fixes."}

---
*BB Workflow Suite — {finding.date}*
"""


PLATFORM_RENDERERS = {
    "hackerone": render_hackerone,
    "bugcrowd": render_bugcrowd,
    "intigriti": render_intigriti,
    "generic": render_generic,
}


# ═════════════════════════════════════════════════════════════════════════════
# CUSTOM TEMPLATE RENDERER
# ═════════════════════════════════════════════════════════════════════════════

def render_custom(finding: ReportFinding, template_str: str) -> str:
    """Render using a custom template (Jinja2 or simple substitution)."""
    if HAS_JINJA2:
        try:
            env = jinja2.Environment(undefined=jinja2.StrictUndefined)
            tmpl = env.from_string(template_str)
            return tmpl.render(
                TARGET=finding.target, FINDING=finding.title, SEVERITY=finding.severity,
                CVSS=finding.cvss_score, CVSS_VECTOR=finding.cvss_vector,
                CURL=finding.generate_curl(), DATE=finding.date, URL=finding.url,
                DESCRIPTION=finding.description, IMPACT=finding.impact,
                REMEDIATION=finding.remediation, OWASP=finding.owasp_category,
                STEPS=finding.steps_to_reproduce,
                EVIDENCE_REQUEST=finding.evidence.get("request", ""),
                EVIDENCE_RESPONSE=finding.evidence.get("response", ""),
                finding=finding,
            )
        except jinja2.TemplateError as exc:
            log.warning(f"[Report] Jinja2 template error: {exc}, falling back to substitution")

    return _substitute(template_str, finding)


# ═════════════════════════════════════════════════════════════════════════════
# BULK REPORT GENERATION
# ═════════════════════════════════════════════════════════════════════════════

def generate_reports(findings: list[ReportFinding], platform: str,
                     output_dir: str, custom_template: str = "",
                     bulk: bool = False) -> list[str]:
    """Generate reports for all findings. Returns list of output file paths."""
    os.makedirs(output_dir, exist_ok=True)
    output_files: list[str] = []
    renderer = PLATFORM_RENDERERS.get(platform, render_generic)

    # Load custom template if provided
    template_str = ""
    if custom_template and os.path.exists(custom_template):
        with open(custom_template) as f:
            template_str = f.read()

    for i, finding in enumerate(findings):
        if template_str:
            content = render_custom(finding, template_str)
            ext = Path(custom_template).suffix.lstrip(".") or "md"
        else:
            content = renderer(finding)
            ext = "md"

        # Generate filename
        safe_title = re.sub(r'[^a-zA-Z0-9_-]', '_', finding.title)[:40]
        filename = f"{i+1:03d}_{safe_title}.{ext}"
        filepath = os.path.join(output_dir, filename)

        with open(filepath, "w") as f:
            f.write(content)
        output_files.append(filepath)
        log.info(f"[Report] Written: {filepath}")

    # Bulk combined report
    if bulk and not template_str:
        combined = []
        for finding in findings:
            combined.append(renderer(finding))
            combined.append("\n\n" + "=" * 80 + "\n\n")

        bulk_path = os.path.join(output_dir, f"bulk_report_{platform}.md")
        with open(bulk_path, "w") as f:
            f.write("\n".join(combined))
        output_files.append(bulk_path)
        log.info(f"[Report] Bulk report: {bulk_path}")

    # JSON index
    index = {
        "platform": platform,
        "generated": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "total_findings": len(findings),
        "reports": [os.path.basename(p) for p in output_files],
    }
    index_path = os.path.join(output_dir, "report_index.json")
    with open(index_path, "w") as f:
        json.dump(index, f, indent=2)

    return output_files


# ═════════════════════════════════════════════════════════════════════════════
# HTML INDEX
# ═════════════════════════════════════════════════════════════════════════════

def generate_html_index(findings: list[ReportFinding], output_dir: str, platform: str) -> None:
    """Generate an HTML index page linking to all reports."""
    rows = "".join(
        f'<tr><td>{i+1}</td><td><a href="{re.sub(r"[^a-zA-Z0-9_-]", "_", f.title)[:40]}.md">'
        f'{f.title[:60]}</a></td>'
        f'<td class="{f.severity.lower()}">{f.severity}</td>'
        f'<td>{f.cvss_score}</td><td>{f.target[:30]}</td>'
        f'<td>{f.owasp_category or "N/A"}</td></tr>'
        for i, f in enumerate(findings)
    )
    html = f"""<!DOCTYPE html>
<html><head><title>Report Index — {platform}</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;background:#1a1a2e;color:#e0e0e0}}
h1{{color:#00d4ff}}table{{border-collapse:collapse;width:100%;margin:1rem 0}}
th,td{{border:1px solid #333;padding:6px 10px;text-align:left;font-size:0.85rem}}
th{{background:#16213e;color:#00d4ff}}tr:nth-child(even){{background:#0f3460}}
.critical{{color:#f44336;font-weight:bold}}.high{{color:#ff9800}}.medium{{color:#ffd600}}.low{{color:#4caf50}}
.info{{color:#90caf9}}a{{color:#00d4ff}}
</style></head><body>
<h1>Bug Bounty Report Index</h1>
<p>Platform: {platform} | Findings: {len(findings)}</p>
<table><tr><th>#</th><th>Title</th><th>Severity</th><th>CVSS</th><th>Target</th><th>OWASP</th></tr>
{rows}</table></body></html>"""
    with open(os.path.join(output_dir, "index.html"), "w") as f:
        f.write(html)


# ═════════════════════════════════════════════════════════════════════════════
# MAIN
# ═════════════════════════════════════════════════════════════════════════════

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Report Templater — Advanced bug bounty report generation",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--findings", required=True, help="Findings JSON file")
    parser.add_argument("--chains", default=None, help="Chains JSON file (optional)")
    parser.add_argument("--platform", choices=list(PLATFORM_RENDERERS.keys()),
                        default="generic", help="Report platform format")
    parser.add_argument("--template", help="Custom template file (Jinja2 or {{VAR}} style)")
    parser.add_argument("--output", default="reports", help="Output directory")
    parser.add_argument("--output-dir", dest="output", help="Alias for --output")
    parser.add_argument("--bulk", action="store_true", help="Generate combined bulk report")

    args = parser.parse_args()

    # Load findings
    findings = load_findings(args.findings)
    if not findings:
        log.error("[Report] No findings loaded")
        sys.exit(1)

    # Generate reports
    custom_template = args.template or ""
    output_files = generate_reports(
        findings, args.platform, args.output,
        custom_template=custom_template, bulk=args.bulk,
    )

    # HTML index
    generate_html_index(findings, args.output, args.platform)

    # Display summary
    if HAS_RICH:
        severity_counts: dict[str, int] = {}
        for f in findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
        console.print(Panel(
            f"Platform: [cyan]{args.platform}[/] | "
            f"Findings: [green]{len(findings)}[/]\n"
            + " | ".join(f"[{'red' if k == 'CRITICAL' else 'yellow' if k == 'HIGH' else 'green'}]{k}: {v}[/]"
                        for k, v in sorted(severity_counts.items())),
            title="Report Generation Complete",
        ))

        table = Table(title="Generated Reports")
        table.add_column("#", style="dim")
        table.add_column("Title", style="cyan")
        table.add_column("Severity", style="red")
        table.add_column("CVSS", style="yellow")
        table.add_column("Target", style="green")
        for i, f in enumerate(findings[:20]):
            table.add_row(str(i + 1), f.title[:50], f.severity,
                          str(f.cvss_score), f.target[:30])
        console.print(table)
        console.print(f"\nOutput: [bold]{args.output}/[/] ({len(output_files)} files)")
    else:
        print(f"Generated {len(output_files)} reports → {args.output}/")
        for i, f in enumerate(findings[:10]):
            print(f"  {i+1}. [{f.severity}] {f.title} — {f.target}")


if __name__ == "__main__":
    main()
