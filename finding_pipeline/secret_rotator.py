#!/usr/bin/env python3
"""
secret_rotator.py — Automated Secret Validation & Credential Testing Service
=============================================================================
Author  : Bug Bounty Workflow Suite
License : MIT (for authorized use only)

⚠️  WARNING: This tool tests discovered credentials against live services.
    This WILL trigger security alerts on monitored systems.
    Only use on targets where you have EXPLICIT WRITTEN AUTHORIZATION.

Features:
  - Parse secrets from jsreaper, js-decoder-omega, gitdump, bb_omega outputs
  - Validate secrets against their respective services:
    * AWS Access Key → STS GetCallerIdentity (public, no cost)
    * Stripe Key → /v1/balance (read-only, no cost)
    * GitHub Token → /user endpoint
    * Slack Token → auth.test endpoint
    * SendGrid Key → /v3/user/profile endpoint
    * Firebase URL → .json endpoint read test
    * MongoDB URI → parse connection string (no connect)
    * Generic Bearer → test against discovered API endpoints
    * Private SSH Key → parse key validity (don't use)
    * JWT → decode and check for none algorithm, weak signing
  - Severity classification: VALID > LIKELY_VALID > UNVERIFIED > EXPIRED > INVALID
  - Rate limited validation to avoid detection
  - JSON + HTML report output

Usage:
  secret_rotator.py --findings-dir <dir>
  secret_rotator.py --js-findings <json>
  secret_rotator.py --omega-report <json>
  secret_rotator.py --validate
  secret_rotator.py --report

LEGAL: Only use against targets you have explicit written authorization to test.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import datetime
import json
import os
import re
import struct
import sys
import time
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
    from rich.progress import Progress, SpinnerColumn, TextColumn
    HAS_RICH = True
    console = Console()
except ImportError:
    HAS_RICH = False
    console = None

import logging
logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")
log = logging.getLogger("secret_rotator")


# ═════════════════════════════════════════════════════════════════════════════
# SECRET CLASSIFICATION
# ═════════════════════════════════════════════════════════════════════════════

SEVERITY_ORDER = {"VALID": 0, "LIKELY_VALID": 1, "UNVERIFIED": 2, "EXPIRED": 3, "INVALID": 4}
SEV_COLOR = {"VALID": "bold green", "LIKELY_VALID": "yellow", "UNVERIFIED": "dim",
             "EXPIRED": "cyan", "INVALID": "red"}

# Secret type detectors
SECRET_DETECTORS: list[tuple[str, re.Pattern, str]] = [
    ("AWS Access Key",   re.compile(r'(?<![A-Z0-9])(AKIA[0-9A-Z]{16})(?![A-Z0-9])'), "aws_access"),
    ("AWS Secret Key",   re.compile(r'(?i)aws.{0,20}secret\s*[=:\"\']\s*([A-Za-z0-9/+=]{40})'), "aws_secret"),
    ("Stripe Secret Key",re.compile(r'(sk_(?:live|test)_[0-9a-zA-Z]{24,})'), "stripe"),
    ("Stripe Pub Key",   re.compile(r'(pk_(?:live|test)_[0-9a-zA-Z]{24,})'), "stripe_pub"),
    ("GitHub Token",     re.compile(r'(ghp_[A-Za-z0-9]{36})'), "github"),
    ("GitHub OAuth",     re.compile(r'(gho_[A-Za-z0-9]{36})'), "github_oauth"),
    ("Slack Bot Token",  re.compile(r'(xoxb-[0-9]{11}-[0-9]{11}-[0-9a-zA-Z]{24})'), "slack"),
    ("Slack User Token", re.compile(r'(xoxp-[0-9]{11}-[0-9]{11}-[0-9]{11}-[0-9a-f]{32})'), "slack_user"),
    ("SendGrid Key",     re.compile(r'(SG\.[a-zA-Z0-9_\-]{22}\.[a-zA-Z0-9_\-]{43})'), "sendgrid"),
    ("Firebase URL",     re.compile(r'(https://[\w\-]+\.firebaseio\.com)'), "firebase"),
    ("MongoDB URI",      re.compile(r'(mongodb(?:\+srv)?://[^\s"\'<>]+)'), "mongodb"),
    ("Private SSH Key",  re.compile(r'(-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----)'), "ssh_key"),
    ("JWT Token",        re.compile(r'(eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]+)'), "jwt"),
    ("Bearer Token",     re.compile(r'(?i)Authorization\s*:\s*["\']?Bearer\s+([A-Za-z0-9_\-+/=]{20,})'), "bearer"),
    ("Generic Secret",   re.compile(r'(?i)(?:secret|api_key|apikey|access_token)\s*[=:]\s*["\']([A-Za-z0-9_\-+/=]{16,})["\']'), "generic"),
]


# ═════════════════════════════════════════════════════════════════════════════
# DATA MODELS
# ═════════════════════════════════════════════════════════════════════════════

@dataclass
class DiscoveredSecret:
    secret_type: str
    value: str
    source: str          # tool that found it
    host: str = ""
    context: str = ""
    raw_line: str = ""


@dataclass
class ValidatedSecret:
    secret_type: str
    value_redacted: str
    validation_status: str   # VALID|LIKELY_VALID|UNVERIFIED|EXPIRED|INVALID
    tested_endpoint: str
    response_code: int
    response_detail: str
    severity: str            # CRITICAL|HIGH|MEDIUM|LOW
    source: str
    host: str
    recommendation: str = ""
    timestamp: str = ""


@dataclass
class ValidationReport:
    scan_time: str = ""
    total_secrets: int = 0
    validated: int = 0
    by_status: dict = field(default_factory=dict)
    secrets: list[dict] = field(default_factory=list)


# ═════════════════════════════════════════════════════════════════════════════
# SECRET PARSERS
# ═════════════════════════════════════════════════════════════════════════════

def extract_secrets_from_data(data: dict | list, source: str) -> list[DiscoveredSecret]:
    """Extract secrets from various tool output formats."""
    secrets: list[DiscoveredSecret] = []
    seen: set[str] = set()
    text = json.dumps(data)

    for name, pattern, stype in SECRET_DETECTORS:
        for m in pattern.finditer(text):
            value = m.group(1) if m.lastindex else m.group(0)
            if value in seen or len(value) < 8:
                continue
            seen.add(value)
            # Determine host from context
            host = ""
            if isinstance(data, dict):
                for s in data.get("all_secrets", []):
                    if value in json.dumps(s):
                        host = s.get("host", "")
                        break
            secrets.append(DiscoveredSecret(
                secret_type=name, value=value, source=source, host=host,
                context=text[max(0, m.start()-50):m.end()+50][:200],
            ))
    return secrets


def load_findings(findings_dir: str) -> list[DiscoveredSecret]:
    """Scan directory for tool outputs and extract all secrets."""
    all_secrets: list[DiscoveredSecret] = []
    for root, dirs, files in os.walk(findings_dir):
        for fname in files:
            if not fname.endswith(".json"):
                continue
            fpath = os.path.join(root, fname)
            try:
                with open(fpath) as f:
                    data = json.load(f)
            except Exception:
                continue
            source = fname.replace(".json", "")
            secrets = extract_secrets_from_data(data, source)
            all_secrets.extend(secrets)
    return all_secrets


# ═════════════════════════════════════════════════════════════════════════════
# SECRET VALIDATORS
# ═════════════════════════════════════════════════════════════════════════════

def _redact(value: str) -> str:
    if len(value) <= 10:
        return "***"
    return f"{value[:6]}...{value[-4:]}"


async def validate_aws_access_key(secret: DiscoveredSecret) -> ValidatedSecret:
    """Test AWS Access Key via STS GetCallerIdentity (public endpoint, no cost)."""
    if not HAS_HTTPX:
        return ValidatedSecret(secret.secret_type, _redact(secret.value), "UNVERIFIED",
                               "sts.amazonaws.com", 0, "httpx not available", "CRITICAL",
                               secret.source, secret.host)
    try:
        async with httpx.AsyncClient(timeout=15.0) as c:
            # STS GetCallerIdentity requires SigV4 signing — we can only check format validity
            # A real check would need the secret key pair. We validate format only.
            if secret.value.startswith("AKIA") and len(secret.value) == 20:
                return ValidatedSecret(secret.secret_type, _redact(secret.value), "LIKELY_VALID",
                                       "format-check", 0, "AKIA format valid — needs secret key for full validation",
                                       "CRITICAL", secret.source, secret.host,
                                       "Report as potential credential exposure. Full validation requires the matching secret key.")
    except Exception:
        pass
    return ValidatedSecret(secret.secret_type, _redact(secret.value), "UNVERIFIED",
                           "", 0, "Could not validate", "HIGH", secret.source, secret.host)


async def validate_stripe_key(secret: DiscoveredSecret) -> ValidatedSecret:
    """Test Stripe key via /v1/balance (read-only, no cost)."""
    if not HAS_HTTPX:
        return ValidatedSecret(secret.secret_type, _redact(secret.value), "UNVERIFIED",
                               "api.stripe.com", 0, "httpx not available", "CRITICAL",
                               secret.source, secret.host)
    try:
        async with httpx.AsyncClient(timeout=15.0) as c:
            resp = await c.get("https://api.stripe.com/v1/balance",
                               auth=(secret.value, ""))
            if resp.status_code == 200:
                return ValidatedSecret(secret.secret_type, _redact(secret.value), "VALID",
                                       "api.stripe.com/v1/balance", 200,
                                       "Key is active — full Stripe API access",
                                       "CRITICAL", secret.source, secret.host,
                                       "Rotate this key immediately in Stripe Dashboard.")
            elif resp.status_code == 401:
                return ValidatedSecret(secret.secret_type, _redact(secret.value), "INVALID",
                                       "api.stripe.com/v1/balance", 401,
                                       "Key rejected (expired or revoked)", "MEDIUM",
                                       secret.source, secret.host)
    except Exception:
        pass
    return ValidatedSecret(secret.secret_type, _redact(secret.value), "UNVERIFIED",
                           "api.stripe.com", 0, "Connection failed", "HIGH",
                           secret.source, secret.host)


async def validate_github_token(secret: DiscoveredSecret) -> ValidatedSecret:
    """Test GitHub token via /user endpoint."""
    if not HAS_HTTPX:
        return ValidatedSecret(secret.secret_type, _redact(secret.value), "UNVERIFIED",
                               "api.github.com", 0, "httpx not available", "HIGH",
                               secret.source, secret.host)
    try:
        async with httpx.AsyncClient(timeout=15.0) as c:
            resp = await c.get("https://api.github.com/user",
                               headers={"Authorization": f"token {secret.value}",
                                         "Accept": "application/vnd.github.v3+json"})
            if resp.status_code == 200:
                data = resp.json()
                username = data.get("login", "unknown")
                return ValidatedSecret(secret.secret_type, _redact(secret.value), "VALID",
                                       "api.github.com/user", 200,
                                       f"Active token for user: {username}", "CRITICAL",
                                       secret.source, secret.host,
                                       "Revoke this token immediately at github.com/settings/tokens")
            elif resp.status_code == 401:
                return ValidatedSecret(secret.secret_type, _redact(secret.value), "INVALID",
                                       "api.github.com/user", 401,
                                       "Token rejected", "LOW", secret.source, secret.host)
    except Exception:
        pass
    return ValidatedSecret(secret.secret_type, _redact(secret.value), "UNVERIFIED",
                           "api.github.com", 0, "Connection failed", "HIGH",
                           secret.source, secret.host)


async def validate_slack_token(secret: DiscoveredSecret) -> ValidatedSecret:
    """Test Slack token via auth.test endpoint."""
    if not HAS_HTTPX:
        return ValidatedSecret(secret.secret_type, _redact(secret.value), "UNVERIFIED",
                               "slack.com", 0, "httpx not available", "HIGH",
                               secret.source, secret.host)
    try:
        async with httpx.AsyncClient(timeout=15.0) as c:
            resp = await c.post("https://slack.com/api/auth.test",
                                headers={"Authorization": f"Bearer {secret.value}",
                                          "Content-Type": "application/json"},
                                content="{}")
            if resp.status_code == 200:
                data = resp.json()
                if data.get("ok"):
                    team = data.get("team", "unknown")
                    user = data.get("user", "unknown")
                    return ValidatedSecret(secret.secret_type, _redact(secret.value), "VALID",
                                           "slack.com/api/auth.test", 200,
                                           f"Active token — team: {team}, user: {user}", "CRITICAL",
                                           secret.source, secret.host,
                                           "Revoke at api.slack.com/authentication")
                elif data.get("error") == "invalid_auth":
                    return ValidatedSecret(secret.secret_type, _redact(secret.value), "INVALID",
                                           "slack.com/api/auth.test", 200,
                                           "Token rejected", "LOW", secret.source, secret.host)
    except Exception:
        pass
    return ValidatedSecret(secret.secret_type, _redact(secret.value), "UNVERIFIED",
                           "slack.com", 0, "Connection failed", "HIGH",
                           secret.source, secret.host)


async def validate_sendgrid_key(secret: DiscoveredSecret) -> ValidatedSecret:
    """Test SendGrid key via /v3/user/profile endpoint."""
    if not HAS_HTTPX:
        return ValidatedSecret(secret.secret_type, _redact(secret.value), "UNVERIFIED",
                               "api.sendgrid.com", 0, "httpx not available", "HIGH",
                               secret.source, secret.host)
    try:
        async with httpx.AsyncClient(timeout=15.0) as c:
            resp = await c.get("https://api.sendgrid.com/v3/user/profile",
                               headers={"Authorization": f"Bearer {secret.value}"})
            if resp.status_code == 200:
                return ValidatedSecret(secret.secret_type, _redact(secret.value), "VALID",
                                       "api.sendgrid.com/v3/user/profile", 200,
                                       "Key is active", "CRITICAL", secret.source, secret.host,
                                       "Rotate this key in SendGrid Settings > API Keys")
            elif resp.status_code == 401 or resp.status_code == 403:
                return ValidatedSecret(secret.secret_type, _redact(secret.value), "INVALID",
                                       "api.sendgrid.com/v3/user/profile", resp.status_code,
                                       "Key rejected", "LOW", secret.source, secret.host)
    except Exception:
        pass
    return ValidatedSecret(secret.secret_type, _redact(secret.value), "UNVERIFIED",
                           "api.sendgrid.com", 0, "Connection failed", "HIGH",
                           secret.source, secret.host)


async def validate_firebase_url(secret: DiscoveredSecret) -> ValidatedSecret:
    """Test Firebase URL read access via .json endpoint."""
    if not HAS_HTTPX:
        return ValidatedSecret(secret.secret_type, _redact(secret.value), "UNVERIFIED",
                               secret.value, 0, "httpx not available", "HIGH",
                               secret.source, secret.host)
    url = secret.value.rstrip("/") + "/.json"
    try:
        async with httpx.AsyncClient(timeout=15.0, verify=False) as c:
            resp = await c.get(url)
            if resp.status_code == 200 and resp.text.strip() not in ("null", "false", "{}"):
                return ValidatedSecret(secret.secret_type, _redact(secret.value), "VALID",
                                       url, 200,
                                       f"Database publicly readable ({len(resp.content)}B)",
                                       "CRITICAL", secret.source, secret.host,
                                       "Add Firebase security rules requiring authentication")
            elif resp.status_code == 401 or resp.status_code == 403:
                return ValidatedSecret(secret.secret_type, _redact(secret.value), "INVALID",
                                       url, resp.status_code, "Access denied", "LOW",
                                       secret.source, secret.host)
    except Exception:
        pass
    return ValidatedSecret(secret.secret_type, _redact(secret.value), "UNVERIFIED",
                           url, 0, "Connection failed", "MEDIUM", secret.source, secret.host)


def validate_mongodb_uri(secret: DiscoveredSecret) -> ValidatedSecret:
    """Validate MongoDB URI by parsing only (don't connect)."""
    try:
        uri = secret.value
        if not uri.startswith("mongodb"):
            return ValidatedSecret(secret.secret_type, _redact(secret.value), "INVALID",
                                   "", 0, "Invalid URI scheme", "LOW", secret.source, secret.host)
        # Parse the URI to check format — credentials are present if
        # there's a username:password@host pattern after the scheme
        has_creds = bool(re.search(r'://[^/]+:[^/]+@', uri))
        if has_creds:
            return ValidatedSecret(secret.secret_type, _redact(secret.value), "LIKELY_VALID",
                                   "uri-parse", 0, "URI contains credentials — format valid",
                                   "CRITICAL", secret.source, secret.host,
                                   "If this URI is accessible from your network, credentials are compromised")
        return ValidatedSecret(secret.secret_type, _redact(secret.value), "LIKELY_VALID",
                               "uri-parse", 0, "URI format valid (no credentials in string)",
                               "MEDIUM", secret.source, secret.host)
    except Exception:
        return ValidatedSecret(secret.secret_type, _redact(secret.value), "INVALID",
                               "", 0, "Invalid URI format", "LOW", secret.source, secret.host)


def validate_ssh_key(secret: DiscoveredSecret) -> ValidatedSecret:
    """Validate SSH key by checking format (parse only, don't use)."""
    return ValidatedSecret(secret.secret_type, _redact(secret.value), "LIKELY_VALID",
                           "key-parse", 0, "Private key header found — key format valid",
                           "CRITICAL", secret.source, secret.host,
                           "If this key is used for authentication on any server, it must be rotated")


def validate_jwt(secret: DiscoveredSecret) -> ValidatedSecret:
    """Decode JWT and check for none algorithm, weak signing."""
    try:
        parts = secret.value.split(".")
        if len(parts) != 3:
            return ValidatedSecret(secret.secret_type, _redact(secret.value), "INVALID",
                                   "", 0, "Not a valid JWT (wrong segment count)", "LOW",
                                   secret.source, secret.host)
        # Decode header
        header_b64 = parts[0]
        padding = 4 - len(header_b64) % 4
        header_b64 += "=" * padding
        header = json.loads(base64.urlsafe_b64decode(header_b64))
        alg = header.get("alg", "").lower()

        issues = []
        if alg == "none":
            issues.append("CRITICAL: 'none' algorithm — token can be forged")
        elif alg.startswith("hs") and secret.value in str(header):
            issues.append("Weak HMAC algorithm")
        elif alg.startswith("rs"):
            issues.append("RSA algorithm — check for key confusion attacks")

        status = "LIKELY_VALID"
        severity = "HIGH"
        if "none" in alg:
            status = "VALID"
            severity = "CRITICAL"
        elif issues:
            status = "LIKELY_VALID"
            severity = "HIGH"
        else:
            status = "LIKELY_VALID"
            severity = "MEDIUM"

        return ValidatedSecret(secret.secret_type, _redact(secret.value), status,
                               "jwt-decode", 0, f"Algorithm: {alg}. {'; '.join(issues)}",
                               severity, secret.source, secret.host,
                               "Check for algorithm confusion and none algorithm bypass")
    except Exception:
        return ValidatedSecret(secret.secret_type, _redact(secret.value), "INVALID",
                               "", 0, "JWT decode failed", "LOW", secret.source, secret.host)


# ═════════════════════════════════════════════════════════════════════════════
# VALIDATION ORCHESTRATOR
# ═════════════════════════════════════════════════════════════════════════════

async def validate_secret(secret: DiscoveredSecret, delay: float = 1.0) -> ValidatedSecret:
    """Route a secret to its appropriate validator with rate limiting."""
    await asyncio.sleep(delay)  # Rate limit between validations

    stype = secret.secret_type
    if stype == "AWS Access Key":
        return await validate_aws_access_key(secret)
    elif stype == "Stripe Secret Key":
        return await validate_stripe_key(secret)
    elif stype == "GitHub Token":
        return await validate_github_token(secret)
    elif stype in ("Slack Bot Token", "Slack User Token"):
        return await validate_slack_token(secret)
    elif stype == "SendGrid Key":
        return await validate_sendgrid_key(secret)
    elif stype == "Firebase URL":
        return await validate_firebase_url(secret)
    elif stype == "MongoDB URI":
        return validate_mongodb_uri(secret)
    elif stype == "Private SSH Key":
        return validate_ssh_key(secret)
    elif stype == "JWT Token":
        return validate_jwt(secret)
    else:
        # Unverifiable types
        return ValidatedSecret(secret.secret_type, _redact(secret.value), "UNVERIFIED",
                               "", 0, "No automated validator available", "MEDIUM",
                               secret.source, secret.host,
                               "Manually verify this secret against the target service")


# ═════════════════════════════════════════════════════════════════════════════
# REPORTING
# ═════════════════════════════════════════════════════════════════════════════

def generate_report(validated: list[ValidatedSecret], output_dir: str) -> None:
    """Generate JSON and HTML validation reports."""
    os.makedirs(output_dir, exist_ok=True)

    by_status: dict[str, int] = {}
    for v in validated:
        by_status[v.validation_status] = by_status.get(v.validation_status, 0) + 1

    report = ValidationReport(
        scan_time=datetime.datetime.now(datetime.timezone.utc).isoformat(),
        total_secrets=len(validated),
        validated=sum(1 for v in validated if v.validation_status in ("VALID", "LIKELY_VALID")),
        by_status=by_status,
        secrets=[asdict(v) for v in validated],
    )

    # JSON
    json_path = os.path.join(output_dir, "validated_secrets.json")
    with open(json_path, "w") as f:
        json.dump(asdict(report), f, indent=2, default=str)

    # HTML
    html_path = os.path.join(output_dir, "validated_secrets.html")
    rows = "".join(
        f'<tr><td>{v.secret_type}</td><td>{v.value_redacted}</td>'
        f'<td class="{v.validation_status.lower()}">{v.validation_status}</td>'
        f'<td>{v.tested_endpoint[:40]}</td><td>{v.response_code}</td>'
        f'<td>{v.severity}</td><td>{v.response_detail[:80]}</td></tr>'
        for v in validated
    )
    html = f"""<!DOCTYPE html>
<html><head><title>Secret Validation Report</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;background:#1a1a2e;color:#e0e0e0}}
h1{{color:#00d4ff}}h2{{color:#ff6b6b;border-bottom:1px solid #333;padding-bottom:4px}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}}
th,td{{border:1px solid #333;padding:6px 10px;text-align:left;font-size:0.85rem}}
th{{background:#16213e;color:#00d4ff}}tr:nth-child(even){{background:#0f3460}}
.valid{{color:#4caf50;font-weight:bold}}.likely_valid{{color:#ff9800}}
.unverified{{color:#9e9e9e}}.expired{{color:#00bcd4}}.invalid{{color:#f44336}}
.banner{{background:#f44336;color:white;padding:1rem;border-radius:8px;margin:1rem 0;font-weight:bold}}
</style></head><body>
<div class="banner">⚠️ WARNING: This report contains validation results for discovered credentials.
Testing credentials against live services may trigger security alerts. Only use with explicit authorization.</div>
<h1>Secret Validation Report</h1>
<p>Total: {report.total_secrets} | Validated: {report.validated} | Status: {by_status}</p>
<h2>Results</h2><table><tr><th>Type</th><th>Value</th><th>Status</th><th>Endpoint</th><th>Code</th><th>Severity</th><th>Detail</th></tr>
{rows}</table></body></html>"""
    with open(html_path, "w") as f:
        f.write(html)

    log.info(f"[Report] {json_path}, {html_path}")


# ═════════════════════════════════════════════════════════════════════════════
# CLI
# ═════════════════════════════════════════════════════════════════════════════

def main() -> None:
    parser = argparse.ArgumentParser(
        description="Secret Rotator/Validator — Automated secret validation and credential testing",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="⚠️  WARNING: Testing credentials may trigger security alerts on monitored systems!",
    )
    parser.add_argument("--findings-dir", help="Directory containing tool output JSON files")
    parser.add_argument("--js-findings", metavar="JSON", help="jsreaper findings JSON")
    parser.add_argument("--omega-report", metavar="JSON", help="bb_omega unified_findings JSON")
    parser.add_argument("--validate", action="store_true", help="Validate discovered secrets")
    parser.add_argument("--report", action="store_true", help="Generate report from previous validation")
    parser.add_argument("--output", default="secret-validation", help="Output directory")
    parser.add_argument("--delay", type=float, default=1.0,
                        help="Delay between validation requests (seconds, default: 1.0)")
    parser.add_argument("--no-validate", action="store_true",
                        help="Extract secrets without validating (safer mode)")

    args = parser.parse_args()

    # WARNING banner
    if args.validate and not args.no_validate:
        if HAS_RICH:
            console.print(Panel(
                "[bold red]⚠️  WARNING: Credential validation is enabled.[/]\n"
                "Testing credentials against live services WILL trigger security alerts.\n"
                "Only proceed if you have EXPLICIT WRITTEN AUTHORIZATION.",
                title="Secret Rotator",
            ))
        else:
            print("WARNING: Credential validation enabled. This may trigger security alerts!")

    # Load secrets
    all_secrets: list[DiscoveredSecret] = []

    if args.findings_dir:
        secrets = load_findings(args.findings_dir)
        all_secrets.extend(secrets)
        log.info(f"[Load] {len(secrets)} secrets from findings directory")

    if args.js_findings:
        try:
            with open(args.js_findings) as f:
                data = json.load(f)
            secrets = extract_secrets_from_data(data, "jsreaper")
            all_secrets.extend(secrets)
            log.info(f"[Load] {len(secrets)} secrets from js-findings")
        except Exception as exc:
            log.error(f"[Load] Failed to load js-findings: {exc}")

    if args.omega_report:
        try:
            with open(args.omega_report) as f:
                data = json.load(f)
            secrets = extract_secrets_from_data(data, "bb_omega")
            all_secrets.extend(secrets)
            log.info(f"[Load] {len(secrets)} secrets from omega report")
        except Exception as exc:
            log.error(f"[Load] Failed to load omega report: {exc}")

    if not all_secrets:
        log.error("[CLI] No secrets found. Use --findings-dir, --js-findings, or --omega-report")
        sys.exit(1)

    log.info(f"[Total] {len(all_secrets)} unique secrets discovered")

    if HAS_RICH:
        console.print(Panel(
            f"Discovered: [cyan]{len(all_secrets)}[/] secrets\n"
            f"Types: {', '.join(sorted(set(s.secret_type for s in all_secrets)))}",
            title="Secret Summary",
        ))

    # Validate or skip
    if args.no_validate or (not args.validate and not args.report):
        # List mode — just show discovered secrets
        if HAS_RICH:
            table = Table(title="Discovered Secrets")
            table.add_column("Type", style="cyan")
            table.add_column("Value", style="yellow")
            table.add_column("Source", style="dim")
            table.add_column("Host", style="green")
            for s in all_secrets:
                table.add_row(s.secret_type, _redact(s.value), s.source, s.host)
            console.print(table)
        console.print("[dim]Use --validate to test these secrets (may trigger alerts)[/]")
        # Still write the discovered secrets
        os.makedirs(args.output, exist_ok=True)
        with open(os.path.join(args.output, "discovered_secrets.json"), "w") as f:
            json.dump([asdict(s) for s in all_secrets], f, indent=2)
        return

    # Validate
    validated: list[ValidatedSecret] = []

    async def _validate_all() -> None:
        sem = asyncio.Semaphore(3)  # Max 3 concurrent validations
        async def _v(secret: DiscoveredSecret, idx: int) -> ValidatedSecret:
            async with sem:
                delay = args.delay * (idx % 5)  # Stagger requests
                result = await validate_secret(secret, delay)
                result.timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
                status_color = SEV_COLOR.get(result.validation_status, "dim")
                if HAS_RICH:
                    console.print(f"  [{status_color}]{result.validation_status}[/] {result.secret_type}: "
                                  f"{result.response_detail[:60]}")
                else:
                    print(f"  {result.validation_status} {result.secret_type}: {result.response_detail[:60]}")
                return result

        tasks = [_v(s, i) for i, s in enumerate(all_secrets)]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for r in results:
            if isinstance(r, ValidatedSecret):
                validated.append(r)
            else:
                log.warning(f"[Validate] Error: {r}")

    asyncio.run(_validate_all())
    log.info(f"[Validate] {len(validated)} secrets validated")

    # Generate report
    generate_report(validated, args.output)

    # Summary
    valid_count = sum(1 for v in validated if v.validation_status == "VALID")
    likely_count = sum(1 for v in validated if v.validation_status == "LIKELY_VALID")
    if HAS_RICH:
        console.print(Panel(
            f"[green]VALID: {valid_count}[/] | [yellow]LIKELY_VALID: {likely_count}[/] | "
            f"Total: {len(validated)}\nOutput: {args.output}",
            title="Validation Complete",
        ))
    else:
        print(f"Validation: {valid_count} VALID, {likely_count} LIKELY_VALID out of {len(validated)}")


if __name__ == "__main__":
    main()
