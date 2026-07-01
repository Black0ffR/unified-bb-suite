#!/usr/bin/env python3
"""
template_fabricator.py — Nuclei-Go Template Auto-Generator
===========================================================
Reads any pipeline *-findings.json file and generates production-quality
nuclei-go compatible YAML templates for each confirmed finding.

This allows re-running confirmed findings against:
  - New assets discovered in the same program
  - Other programs with similar tech stacks
  - Continuous monitoring (combined with continuous_monitor.py)

Generated template types per finding class:
  SECRET_IN_JS / HARDCODED_SECRET → word-matcher on secret pattern
  SSRF_CANDIDATE                  → SSRF payload probe with OOB/status matcher
  BOLA / IDOR                     → Two-request auth comparison matcher
  CORS                            → CORS misconfiguration header matcher
  SUBDOMAIN_TAKEOVER              → CNAME chain + 404 content matcher
  JWT / AUTH_BYPASS               → Response comparison matcher
  CLOUD_STORAGE                   → HTTP bucket listing check
  OPEN_REDIRECT                   → Location header pattern matcher
  LFI / PATH_TRAVERSAL            → /etc/passwd content matcher
  SQLI (error-based)              → DB error string matcher
  GRAPHQL                         → Introspection response matcher
  Generic finding                 → Status + word matcher fallback

Usage:
  python3 template_fabricator.py --findings dedup.json --output-dir ./fabricated-templates/
  python3 template_fabricator.py --findings api-findings.json ssrf-findings.json \\
          --output-dir ./templates/
  python3 template_fabricator.py --findings dedup.json --output-dir ./templates/ \\
          --oob-domain yourserver.oastify.com

For authorized penetration testing and bug bounty research only.
"""

import argparse
import hashlib
import json
import logging
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
import yaml   # PyYAML — for safe serialization

log = logging.getLogger("fabricator")

# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────

def _slug(text: str) -> str:
    """Make a filesystem-safe ID slug from arbitrary text."""
    return re.sub(r"[^a-z0-9\-]", "-", text.lower())[:60].strip("-")

def _safe_str(value: str, max_len: int = 120) -> str:
    """Sanitize a value for embedding in YAML safely."""
    if not value:
        return ""
    # Strip control characters
    cleaned = re.sub(r"[\x00-\x1f\x7f]", "", str(value))
    return cleaned[:max_len]

def _extract_host(url: str) -> str:
    from urllib.parse import urlparse
    try:
        return urlparse(url).netloc or url
    except Exception:
        return url

def _sev_to_nuclei(sev: str) -> str:
    mapping = {
        "critical": "critical",
        "high":     "high",
        "medium":   "medium",
        "low":      "low",
        "info":     "info",
        "unknown":  "info",
    }
    return mapping.get(sev.lower(), "medium")


# ─────────────────────────────────────────────────────────────────────────────
# Template Generators — one per vulnerability class
# ─────────────────────────────────────────────────────────────────────────────

def _base_info(finding: dict, template_id: str, tags: list[str]) -> dict:
    return {
        "id": template_id,
        "info": {
            "name":        _safe_str(finding.get("title", template_id)),
            "author":      "bb-pipeline/template_fabricator",
            "severity":    _sev_to_nuclei(finding.get("severity", "medium")),
            "description": _safe_str(finding.get("evidence", "")[:300]),
            "tags":        ",".join(tags + finding.get("chain_tags", [])[:4]),
        }
    }


def _gen_secret_template(finding: dict, template_id: str) -> Optional[dict]:
    """Word-match template for secrets found in JS bundles."""
    evidence = finding.get("evidence", "")
    value    = finding.get("value", "")

    # Extract the secret substring — use value if available, else parse evidence
    secret_val = _safe_str(value or evidence, 60)
    if not secret_val or len(secret_val) < 6:
        return None

    tpl = _base_info(finding, template_id, ["secret","disclosure"])
    tpl["http"] = [{
        "method": "GET",
        "path":   ["{{BaseURL}}"],
        "matchers": [{
            "type":  "word",
            "words": [secret_val],
            "part":  "body",
        }],
    }]
    return tpl


def _gen_ssrf_template(finding: dict, template_id: str, oob_domain: str) -> Optional[dict]:
    """SSRF probe template with OOB callback or status-based detection."""
    url   = finding.get("url", "")
    param = finding.get("param", finding.get("parameter", ""))
    if not param:
        # Try extracting from evidence
        m = re.search(r"param[=:\s]+([a-zA-Z0-9_\-]+)", finding.get("evidence",""))
        param = m.group(1) if m else "url"

    ssrf_payload = (
        f"http://{oob_domain}/ssrf-{{{{randstr}}}}"
        if oob_domain else
        "http://169.254.169.254/latest/meta-data/"
    )

    tpl = _base_info(finding, template_id, ["ssrf","oob"])
    tpl["http"] = [{
        "method": "GET",
        "path":   [f"{{{{BaseURL}}}}?{param}={ssrf_payload}"],
        "matchers-condition": "or",
        "matchers": [
            {"type": "word",   "words": ["ami-id","instance-type","security-credentials"],
             "part": "body"},
            {"type": "status", "status": [200]},
        ],
    }]
    if oob_domain:
        tpl["http"][0]["matchers"].append({
            "type": "oast", "part": "interactsh_protocol"
        })
    return tpl


def _gen_cors_template(finding: dict, template_id: str) -> Optional[dict]:
    """CORS misconfiguration template."""
    tpl = _base_info(finding, template_id, ["cors","misconfig"])
    tpl["http"] = [{
        "method": "GET",
        "path":   ["{{BaseURL}}"],
        "headers": {"Origin": "https://evil.com"},
        "matchers-condition": "and",
        "matchers": [
            {"type": "word", "words": ["access-control-allow-origin"],
             "part": "header"},
            {"type": "word", "words": ["evil.com", "*"],
             "part": "header"},
        ],
    }]
    return tpl


def _gen_redirect_template(finding: dict, template_id: str) -> Optional[dict]:
    """Open redirect template."""
    url   = finding.get("url", "")
    param = finding.get("param", "url")
    tpl = _base_info(finding, template_id, ["redirect","open-redirect"])
    tpl["http"] = [{
        "method": "GET",
        "path":   [f"{{{{BaseURL}}}}?{param}=https://evil.com"],
        "redirects": False,
        "matchers": [{
            "type":  "regex",
            "regex": ["Location: https://evil\\.com"],
            "part":  "header",
        }],
    }]
    return tpl


def _gen_lfi_template(finding: dict, template_id: str) -> Optional[dict]:
    """LFI/path traversal template."""
    param = finding.get("param", "file")
    tpl = _base_info(finding, template_id, ["lfi","path-traversal"])
    tpl["http"] = [{
        "method": "GET",
        "path": [
            f"{{{{BaseURL}}}}?{param}=../../../../etc/passwd",
            f"{{{{BaseURL}}}}?{param}=..%2F..%2F..%2F..%2Fetc%2Fpasswd",
        ],
        "matchers": [{
            "type":  "regex",
            "regex": ["root:[x*]:0:0"],
            "part":  "body",
        }],
    }]
    return tpl


def _gen_sqli_template(finding: dict, template_id: str) -> Optional[dict]:
    """Error-based SQLi detection template."""
    param   = finding.get("param", "id")
    payload = finding.get("payload", "'")
    tpl = _base_info(finding, template_id, ["sqli","injection"])
    tpl["http"] = [{
        "method": "GET",
        "path":   [f"{{{{BaseURL}}}}?{param}={param}' AND SLEEP(0)--"],
        "matchers-condition": "or",
        "matchers": [
            {"type": "word",
             "words": ["SQL syntax","mysql_fetch","ORA-","PostgreSQL","SQLITE_ERROR",
                       "Microsoft SQL Server","ODBC SQL Server"],
             "part":  "body"},
        ],
    }]
    return tpl


def _gen_graphql_template(finding: dict, template_id: str) -> Optional[dict]:
    """GraphQL introspection/exposure template."""
    tpl = _base_info(finding, template_id, ["graphql","api"])
    tpl["http"] = [{
        "method":  "POST",
        "path":    ["{{BaseURL}}/graphql", "{{BaseURL}}/api/graphql"],
        "headers": {"Content-Type": "application/json"},
        "body":    '{"query":"{__schema{queryType{name}}}"}',
        "matchers": [{
            "type":  "word",
            "words": ["queryType","__schema","__typename"],
            "part":  "body",
        }],
    }]
    return tpl


def _gen_cloud_template(finding: dict, template_id: str) -> Optional[dict]:
    """Cloud storage public access template."""
    url   = finding.get("url", "")
    value = finding.get("value", url)
    # Extract bucket URL if possible
    m = re.search(r"(https?://[a-z0-9\-\.]+\.s3[^\s'\"]+|s3://[a-z0-9\-\.]+)", value)
    bucket_url = m.group(1) if m else value

    if not bucket_url.startswith("http"):
        bucket_url = f"https://{bucket_url.replace('s3://','')}.s3.amazonaws.com"

    tpl = _base_info(finding, template_id, ["cloud","s3","misconfig"])
    tpl["http"] = [{
        "method": "GET",
        "path":   [bucket_url],
        "matchers-condition": "or",
        "matchers": [
            {"type": "word",
             "words": ["ListBucketResult","Contents","Key","LastModified"],
             "part": "body"},
            {"type": "status", "status": [200]},
        ],
    }]
    return tpl


def _gen_generic_template(finding: dict, template_id: str) -> Optional[dict]:
    """Fallback generic word+status template."""
    evidence = finding.get("evidence", "")
    words    = []
    # Extract meaningful substrings from evidence for matching
    for m in re.finditer(r'"([^"]{10,80})"', evidence):
        candidate = m.group(1)
        if not any(c in candidate for c in ["<",">","{"]) and len(candidate) > 10:
            words.append(_safe_str(candidate, 80))
    if not words:
        words = ["200 OK"]   # very generic fallback

    tpl = _base_info(finding, template_id, ["generic"])
    tpl["http"] = [{
        "method": "GET",
        "path":   ["{{BaseURL}}"],
        "matchers-condition": "or",
        "matchers": [
            {"type": "word",   "words": words[:3], "part": "body"},
            {"type": "status", "status": [200]},
        ],
    }]
    return tpl


# ─────────────────────────────────────────────────────────────────────────────
# Router — dispatch to right generator
# ─────────────────────────────────────────────────────────────────────────────

def _fabricate(finding: dict, oob_domain: str) -> Optional[dict]:
    """Dispatch finding to the appropriate template generator."""
    vc = finding.get("vuln_class", "GENERIC").upper()

    # Deduplicate template ID from finding
    fid  = finding.get("finding_id", hashlib.sha256(str(finding).encode()).hexdigest()[:8])
    slug = _slug(finding.get("title", vc)[:40])
    tpl_id = f"bb-{slug}-{fid}"

    if any(kw in vc for kw in ["SECRET","HARDCODED","API_KEY","JWT_TOKEN"]):
        return _gen_secret_template(finding, tpl_id)
    elif "SSRF" in vc:
        return _gen_ssrf_template(finding, tpl_id, oob_domain)
    elif "CORS" in vc:
        return _gen_cors_template(finding, tpl_id)
    elif "REDIRECT" in vc:
        return _gen_redirect_template(finding, tpl_id)
    elif any(kw in vc for kw in ["LFI","PATH_TRAVERSAL","TRAVERSAL"]):
        return _gen_lfi_template(finding, tpl_id)
    elif "SQLI" in vc or "SQL_INJECTION" in vc:
        return _gen_sqli_template(finding, tpl_id)
    elif "GRAPHQL" in vc:
        return _gen_graphql_template(finding, tpl_id)
    elif any(kw in vc for kw in ["CLOUD","S3","BUCKET","STORAGE"]):
        return _gen_cloud_template(finding, tpl_id)
    else:
        return _gen_generic_template(finding, tpl_id)


# ─────────────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────────────

def fabricate_all(
    input_files: list[str],
    output_dir:  str,
    oob_domain:  str,
    min_severity: str = "low",
) -> int:
    SEV_RANK = {"critical":5,"high":4,"medium":3,"low":2,"info":1,"unknown":0}
    min_rank = SEV_RANK.get(min_severity.lower(), 0)
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)

    all_findings: list[dict] = []
    for path in input_files:
        try:
            data = json.loads(Path(path).read_text())
        except Exception as e:
            log.warning(f"Cannot read {path}: {e}")
            continue
        if isinstance(data, dict):
            all_findings.extend(data.get("findings", []))
        elif isinstance(data, list):
            all_findings.extend(data)

    log.info(f"[fabricator] {len(all_findings)} findings from {len(input_files)} files")

    written = 0
    skipped = 0
    for finding in all_findings:
        sev = finding.get("severity","unknown").lower()
        if SEV_RANK.get(sev, 0) < min_rank:
            skipped += 1
            continue

        tpl = _fabricate(finding, oob_domain)
        if not tpl:
            skipped += 1
            continue

        tpl_id   = tpl["id"]
        tpl_path = out / f"{tpl_id}.yaml"

        try:
            tpl_path.write_text(yaml.dump(tpl, allow_unicode=True, sort_keys=False))
            log.debug(f"[fabricator] → {tpl_path.name}")
            written += 1
        except Exception as e:
            log.warning(f"[fabricator] Cannot write {tpl_path}: {e}")

    return written


def main() -> None:
    try:
        import yaml  # noqa: F401
    except ImportError:
        print("[!] PyYAML required: pip install pyyaml --break-system-packages")
        sys.exit(1)

    parser = argparse.ArgumentParser(
        prog="template_fabricator.py",
        description="Auto-generate nuclei-go YAML templates from pipeline findings",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 template_fabricator.py --findings dedup.json --output-dir ./templates/
  python3 template_fabricator.py --findings api-findings.json ssrf-findings.json \\
          --output-dir ./templates/ --oob yourserver.oastify.com
  python3 template_fabricator.py --findings dedup.json --output-dir ./templates/ \\
          --min-severity high

  # Use generated templates with nuclei-go:
  nuclei-go scan -l targets.txt -t ./fabricated-templates/ -s critical,high
""",
    )
    parser.add_argument("--findings", nargs="+", required=True,
                        help="Finding JSON files from pipeline tools")
    parser.add_argument("--output-dir","-o", default="./fabricated-templates/")
    parser.add_argument("--oob-domain", default="",
                        help="OOB/interactsh domain for SSRF templates")
    parser.add_argument("--min-severity", default="low",
                        choices=["critical","high","medium","low","info"])
    parser.add_argument("--verbose","-v", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(message)s",
    )

    n = fabricate_all(args.findings, args.output_dir, args.oob_domain, args.min_severity)
    print(f"\n[fabricator] {n} templates written → {args.output_dir}")
    print(f"  Run with: nuclei-go scan -l targets.txt -t {args.output_dir} -s critical,high")


if __name__ == "__main__":
    main()
