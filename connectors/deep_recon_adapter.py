#!/usr/bin/env python3
"""
deep_recon_adapter.py — deep_recon.sh Output → Python Pipeline Bridge
=======================================================================
Normalizes the flat-file output of deep_recon.sh into the JSON schema
expected by subtakeover10.py / reconharvest.py / nuclei-harvest.py.

deep_recon.sh writes to: recon_{target}_{date}/
  ct_subdomains.txt       — subdomains from CT logs
  wayback_subdomains.txt  — subdomains from Wayback Machine
  live_subdomains.txt     — actively probed live hosts
  subdomains.txt          — combined deduplicated list
  ports.txt / open_ports.txt — host:port pairs (naabu/nmap)
  cloud_buckets.txt       — detected cloud storage candidates
  js_endpoints.txt        — JS-extracted endpoints
  favicon_hashes.txt      — favicon hash → host mappings
  correlation_map.txt     — host → related host correlations
  asn_data.txt            — ASN information
  vhosts.txt              — virtual hosts discovered

Output (scope-aware schema_version=2, compatible with subtakeover10.py):
  recon_state.json

Usage:
  python3 deep_recon_adapter.py ./recon_target.com_20260424/ \\
          --output ./recon_state.json \\
          --scope  ./scope.json

  # Then feed into reconharvest.py:
  python3 reconharvest.py --subtakeover ./recon_state.json --domain target.com

For authorized penetration testing and bug bounty research only.
"""

import argparse
import json
import logging
import os
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

log = logging.getLogger("deep_recon_adapter")

# ─────────────────────────────────────────────────────────────────────────────
# Regex helpers
# ─────────────────────────────────────────────────────────────────────────────

_SUBDOMAIN_RE  = re.compile(r'^[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]{0,61}[a-z0-9])?)+$', re.I)
_PORT_LINE_RE  = re.compile(r'^([a-z0-9._\-]+)[:\s,]+(\d{1,5})$', re.I)   # host:port or host port
_HOST_ONLY_RE  = re.compile(r'^([a-z0-9._\-]+)\s*$', re.I)
_CNAME_RE      = re.compile(r'^([a-z0-9._\-]+)\s+CNAME\s+([a-z0-9._\-]+)', re.I)
_IP_RE         = re.compile(r'^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$')
_FAVICON_RE    = re.compile(r'^(\d+)\s+([a-z0-9._\-]+)', re.I)
_CORR_RE       = re.compile(r'^([a-z0-9._\-]+)\s*[→\->=:]+\s*([a-z0-9._\-]+)', re.I)
_ASN_RE        = re.compile(r'AS(\d+)\s+(.+)', re.I)


def _clean_subdomain(s: str) -> Optional[str]:
    s = s.strip().lower().rstrip(".")
    if not s or not _SUBDOMAIN_RE.match(s):
        return None
    return s


def _clean_port(s: str) -> Optional[int]:
    try:
        p = int(s)
        return p if 1 <= p <= 65535 else None
    except (ValueError, TypeError):
        return None


# ─────────────────────────────────────────────────────────────────────────────
# File Readers
# ─────────────────────────────────────────────────────────────────────────────

def _read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    try:
        return [l.rstrip("\n\r") for l in path.read_text(errors="replace").splitlines()]
    except OSError as e:
        log.debug(f"Cannot read {path}: {e}")
        return []


def _read_subdomain_file(path: Path, source_tag: str, findings: dict) -> int:
    """Parse a subdomain list file and merge into findings dict."""
    count = 0
    for line in _read_lines(path):
        sub = _clean_subdomain(line)
        if not sub:
            continue
        if sub not in findings:
            findings[sub] = _new_finding(sub)
            count += 1
        if source_tag not in findings[sub]["sources"]:
            findings[sub]["sources"].append(source_tag)
    return count


def _new_finding(subdomain: str) -> dict:
    return {
        "subdomain":    subdomain,
        "verdict":      "FOUND",
        "service":      "unknown",
        "cname_chain":  [],
        "open_ports":   [],
        "ips":          [],
        "sources":      [],
        "technologies": [],
    }


def _read_port_file(path: Path, findings: dict) -> int:
    """Overlay port data from naabu/nmap output onto findings dict."""
    count = 0
    for line in _read_lines(path):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = _PORT_LINE_RE.match(line)
        if m:
            host = m.group(1).lower()
            port = _clean_port(m.group(2))
            if port and host in findings:
                if port not in findings[host]["open_ports"]:
                    findings[host]["open_ports"].append(port)
                    count += 1
    return count


def _read_favicon_file(path: Path) -> dict[str, list[str]]:
    """
    Parse favicon_hashes.txt.
    Format: <hash>  <hostname>  (whitespace-separated)
    Returns: {hash_str: [hostname1, hostname2, ...]}
    """
    hashes: dict[str, list[str]] = {}
    for line in _read_lines(path):
        m = _FAVICON_RE.match(line.strip())
        if m:
            h, host = m.group(1), m.group(2).lower()
            hashes.setdefault(h, []).append(host)
    return hashes


def _read_correlation_file(path: Path) -> list[dict]:
    """
    Parse correlation_map.txt.
    Format: hostname → related_hostname  (or hostname: related_hostname)
    Returns: [{from: host, to: related}]
    """
    correlations = []
    for line in _read_lines(path):
        m = _CORR_RE.match(line.strip())
        if m:
            correlations.append({"from": m.group(1).lower(), "to": m.group(2).lower()})
    return correlations


def _read_cloud_file(path: Path) -> list[str]:
    """Parse cloud_buckets.txt — one URL/bucket name per line."""
    candidates = []
    for line in _read_lines(path):
        line = line.strip()
        if line and not line.startswith("#"):
            candidates.append(line)
    return candidates


def _read_asn_file(path: Path) -> list[dict]:
    """Parse asn_data.txt. Format: ASxxxx  Description"""
    asns = []
    for line in _read_lines(path):
        m = _ASN_RE.search(line)
        if m:
            asns.append({"asn": f"AS{m.group(1)}", "description": m.group(2).strip()})
    return asns


# ─────────────────────────────────────────────────────────────────────────────
# Scope Filtering
# ─────────────────────────────────────────────────────────────────────────────

def _load_scope_enforcer(scope_path: Optional[str]):
    """Attempt to load ScopeEnforcer; return None if unavailable."""
    if not scope_path:
        return None
    try:
        from scope_enforcer import ScopeEnforcer  # type: ignore
        return ScopeEnforcer(scope_path)
    except Exception as e:
        log.warning(f"[adapter] Cannot load scope_enforcer: {e} — scope filtering disabled")
        return None


# ─────────────────────────────────────────────────────────────────────────────
# Core Adapter
# ─────────────────────────────────────────────────────────────────────────────

def adapt(
    recon_dir:   str | Path,
    output_path: str | Path,
    scope_path:  Optional[str] = None,
    verbose:     bool = False,
) -> dict:
    """
    Read all deep_recon.sh output files from recon_dir and produce
    a normalized recon_state.json at output_path.

    Returns the output dict for programmatic use.
    """
    d       = Path(recon_dir)
    out     = Path(output_path)
    enforcer = _load_scope_enforcer(scope_path)

    if not d.is_dir():
        log.error(f"[adapter] recon_dir not found or not a directory: {d}")
        sys.exit(1)

    findings: dict[str, dict] = {}

    # ── 1. Subdomain sources ─────────────────────────────────────────────────
    source_files = [
        ("ct_subdomains.txt",       "ct_log"),
        ("wayback_subdomains.txt",  "wayback"),
        ("subdomains.txt",          "combined"),
    ]
    for fname, tag in source_files:
        n = _read_subdomain_file(d / fname, tag, findings)
        if n and verbose:
            log.info(f"[{tag}] +{n} subdomains")

    # Live hosts get verdict upgrade
    for line in _read_lines(d / "live_subdomains.txt"):
        sub = _clean_subdomain(line)
        if not sub:
            continue
        if sub not in findings:
            findings[sub] = _new_finding(sub)
        findings[sub]["verdict"] = "LIVE"
        if "active_probe" not in findings[sub]["sources"]:
            findings[sub]["sources"].append("active_probe")

    # vhosts
    for line in _read_lines(d / "vhosts.txt"):
        sub = _clean_subdomain(line)
        if sub:
            if sub not in findings:
                findings[sub] = _new_finding(sub)
            if "vhost" not in findings[sub]["sources"]:
                findings[sub]["sources"].append("vhost")

    # ── 2. Port data ─────────────────────────────────────────────────────────
    for pf in ["ports.txt", "open_ports.txt", "naabu_ports.txt"]:
        _read_port_file(d / pf, findings)

    # ── 3. CNAME chains from nmap/dig output ─────────────────────────────────
    for line in _read_lines(d / "dns_records.txt"):
        m = _CNAME_RE.match(line.strip())
        if m:
            src, dst = m.group(1).lower(), m.group(2).lower()
            if src in findings and dst not in findings[src]["cname_chain"]:
                findings[src]["cname_chain"].append(dst)

    # ── 4. Scope filtering ───────────────────────────────────────────────────
    if enforcer:
        before = len(findings)
        findings = {
            sub: data for sub, data in findings.items()
            if enforcer.is_in_scope(sub)[0]
        }
        removed = before - len(findings)
        if removed:
            log.info(f"[scope] Removed {removed} out-of-scope subdomains")

    # ── 5. Metadata ──────────────────────────────────────────────────────────
    cloud_candidates = _read_cloud_file(d / "cloud_buckets.txt")
    js_endpoints     = _read_lines(d / "js_endpoints.txt")
    favicon_hashes   = _read_favicon_file(d / "favicon_hashes.txt")
    correlations     = _read_correlation_file(d / "correlation_map.txt")
    asn_info         = _read_asn_file(d / "asn_data.txt")

    # Clean js_endpoints
    js_endpoints = [ep.strip() for ep in js_endpoints if ep.strip() and not ep.startswith("#")]

    # ── 6. Derive target domain from directory name ──────────────────────────
    dir_name = d.name
    # Pattern: recon_target.com_20260424
    m = re.match(r'^recon[_-](.+?)[_-]\d{8}', dir_name)
    inferred_domain = m.group(1) if m else dir_name

    # ── 7. Build output ──────────────────────────────────────────────────────
    live_count  = sum(1 for f in findings.values() if f["verdict"] == "LIVE")
    total_count = len(findings)

    output: dict = {
        "schema_version":  2,
        "source_tool":     "deep_recon_adapter",
        "adapted_from":    "deep_recon.sh",
        "recon_dir":       str(d.resolve()),
        "scan_ts":         datetime.now(timezone.utc).isoformat(),
        "inferred_domain": inferred_domain,
        "findings":        list(findings.values()),
        "meta": {
            "total_subdomains":  total_count,
            "live_subdomains":   live_count,
            "cloud_candidates":  cloud_candidates,
            "js_endpoints":      js_endpoints[:500],   # cap to avoid huge files
            "favicon_hashes":    favicon_hashes,
            "correlations":      correlations[:200],
            "asn_info":          asn_info,
        },
    }

    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(output, indent=2))

    print(f"\n[deep_recon_adapter] Complete")
    print(f"  Subdomains : {total_count} total, {live_count} live")
    print(f"  Cloud      : {len(cloud_candidates)} candidates")
    print(f"  JS Endpoints: {len(js_endpoints)} extracted")
    print(f"  Correlations: {len(correlations)}")
    print(f"  Output     : {out.resolve()}")

    return output


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="deep_recon_adapter.py",
        description="Normalize deep_recon.sh flat-file output to Python pipeline JSON schema",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Basic adaptation
  python3 deep_recon_adapter.py ./recon_target.com_20260424/ --output recon_state.json

  # With scope filtering
  python3 deep_recon_adapter.py ./recon_target.com_20260424/ \\
          --output recon_state.json --scope scope.json

  # Then feed into reconharvest.py:
  python3 reconharvest.py --subtakeover recon_state.json --domain target.com

  # Or subtakeover10.py (same schema):
  python3 subtakeover10.py --resume-from recon_state.json --domain target.com
""",
    )
    p.add_argument("recon_dir",
                   help="Path to deep_recon.sh output directory (recon_TARGET_DATE/)")
    p.add_argument("--output", "-o", default="recon_state.json",
                   help="Output JSON path (default: recon_state.json)")
    p.add_argument("--scope",  default=None,
                   help="Path to scope.json (from scope_enforcer.py) for filtering")
    p.add_argument("--verbose", "-v", action="store_true")
    return p


def main() -> None:
    logging.basicConfig(
        level=logging.DEBUG if "--verbose" in sys.argv or "-v" in sys.argv else logging.INFO,
        format="%(message)s",
    )
    parser = build_parser()
    args   = parser.parse_args()
    adapt(
        recon_dir   = args.recon_dir,
        output_path = args.output,
        scope_path  = args.scope,
        verbose     = args.verbose,
    )


if __name__ == "__main__":
    main()
