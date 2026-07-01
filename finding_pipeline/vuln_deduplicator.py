#!/usr/bin/env python3
"""
vuln_deduplicator.py — Cross-Tool Finding Deduplication Engine
===============================================================
Reads all *-findings.json files from a pipeline run directory and produces
a single deduplicated_findings.json, collapsing findings that describe
the same vulnerability on the same endpoint across multiple tools.

Dedup algorithm:
  1. Normalize URLs (strip tracking params, sort query keys, remove ports
     that match scheme defaults, lowercase host)
  2. Compute a cluster key: SHA256(host + vuln_class + normalized_url_path)
  3. Within each cluster, keep the finding with the highest evidence quality
     score (severity rank + poc_curl presence + evidence length)
  4. Annotate the kept finding with also_found_by: [tool1, tool2]
  5. Path-level IDOR dedup: /api/orders/123 and /api/orders/456 collapse
     into the same finding via numeric-ID normalization

Usage:
  python3 vuln_deduplicator.py --findings-dir ./bb_target_20260424/ \\
          --output dedup.json

  python3 vuln_deduplicator.py \\
          api-findings.json ssrf-findings.json headers.json \\
          --output dedup.json

For authorized penetration testing and bug bounty research only.
"""

import argparse
import glob
import hashlib
import json
import logging
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

log = logging.getLogger("deduplicator")

# ─────────────────────────────────────────────────────────────────────────────
# Severity ranking (higher = more severe = preferred when deduplicating)
# ─────────────────────────────────────────────────────────────────────────────

SEV_RANK = {
    "critical": 5,
    "high":     4,
    "medium":   3,
    "low":      2,
    "info":     1,
    "unknown":  0,
}

# Query params that are tracking noise and should be stripped for dedup purposes
_STRIP_PARAMS = {
    "utm_source","utm_medium","utm_campaign","utm_term","utm_content",
    "_ga","_gl","fbclid","gclid","msclkid","ref","referrer","source",
    "__cf_chl","_t","timestamp","ts","cb","cachebust","v","ver","_v",
}

# Regex to normalize numeric IDs in URL paths (IDOR dedup)
# /api/users/123 → /api/users/{id}
# /orders/abc-123-xyz → /orders/{id}
_NUMERIC_ID_RE   = re.compile(r'/\d{1,20}(?=/|$)')
_UUID_RE         = re.compile(r'/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=/|$)', re.I)
_HASH_LIKE_RE    = re.compile(r'/[0-9a-f]{24,}(?=/|$)', re.I)


# ─────────────────────────────────────────────────────────────────────────────
# Normalized Finding
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class NormFinding:
    raw:            dict
    tool:           str
    host:           str
    url:            str
    vuln_class:     str
    severity:       str
    title:          str
    evidence:       str
    poc_curl:       str
    chain_tags:     list[str] = field(default_factory=list)

    # Computed
    cluster_key:    str = ""
    quality_score:  int = 0
    also_found_by:  list[str] = field(default_factory=list)
    finding_id:     str = ""


# ─────────────────────────────────────────────────────────────────────────────
# URL Normalization
# ─────────────────────────────────────────────────────────────────────────────

def _normalize_url(url: str) -> str:
    """
    Normalize a URL for dedup comparison.
    - lowercase scheme + host
    - remove default ports (80 for http, 443 for https)
    - strip tracking query params
    - sort remaining query params alphabetically
    - normalize numeric/UUID path segments to {id}
    - strip trailing slash
    """
    if not url or not url.startswith(("http://","https://")):
        return url.lower().strip()
    try:
        p = urlparse(url)
        scheme = p.scheme.lower()
        host   = p.hostname.lower() if p.hostname else ""

        # Drop default ports
        port = p.port
        if (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
            port = None
        netloc = f"{host}:{port}" if port else host

        # Normalize path — replace IDs with {id}
        path = p.path or "/"
        path = _NUMERIC_ID_RE.sub("/{id}", path)
        path = _UUID_RE.sub("/{id}", path)
        path = _HASH_LIKE_RE.sub("/{id}", path)
        path = path.rstrip("/") or "/"

        # Strip tracking params, sort rest
        qs = {k: v for k, v in parse_qs(p.query).items()
              if k.lower() not in _STRIP_PARAMS}
        sorted_query = urlencode(sorted(qs.items()), doseq=True)

        normalized = urlunparse((scheme, netloc, path, "", sorted_query, ""))
        return normalized.lower()
    except Exception:
        return url.lower().strip()


def _cluster_key(host: str, vuln_class: str, url: str) -> str:
    """
    SHA256 cluster key for grouping equivalent findings.
    Normalizes the URL path before hashing so /users/123 == /users/456.
    """
    norm_url  = _normalize_url(url)
    parsed    = urlparse(norm_url)
    path_only = parsed.path or "/"
    raw       = f"{host.lower()}|{vuln_class.upper()}|{path_only}"
    return hashlib.sha256(raw.encode()).hexdigest()[:16]


def _finding_id(tool: str, host: str, vuln_class: str, evidence_key: str) -> str:
    """Stable unique ID for a single finding (before dedup)."""
    raw = f"{tool}|{host}|{vuln_class}|{evidence_key[:64]}"
    return hashlib.sha256(raw.encode()).hexdigest()[:12]


def _quality_score(f: NormFinding) -> int:
    """
    Score a finding's evidence quality.
    Used to pick the best representative when deduplicating a cluster.
    """
    score = SEV_RANK.get(f.severity.lower(), 0) * 100
    if f.poc_curl:
        score += 50
    score += min(len(f.evidence), 200)          # reward detailed evidence
    if f.chain_tags:
        score += len(f.chain_tags) * 5
    return score


# ─────────────────────────────────────────────────────────────────────────────
# Finding Parsers — read each tool's JSON schema
# ─────────────────────────────────────────────────────────────────────────────

def _coerce_severity(raw: str) -> str:
    raw = (raw or "unknown").lower().strip()
    return raw if raw in SEV_RANK else "unknown"


def _extract_findings(data: dict, source_path: str) -> list[NormFinding]:
    """
    Generic finding extractor that handles the unified schema (schema_version 5)
    as well as common legacy schemas emitted by individual tools.
    """
    tool    = data.get("tool", Path(source_path).stem)
    host    = data.get("domain", data.get("host", "unknown"))
    results = []

    # ── Schema v5 (unified) ──────────────────────────────────────────────────
    if "findings" in data and isinstance(data["findings"], list):
        for f in data["findings"]:
            if not isinstance(f, dict):
                continue
            url  = f.get("url", f.get("endpoint", ""))
            fhost = f.get("host", host)
            vc   = f.get("vuln_class", f.get("type", "UNKNOWN")).upper()
            sev  = _coerce_severity(f.get("severity","unknown"))
            ev   = f.get("evidence", f.get("detail", ""))
            poc  = f.get("poc_curl", f.get("curl_command", ""))
            tags = f.get("chain_tags", f.get("tags", []))
            title= f.get("title", f.get("name", vc))

            nf = NormFinding(
                raw=f, tool=tool, host=fhost, url=url,
                vuln_class=vc, severity=sev, title=title,
                evidence=str(ev), poc_curl=poc or "",
                chain_tags=tags if isinstance(tags, list) else [],
            )
            nf.cluster_key   = _cluster_key(fhost, vc, url)
            nf.quality_score = _quality_score(nf)
            nf.finding_id    = _finding_id(tool, fhost, vc, str(ev))
            results.append(nf)
        return results

    # ── nuclei NDJSON / nuclei-go output ─────────────────────────────────────
    if "template-id" in data or "matched-at" in data:
        url  = data.get("matched-at", "")
        fhost= urlparse(url).hostname or host
        vc   = (data.get("type","nuclei") + "_" +
                data.get("template-id","")).upper().replace("-","_")
        # nuclei-go puts severity at top level; original nuclei uses info.severity
        sev_raw = data.get("severity", data.get("info",{}).get("severity","info"))
        sev  = _coerce_severity(sev_raw)
        ev   = json.dumps(data.get("extracted-results", data.get("matcher-name","")))
        tags = data.get("info",{}).get("tags", [])
        if isinstance(tags, str):
            tags = tags.split(",")
        nf   = NormFinding(
            raw=data, tool="nuclei", host=fhost, url=url,
            vuln_class=vc, severity=sev,
            title=data.get("name", data.get("info",{}).get("name","nuclei finding")),
            evidence=ev, poc_curl="",
            chain_tags=tags if isinstance(tags, list) else [],
        )
        nf.cluster_key   = _cluster_key(fhost, vc, url)
        nf.quality_score = _quality_score(nf)
        nf.finding_id    = _finding_id("nuclei", fhost, vc, ev)
        results.append(nf)
        return results

    return results


def _load_findings_file(path: str) -> list[NormFinding]:
    """Load a single findings JSON file — handles NDJSON and regular JSON."""
    results = []
    raw_text = Path(path).read_text(errors="replace")

    # Try NDJSON first (nuclei-go output)
    if raw_text.strip().startswith("{") and "\n{" in raw_text:
        for line in raw_text.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
                results.extend(_extract_findings(obj, path))
            except json.JSONDecodeError:
                pass
        if results:
            return results

    # Regular JSON
    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as e:
        log.warning(f"[dedup] Cannot parse {path}: {e}")
        return []

    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict):
                results.extend(_extract_findings(item, path))
    elif isinstance(data, dict):
        results.extend(_extract_findings(data, path))

    return results


# ─────────────────────────────────────────────────────────────────────────────
# Core Deduplication
# ─────────────────────────────────────────────────────────────────────────────

def deduplicate(findings: list[NormFinding]) -> list[dict]:
    """
    Cluster findings by (host, vuln_class, normalized_path) and keep the
    highest-quality representative from each cluster.
    Returns a list of dicts (serializable output findings).
    """
    clusters: dict[str, list[NormFinding]] = {}
    for f in findings:
        clusters.setdefault(f.cluster_key, []).append(f)

    output = []
    for key, group in clusters.items():
        # Sort by quality descending; best finding is first
        group.sort(key=lambda x: x.quality_score, reverse=True)
        best = group[0]

        # Record which other tools also found this
        other_tools = sorted({f.tool for f in group[1:]} - {best.tool})
        best.also_found_by = other_tools

        # Build output record
        rec = {
            "finding_id":    best.finding_id,
            "cluster_key":   best.cluster_key,
            "tool":          best.tool,
            "also_found_by": best.also_found_by,
            "host":          best.host,
            "url":           best.url,
            "vuln_class":    best.vuln_class,
            "severity":      best.severity,
            "title":         best.title,
            "evidence":      best.evidence,
            "poc_curl":      best.poc_curl,
            "chain_tags":    best.chain_tags,
            "quality_score": best.quality_score,
            "duplicate_count": len(group) - 1,
            "_raw":          best.raw,
        }
        output.append(rec)

    # Sort output: severity desc, then host asc
    output.sort(key=lambda r: (
        -SEV_RANK.get(r["severity"].lower(), 0),
        r["host"],
    ))
    return output


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="vuln_deduplicator.py",
        description="Cross-tool finding deduplication engine",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Deduplicate all findings in a pipeline run directory
  python3 vuln_deduplicator.py --findings-dir ./bb_target_20260424/ --output dedup.json

  # Deduplicate specific files
  python3 vuln_deduplicator.py api-findings.json ssrf-findings.json --output dedup.json
""",
    )
    parser.add_argument("files", nargs="*",
                        help="Explicit findings JSON files to deduplicate")
    parser.add_argument("--findings-dir", default=None,
                        help="Directory to glob all *findings*.json from")
    parser.add_argument("--output", "-o", default="dedup.json",
                        help="Output path (default: dedup.json)")
    parser.add_argument("--min-severity", default="info",
                        choices=["critical","high","medium","low","info"],
                        help="Minimum severity to include (default: info)")
    parser.add_argument("--verbose", "-v", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(message)s",
    )

    # Collect input files
    input_files: list[str] = list(args.files)
    if args.findings_dir:
        d = Path(args.findings_dir)
        patterns = ["*findings*.json","*-findings.json","nuclei-raw.json",
                    "headers.json","bypass.json","params.json","oauth*.json",
                    "cloud*.json","ssrf*.json","api*.json","git*.json"]
        for pat in patterns:
            input_files.extend(str(p) for p in d.glob(pat))
        # Exclude the dedup output itself and chain outputs
        input_files = [f for f in input_files
                       if "dedup" not in f and "chains" not in f]

    input_files = sorted(set(input_files))

    if not input_files:
        print("[!] No input files found. Use --findings-dir or specify files.")
        sys.exit(1)

    # Load all findings
    all_findings: list[NormFinding] = []
    min_rank = SEV_RANK.get(args.min_severity, 0)
    for path in input_files:
        if not Path(path).exists():
            log.debug(f"[dedup] Not found: {path}")
            continue
        founds = _load_findings_file(path)
        filtered = [f for f in founds if SEV_RANK.get(f.severity.lower(),0) >= min_rank]
        log.info(f"[dedup] {Path(path).name}: {len(founds)} findings → {len(filtered)} after severity filter")
        all_findings.extend(filtered)

    log.info(f"[dedup] Total before dedup: {len(all_findings)}")

    # Deduplicate
    deduped = deduplicate(all_findings)

    removed = len(all_findings) - len(deduped)
    log.info(f"[dedup] After dedup: {len(deduped)} (removed {removed} duplicates)")

    # Build output
    sev_counts = {}
    for f in deduped:
        sev_counts[f["severity"]] = sev_counts.get(f["severity"], 0) + 1

    output = {
        "schema_version":   5,
        "tool":             "vuln_deduplicator",
        "input_files":      input_files,
        "total_before":     len(all_findings),
        "total_after":      len(deduped),
        "duplicates_removed": removed,
        "severity_counts":  sev_counts,
        "findings":         deduped,
    }

    Path(args.output).write_text(json.dumps(output, indent=2))
    print(f"\n[dedup] {len(deduped)} unique findings → {args.output}")
    for sev in ["critical","high","medium","low","info"]:
        n = sev_counts.get(sev, 0)
        if n:
            print(f"  {sev.upper():<10} {n}")


if __name__ == "__main__":
    main()
