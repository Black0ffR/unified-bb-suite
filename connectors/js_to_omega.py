#!/usr/bin/env python3
"""
bb_omega_scan.py  —  Unified BB Framework + Omega Pipeline Integrator
======================================================================
Combines:
  - omega_lite.py  → JS bundle deobfuscation + taint/secret extraction
  - bb_scan.py     → Multi-ruleset static analysis across 11 verticals

Pipeline:
  1. Discover JS bundles in target (dist/, build/, *.min.js, URLs)
  2. Run omega_lite.py on each bundle → stage3/ cleaned JS + findings.json
  3. Run bb_scan.py on the source repo (all rulesets, non-JS code)
  4. Run bb_scan.py on omega stage3/ with JS-relevant rulesets
  5. Inject omega findings (sinks, secrets, JWTs, etc.) as bb_scan format
  6. Merge everything → unified JSON + HTML report

Usage:
  # Clone + scan directly from a GitHub URL
  python3 bb_omega_scan.py --target https://github.com/juice-shop/juice-shop \\
                           --rules ./rules --out ./reports

  # Specific branch or tag
  python3 bb_omega_scan.py --target https://github.com/org/repo --branch main \\
                           --rules ./rules

  # Full scan of an already-cloned repo (finds JS bundles automatically)
  python3 bb_omega_scan.py --target ./repo --rules ./rules --out ./reports

  # Target a single JS bundle (URL or local)
  python3 bb_omega_scan.py --js https://app.target.com/static/js/main.abc.js \\
                           --rules ./rules --out ./reports

  # Skip source scan, JS analysis only
  python3 bb_omega_scan.py --target ./repo --rules ./rules --js-only

  # Point to specific tool paths (Termux layout)
  python3 bb_omega_scan.py \\
    --target     https://github.com/OWASP/NodeGoat \\
    --rules      ~/bb-framework/rules \\
    --bb-scan    ~/bb-framework/tools/bb_scan.py \\
    --termscan   ~/bb-framework/tools/termscan.py \\
    --omega-lite ~/omega-pipeline/omega_lite.py \\
    --omega-bin  ~/tools/js-decoder-omega.js \\
    --out        ~/reports \\
    --severity   WARNING
"""

from __future__ import annotations
import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from collections import defaultdict
from datetime import datetime
from pathlib import Path

# ─────────────────────────────────────────────────────────────
# COLOURS
# ─────────────────────────────────────────────────────────────

USE_COLOR = sys.stderr.isatty() or sys.stdout.isatty()

C = {
    "red":    "\033[91m",  "yellow": "\033[93m",
    "green":  "\033[92m",  "cyan":   "\033[96m",
    "blue":   "\033[94m",  "magenta":"\033[95m",
    "bold":   "\033[1m",   "dim":    "\033[2m",
    "reset":  "\033[0m",
}

def c(key, text):
    return f"{C[key]}{text}{C['reset']}" if USE_COLOR else text

def banner(text):
    bar = "═" * (len(text) + 4)
    print(c("bold", f"\n╔{bar}╗"))
    print(c("bold", f"║  {text}  ║"))
    print(c("bold", f"╚{bar}╝\n"))

def section(text):
    print(c("cyan", f"\n  ┌─ {text}"))

def ok(msg):   print(c("green",   f"  ✔  {msg}"))
def warn(msg): print(c("yellow",  f"  ⚠  {msg}"), file=sys.stderr)
def err(msg):  print(c("red",     f"  ✘  {msg}"), file=sys.stderr)
def info(msg): print(c("dim",     f"     {msg}"))
def step(n, total, msg):
    print(c("magenta", f"\n  [{n}/{total}] ") + c("bold", msg))


# ─────────────────────────────────────────────────────────────
# ─────────────────────────────────────────────────────────────
# GIT CLONE
# ─────────────────────────────────────────────────────────────

GIT_URL_RE = re.compile(
    r'^(https?://|git@|ssh://git@)'
    r'(github\.com|gitlab\.com|bitbucket\.org'
    r'|codeberg\.org|[a-z0-9.-]+\.[a-z]{2,})'
    r'[/:].*',
    re.I,
)

def is_git_url(s: str) -> bool:
    return bool(GIT_URL_RE.match(s.strip()))


def clone_repo(url: str, branch, clone_root) -> "Path | None":
    """
    Shallow-clone a git repo into clone_root/<repo_name>.
    Returns the cloned Path, or None on failure.
    Re-uses an existing clone if the directory is already populated.
    """
    name = re.sub(r'[^a-zA-Z0-9_.-]', '_', url.rstrip('/').split('/')[-1])
    name = name.removesuffix('.git') or 'repo'
    dest = clone_root / name

    if dest.exists() and any(dest.iterdir()):
        ok(f"Re-using existing clone: {dest}")
        return dest

    dest.mkdir(parents=True, exist_ok=True)

    cmd = ["git", "clone", "--depth", "1", "--single-branch"]
    if branch:
        cmd += ["--branch", branch]
    cmd += [url, str(dest)]

    info(f"git clone --depth 1 {url}" + (f"  [branch: {branch}]" if branch else ""))
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=300)
        if proc.returncode != 0:
            err(f"git clone failed:\n{proc.stderr.strip()[:400]}")
            return None
        ok(f"Cloned → {dest}")
        return dest
    except FileNotFoundError:
        err("'git' not found — install it first  (Termux: pkg install git)")
        return None
    except subprocess.TimeoutExpired:
        err("git clone timed out after 300s")
        return None


# JS BUNDLE DISCOVERY
# ─────────────────────────────────────────────────────────────

# Directories that typically contain compiled JS bundles
BUNDLE_DIRS = {
    "dist", "build", "public", "static", "assets",
    "out", ".next", ".nuxt", "_next", "www", "output",
}

# Filename patterns that indicate compiled/minified JS
BUNDLE_PATTERNS = [
    re.compile(r"\.min\.js$"),
    re.compile(r"\.bundle\.js$"),
    re.compile(r"chunk[-.].*\.js$"),
    re.compile(r"main[-.].*\.js$"),
    re.compile(r"vendor[-.].*\.js$"),
    re.compile(r"app[-.].*\.js$"),
    re.compile(r"runtime[-.].*\.js$"),
    re.compile(r"polyfill.*\.js$"),
]

# Rulesets to apply against omega's cleaned JS output
# (subset focused on JS-specific patterns)
JS_RULESET_FRAGMENTS = [
    "crypto", "web3", "cloud", "ecommerce", "social",
    "gaming", "media", "telecom", "bugbounty",
]


def is_bundle(path: Path) -> bool:
    """Heuristic: is this JS file a compiled/minified bundle?"""
    name = path.name.lower()
    if any(pat.search(name) for pat in BUNDLE_PATTERNS):
        return True
    # Check if any parent directory is a known bundle dir
    for part in path.parts:
        if part.lower() in BUNDLE_DIRS:
            return True
    # Large JS files (>100KB) in non-source dirs are likely bundles
    if path.suffix.lower() == ".js" and path.stat().st_size > 100_000:
        parent = path.parent.name.lower()
        if parent not in {"src", "lib", "test", "tests", "spec", "__tests__"}:
            return True
    return False


def discover_js_bundles(target: Path, max_bundles: int = 10,
                         all_js: bool = False) -> list[Path]:
    """Walk a repo and find likely JS bundles.

    all_js=True  — return every .js file (skip is_bundle heuristic).
                   Useful when the target layout doesn't follow a
                   standard dist/build convention.
    """
    found = []
    for p in target.rglob("*.js"):
        if ".git" in p.parts or "node_modules" in p.parts:
            continue
        if p.stat().st_size < 1024:   # skip tiny files
            continue
        if all_js or is_bundle(p):
            found.append(p)
        if len(found) >= max_bundles:
            break
    # Sort largest first (most interesting bundle first)
    found.sort(key=lambda p: p.stat().st_size, reverse=True)
    return found


# ─────────────────────────────────────────────────────────────
# OMEGA RUNNER
# ─────────────────────────────────────────────────────────────

def run_omega_lite(omega_lite: Path, target: str, omega_bin: str | None,
                   debug: bool = False) -> dict | None:
    """
    Run omega_lite.py on a JS target (file path or URL).
    Returns the parsed report.json dict, or None on failure.
    """
    cmd = [sys.executable, str(omega_lite), target]
    if debug:
        cmd.append("--debug")

    env = os.environ.copy()
    if omega_bin:
        env["OMEGA_BIN"] = omega_bin

    info(f"omega_lite → {target}")
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            env=env,
            timeout=300,
        )
    except subprocess.TimeoutExpired:
        warn(f"omega_lite timed out on {target}")
        return None
    except Exception as e:
        warn(f"omega_lite error: {e}")
        return None

    # omega_lite prints its workspace path in the output;
    # find the report.json it created
    workspace_match = re.search(
        r"Output\s*:\s*(/.+?omega_out)", proc.stdout
    )
    if not workspace_match:
        # Fallback: scan ~/omega_workspace for the most recent run
        workspace_root = Path.home() / "omega_workspace"
        if not workspace_root.exists():
            warn("omega_workspace not found — omega may have failed")
            return None
        runs = sorted(workspace_root.iterdir(), reverse=True)
        if not runs:
            return None
        omega_out = runs[0] / "omega_out"
    else:
        omega_out = Path(workspace_match.group(1))

    report_json = omega_out / "report.json"
    if not report_json.exists():
        # Still partially usable — build a minimal report from available files
        warn(f"report.json not found; building partial report from {omega_out}")
        return _build_partial_omega_report(omega_out, target)

    try:
        return json.loads(report_json.read_text(encoding="utf-8"))
    except json.JSONDecodeError as e:
        warn(f"Could not parse omega report.json: {e}")
        return None


def _build_partial_omega_report(omega_out: Path, target: str) -> dict:
    """Build a minimal omega report dict from individual output files."""
    def read_lines(name):
        p = omega_out / name
        return p.read_text(encoding="utf-8").splitlines() if p.exists() else []

    return {
        "target": target,
        "timestamp": datetime.now().strftime("%Y%m%d_%H%M%S"),
        "findings": [],
        "chef_hits": [],
        "fingerprint": {
            "endpoints":       read_lines("endpoints.txt"),
            "secrets":         read_lines("secrets.txt"),
            "jwts":            read_lines("jwts.txt"),
            "eval_sinks":      read_lines("dangerous_sinks.txt"),
            "innerHTML_sinks": [],
            "document_write":  [],
            "dom_xss":         read_lines("dom_xss_signals.txt"),
            "proto_poll":      read_lines("proto_pollution.txt"),
        },
        "decoded_b64": read_lines("decoded_b64.txt"),
    }


def omega_report_to_bb_findings(report: dict, source_label: str) -> list[dict]:
    """
    Convert omega_lite findings + fingerprint signals into the
    termscan/bb_scan result format so they can be merged uniformly.
    """
    sev_map = {"HIGH": "ERROR", "MED": "WARNING", "INFO": "INFO"}
    results = []

    # 1. Direct findings from omega's analysis
    for f in report.get("findings", []):
        omega_sev = f.get("severity", "INFO")
        results.append({
            "check_id": f"omega.{f.get('category','unknown').lower().replace(' ','-')}",
            "path": source_label,
            "start": {"line": 0, "col": 0},
            "end":   {"line": 0, "col": 0},
            "_ruleset": "omega-pipeline",
            "extra": {
                "severity": sev_map.get(omega_sev, "INFO"),
                "message": f"{f.get('category','')}: {f.get('detail','')[:200]}",
                "lines": f.get("evidence", "")[:120],
                "metadata": {
                    "cwe": _cwe_for_category(f.get("category", "")),
                    "source": "omega_lite",
                },
            },
        })

    # 2. Fingerprint-level signals that weren't in findings list
    fp = report.get("fingerprint", {})

    def _inject(sev, category, cwe, items):
        for item in (items or []):
            if not item:
                continue
            results.append({
                "check_id": f"omega.fp.{category.lower().replace(' ','-')}",
                "path": source_label,
                "start": {"line": 0, "col": 0},
                "end":   {"line": 0, "col": 0},
                "_ruleset": "omega-pipeline",
                "extra": {
                    "severity": sev,
                    "message": f"[omega] {category}: {str(item)[:160]}",
                    "lines": str(item)[:120],
                    "metadata": {"cwe": cwe, "source": "omega_fingerprint"},
                },
            })

    _inject("ERROR",   "Eval/Function sink",       ["CWE-95"],  fp.get("eval_sinks", []))
    _inject("ERROR",   "innerHTML/outerHTML sink",  ["CWE-79"],  fp.get("innerHTML_sinks", []))
    _inject("ERROR",   "document.write sink",       ["CWE-79"],  fp.get("document_write", []))
    _inject("ERROR",   "Prototype pollution",       ["CWE-1321"],fp.get("proto_poll", []))
    _inject("ERROR",   "DOM XSS source",            ["CWE-79"],  fp.get("dom_xss", []))
    _inject("WARNING", "Hardcoded secret/token",    ["CWE-798"], fp.get("secrets", []))
    _inject("WARNING", "Hardcoded JWT",             ["CWE-798"], fp.get("jwts", []))
    _inject("WARNING", "Web3 key material",         ["CWE-321"], fp.get("web3", []))
    _inject("INFO",    "Endpoint discovered",       [],          fp.get("endpoints", []))

    # 3. CyberChef hits (obfuscation signals)
    for hit in report.get("chef_hits", []):
        results.append({
            "check_id": f"omega.obfuscation.{hit.get('category','').split()[0].lower()}",
            "path": source_label,
            "start": {"line": 0, "col": 0},
            "end":   {"line": 0, "col": 0},
            "_ruleset": "omega-pipeline",
            "extra": {
                "severity": "WARNING",
                "message": (
                    f"[omega] Obfuscation pattern — {hit.get('category','')}: "
                    f"{str(hit.get('match',''))[:100]}  |  Recipe: {hit.get('url','')}"
                ),
                "lines": str(hit.get("match", ""))[:120],
                "metadata": {"cwe": ["CWE-693"], "source": "omega_chef"},
            },
        })

    return results


def _cwe_for_category(category: str) -> list[str]:
    mapping = {
        "eval":         ["CWE-95"],
        "innerHTML":    ["CWE-79"],
        "document.write":["CWE-79"],
        "dom xss":      ["CWE-79"],
        "prototype":    ["CWE-1321"],
        "secret":       ["CWE-798"],
        "jwt":          ["CWE-798"],
        "web3":         ["CWE-321"],
        "postmessage":  ["CWE-346"],
        "fetch":        ["CWE-918"],
        "css":          ["CWE-79"],
        "src":          ["CWE-601"],
    }
    cat_lower = category.lower()
    for key, cwes in mapping.items():
        if key in cat_lower:
            return cwes
    return []


# ─────────────────────────────────────────────────────────────
# OMEGA WORKSPACE FINDER
# ─────────────────────────────────────────────────────────────

def find_omega_stage3(report: dict) -> Path | None:
    """
    Locate the stage3/ (cleaned JS) directory produced by omega_lite
    so bb_scan can target it.
    """
    workspace_root = Path.home() / "omega_workspace"
    if not workspace_root.exists():
        return None

    ts = report.get("timestamp", "")
    if ts:
        candidate = workspace_root / ts / "stage3"
        if candidate.exists():
            return candidate
        # omega_lite uses TS as folder name but may differ slightly
        for run_dir in sorted(workspace_root.iterdir(), reverse=True):
            stage3 = run_dir / "stage3"
            if stage3.exists() and any(stage3.iterdir()):
                return stage3

    # Fallback: newest run with a populated stage3
    for run_dir in sorted(workspace_root.iterdir(), reverse=True):
        stage3 = run_dir / "stage3"
        if stage3.exists() and any(stage3.glob("*.js")):
            return stage3

    return None


# ─────────────────────────────────────────────────────────────
# BB_SCAN RUNNER
# ─────────────────────────────────────────────────────────────

def run_bb_scan(bb_scan: Path, rules_dir: Path, target: Path,
                termscan: Path | None, severity: str, jobs: int,
                timeout: int, only: list[str] | None,
                tmp_dir: Path) -> dict | None:
    """
    Run bb_scan.py and return its JSON output dict.
    """
    out_json = tmp_dir / f"bbscan_{target.name}_{datetime.now().strftime('%H%M%S%f')}.json"

    cmd = [
        sys.executable, str(bb_scan),
        "--rules",    str(rules_dir),
        "--target",   str(target),
        "--severity", severity,
        "--jobs",     str(jobs),
        "--timeout",  str(timeout),
        "--out",      str(tmp_dir),
        "--no-html",
        "--quiet",
    ]
    if termscan:
        cmd += ["--termscan", str(termscan)]
    if only:
        cmd += ["--only", ",".join(only)]

    info(f"bb_scan → {target.name}" + (f"  [only: {','.join(only)}]" if only else ""))

    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=600)
        # exit 0=clean, 1=findings, 2=error
        if proc.returncode == 2:
            warn(f"bb_scan error on {target.name}: {proc.stderr.strip()[:200]}")
            return None
    except subprocess.TimeoutExpired:
        warn(f"bb_scan timed out on {target.name}")
        return None
    except Exception as e:
        warn(f"bb_scan exception: {e}")
        return None

    # bb_scan writes latest_findings.json to the out dir
    latest = tmp_dir / "latest_findings.json"
    if latest.exists():
        try:
            return json.loads(latest.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            pass

    return None


# ─────────────────────────────────────────────────────────────
# RESULT MERGER
# ─────────────────────────────────────────────────────────────

SEV_RANK = {"ERROR": 3, "WARNING": 2, "INFO": 1}

# ─────────────────────────────────────────────────────────────
# SEVERITY MAPPING DOCUMENTATION
# Maps internal severity levels to standard bug bounty tiers
# and CVSS qualitative ratings.  Included in unified_findings.json
# output for downstream consumers (nuclei-harvest, etc.)
# ─────────────────────────────────────────────────────────────
SEVERITY_MAPPING = {
    "ERROR": {
        "bb_tier": "P1 – P2",
        "cvss_qualitative": "Critical – High",
        "description": "Confirmed exploitable vulnerability (RCE, SQLi, auth bypass, "
                       "credential exposure, SSRF with data exfiltration). Immediate "
                       "remediation required. Typical payout: $500 – $30,000+",
        "nuclei_equivalent": "critical – high",
        "examples": "Hardcoded credentials, eval() sinks, prototype pollution, "
                    "cloud metadata SSRF, exposed databases",
    },
    "WARNING": {
        "bb_tier": "P2 – P3",
        "cvss_qualitative": "High – Medium",
        "description": "Potential vulnerability or security weakness that requires "
                       "manual verification. May lead to information disclosure, "
                       "limited privilege escalation, or business logic abuse. "
                       "Typical payout: $100 – $5,000",
        "nuclei_equivalent": "high – medium",
        "examples": "Suspicious JWT patterns, API key references, obfuscated code, "
                    "DOM XSS sources, open redirects",
    },
    "INFO": {
        "bb_tier": "P4 – P5",
        "cvss_qualitative": "Low – Informational",
        "description": "Informational finding — no direct exploit path but may assist "
                       "in further attack surface enumeration. Includes discovered "
                       "endpoints, technology fingerprints, and configuration details. "
                       "Typical payout: $0 – $200",
        "nuclei_equivalent": "low – info",
        "examples": "Endpoint discovery, technology detection, informational headers, "
                    "decoded base64 strings, non-sensitive configuration",
    },
}



def merge_all(sources: list[tuple[str, list[dict], dict]]) -> dict:
    """
    Merge findings from multiple sources.
    sources: [(source_label, findings_list, stats_dict), ...]
    """
    merged = {
        "results": [],
        "errors": [],
        "stats": {
            "files_scanned": 0,
            "rules_loaded": 0,
            "rules_skipped": 0,
            "matches_found": 0,
            "scan_time_ms": 0,
        },
        "skipped_rules": [],
        "rulesets_run": [],
        "sources": [],
    }

    seen = set()
    for source_label, findings, stats in sources:
        merged["sources"].append(source_label)
        for finding in findings:
            key = (
                finding.get("check_id"),
                finding.get("path"),
                finding.get("start", {}).get("line"),
                finding["extra"].get("message", "")[:80],
            )
            if key in seen:
                continue
            seen.add(key)
            merged["results"].append(finding)

        for k in ("files_scanned", "rules_loaded", "rules_skipped", "scan_time_ms"):
            merged["stats"][k] += stats.get(k, 0)

    merged["stats"]["matches_found"] = len(merged["results"])
    return merged


# ─────────────────────────────────────────────────────────────
# UNIFIED HTML REPORT
# ─────────────────────────────────────────────────────────────



def integrate_subtakeover(scan_json_path: str, source_label: str) -> list[dict]:
    """
    Load subtakeover scan.json and convert findings to the unified
    bb_scan result format so they merge with other findings.
    
    subtakeover scan.json format:
      {
        "domain": "...",
        "findings": [
          {
            "subdomain": "sub.example.com",
            "service": "GitHub Pages",
            "verdict": "VULNERABLE",
            "cname_chain": [...],
            "evidence": "..."
          }
        ]
      }
    """
    scan_path = Path(scan_json_path).expanduser().resolve()
    if not scan_path.is_file():
        warn(f"Subtakeover scan.json not found: {scan_path}")
        return []

    try:
        data = json.loads(scan_path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError) as e:
        warn(f"Could not read subtakeover scan: {e}")
        return []

    results = []
    for fi in data.get("findings", []):
        verdict = fi.get("verdict", "")
        if verdict not in ("VULNERABLE", "POTENTIAL"):
            continue
        sub = fi.get("subdomain", "")
        svc = fi.get("service", "")
        sev = "ERROR" if verdict == "VULNERABLE" else "WARNING"
        results.append({
            "check_id": f"subtakeover.{svc.lower().replace(' ', '-')}",
            "path": source_label,
            "start": {"line": 0, "col": 0},
            "end":   {"line": 0, "col": 0},
            "_ruleset": "subtakeover",
            "extra": {
                "severity": sev,
                "message": (
                    f"[subtakeover] Subdomain takeover: {sub} → {svc} ({verdict}). "
                    f"CNAME chain: {', '.join(fi.get('cname_chain', []))}"
                ),
                "lines": fi.get("evidence", "")[:120],
                "metadata": {
                    "cwe": ["CWE-290"],
                    "source": "subtakeover",
                    "subdomain": sub,
                    "service": svc,
                    "verdict": verdict,
                },
            },
        })

    ok(f"Subtakeover: {len(results)} findings integrated")
    return results


def build_unified_html(merged: dict, target_name: str, run_ts: str,
                       omega_reports: list[dict]) -> str:
    results = merged.get("results", [])
    stats   = merged.get("stats", {})

    by_sev: dict[str, list] = defaultdict(list)
    for r in results:
        sev = r["extra"]["severity"]
        by_sev[sev].append(r)

    err_cnt  = len(by_sev.get("ERROR",   []))
    warn_cnt = len(by_sev.get("WARNING", []))
    info_cnt = len(by_sev.get("INFO",    []))

    if err_cnt > 0:
        badge_bg, badge_label = "#c0392b", "CRITICAL FINDINGS"
    elif warn_cnt > 0:
        badge_bg, badge_label = "#d68910", "WARNINGS FOUND"
    else:
        badge_bg, badge_label = "#27ae60", "CLEAN"

    def sev_colour(sev):
        return {"ERROR": "#c0392b", "WARNING": "#d68910", "INFO": "#2980b9"}.get(sev, "#555")

    def esc(s):
        return (str(s)
                .replace("&","&amp;").replace("<","&lt;")
                .replace(">","&gt;").replace('"',"&quot;"))

    # Build findings rows sorted ERROR → WARNING → INFO → path → line
    sorted_results = sorted(
        results,
        key=lambda r: (
            -SEV_RANK.get(r["extra"]["severity"], 0),
            r.get("path", ""),
            r.get("start", {}).get("line", 0),
        )
    )

    rows = []
    for r in sorted_results:
        sev   = r["extra"]["severity"]
        rule  = esc(r.get("check_id", ""))
        path  = esc(r.get("path", ""))
        line  = r.get("start", {}).get("line", "")
        msg   = esc(r["extra"].get("message", ""))
        code  = esc(r["extra"].get("lines", "").rstrip())
        cwes  = ", ".join(r["extra"].get("metadata", {}).get("cwe", []))
        src   = esc(r.get("_ruleset", ""))
        col   = sev_colour(sev)
        source_tag = (
            '<span style="background:#9b59b6;color:#fff;font-size:0.68rem;'
            'padding:1px 5px;border-radius:3px;margin-left:4px">OMEGA</span>'
            if "omega" in src.lower() else ""
        )
        code_block = f'<pre class="code">{code}</pre>' if code else ""
        rows.append(f"""
      <tr>
        <td><span class="badge" style="background:{col}">{sev}</span></td>
        <td class="rule-id">{rule}{source_tag}</td>
        <td class="filepath">{path}<span class="lineno">{f":{line}" if line else ""}</span></td>
        <td>{msg}{code_block}<span class="cwe">{cwes}</span></td>
        <td class="src">{src}</td>
      </tr>""")

    rows_html = "\n".join(rows) if rows else (
        '<tr><td colspan="5" class="empty">No findings above threshold.</td></tr>'
    )

    # Omega Intelligence Panel
    omega_panels = []
    for report in omega_reports:
        fp = report.get("fingerprint", {})
        target_lbl = esc(report.get("target", "unknown")[:80])

        def _list_items(key, limit=8):
            items = fp.get(key, [])[:limit]
            if not items:
                return "<em style='color:#555'>none</em>"
            return "".join(f'<li><code>{esc(i)}</code></li>' for i in items)

        decoded = report.get("decoded_b64", [])
        decoded_html = (
            "".join(f'<li><code>{esc(d[:120])}</code></li>' for d in decoded[:6])
            if decoded else "<em style='color:#555'>none</em>"
        )

        chef_hits = report.get("chef_hits", [])
        chef_html = ""
        for hit in chef_hits[:8]:
            cat = esc(hit.get("category",""))
            url = esc(hit.get("url",""))
            match = esc(str(hit.get("match",""))[:80])
            chef_html += (
                f'<div class="chef-hit"><strong>{cat}</strong>'
                f'<code>{match}</code>'
                f'<a href="{url}" target="_blank">Open in CyberChef ↗</a></div>'
            )
        if not chef_html:
            chef_html = "<em style='color:#555'>no obfuscation triggers detected</em>"

        omega_panels.append(f"""
    <div class="omega-panel">
      <h3>🔬 Omega Intelligence — <code>{target_lbl}</code></h3>
      <div class="omega-grid">
        <div class="omega-col">
          <h4>Endpoints</h4><ul>{_list_items("endpoints")}</ul>
          <h4>Secrets / Tokens</h4><ul>{_list_items("secrets")}</ul>
          <h4>JWTs</h4><ul>{_list_items("jwts")}</ul>
          <h4>Web3 Signals</h4><ul>{_list_items("web3")}</ul>
        </div>
        <div class="omega-col">
          <h4>DOM Sinks</h4>
          <ul>
            {''.join(f'<li><code>{esc(i)}</code></li>' for i in (fp.get("eval_sinks",[]) + fp.get("innerHTML_sinks",[]) + fp.get("document_write",[]))[:6]) or "<li><em>none</em></li>"}
          </ul>
          <h4>Proto / XSS Sources</h4>
          <ul>
            {''.join(f'<li><code>{esc(i)}</code></li>' for i in (fp.get("proto_poll",[]) + fp.get("dom_xss",[]))[:6]) or "<li><em>none</em></li>"}
          </ul>
          <h4>Decoded b64 Strings</h4><ul>{decoded_html}</ul>
        </div>
      </div>
      <h4>CyberChef Trigger Scan</h4>
      <div class="chef-block">{chef_html}</div>
    </div>""")

    omega_section = "\n".join(omega_panels) if omega_panels else ""

    sources_html = "".join(
        f'<li><code>{esc(s)}</code></li>' for s in merged.get("sources", [])
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>BB+Omega Unified Report — {esc(target_name)}</title>
  <style>
    * {{ box-sizing:border-box; margin:0; padding:0; }}
    body {{ font-family:'Segoe UI',system-ui,sans-serif; background:#0f1117; color:#e0e0e0; }}
    a {{ color:#58a6ff; }}
    header {{ background:#161b22; border-bottom:1px solid #30363d; padding:24px 32px; }}
    header h1 {{ font-size:1.4rem; font-weight:600; color:#f0f6fc; }}
    header p  {{ color:#8b949e; font-size:0.85rem; margin-top:4px; }}
    .status-badge {{ display:inline-block; padding:4px 14px; border-radius:20px;
      font-size:0.78rem; font-weight:700; letter-spacing:.05em;
      background:{badge_bg}; color:#fff; margin-top:10px; }}
    .stats-bar {{ display:flex; gap:24px; padding:16px 32px;
      background:#161b22; border-bottom:1px solid #30363d; flex-wrap:wrap; }}
    .stat {{ text-align:center; }}
    .stat .num {{ font-size:1.6rem; font-weight:700; }}
    .stat .lbl {{ font-size:0.72rem; color:#8b949e; text-transform:uppercase; letter-spacing:.06em; }}
    .num.red {{ color:#f85149; }} .num.yellow {{ color:#e3b341; }}
    .num.blue {{ color:#58a6ff; }} .num.green {{ color:#3fb950; }}
    .num.purple {{ color:#bc8cff; }}
    main {{ padding:24px 32px; }}
    h2 {{ font-size:1rem; color:#8b949e; font-weight:500;
         text-transform:uppercase; letter-spacing:.08em; margin:0 0 12px; }}
    .sources-box {{ background:#161b22; border:1px solid #30363d; border-radius:6px;
      padding:16px 20px; margin-bottom:24px; }}
    .sources-box ul {{ list-style:none; display:flex; flex-wrap:wrap; gap:8px; margin-top:8px; }}
    .sources-box li code {{ background:#0d1117; border:1px solid #30363d;
      padding:2px 8px; border-radius:4px; font-size:0.78rem; }}

    /* ── Omega Intelligence Panel ── */
    .omega-panel {{ background:#12161e; border:1px solid #3d2b6e;
      border-radius:8px; padding:20px 24px; margin-bottom:24px; }}
    .omega-panel h3 {{ font-size:0.95rem; color:#bc8cff; margin-bottom:16px; }}
    .omega-panel h4 {{ font-size:0.75rem; color:#8b949e; text-transform:uppercase;
      letter-spacing:.07em; margin:12px 0 4px; }}
    .omega-grid {{ display:grid; grid-template-columns:1fr 1fr; gap:20px; }}
    .omega-col ul {{ list-style:none; }}
    .omega-col li {{ margin:2px 0; }}
    .omega-col li code {{ font-size:0.75rem; color:#79c0ff;
      background:#0d1117; padding:1px 6px; border-radius:3px;
      display:inline-block; max-width:100%; overflow:hidden; text-overflow:ellipsis; }}
    .chef-block {{ margin-top:8px; }}
    .chef-hit {{ background:#0d1117; border:1px solid #30363d; border-radius:5px;
      padding:8px 12px; margin-bottom:8px; font-size:0.8rem; }}
    .chef-hit strong {{ color:#e3b341; margin-right:8px; }}
    .chef-hit code {{ color:#79c0ff; margin-right:8px; display:block; margin:4px 0; }}
    .chef-hit a {{ font-size:0.75rem; }}

    /* ── Findings Table ── */
    table {{ width:100%; border-collapse:collapse; font-size:0.83rem; }}
    th {{ background:#21262d; color:#8b949e; text-align:left;
         padding:8px 10px; border-bottom:1px solid #30363d;
         font-weight:500; font-size:0.78rem; text-transform:uppercase; letter-spacing:.05em; }}
    td {{ padding:8px 10px; border-bottom:1px solid #21262d; vertical-align:top; }}
    tr:hover td {{ background:#161b22; }}
    .badge {{ display:inline-block; padding:2px 8px; border-radius:4px;
      font-size:0.72rem; font-weight:700; color:#fff; letter-spacing:.05em; white-space:nowrap; }}
    .rule-id {{ font-family:monospace; font-size:0.8rem; color:#79c0ff; white-space:nowrap; }}
    .filepath {{ font-family:monospace; font-size:0.78rem; color:#8b949e;
      max-width:260px; word-break:break-all; }}
    .lineno {{ color:#f0883e; }}
    pre.code {{ background:#0d1117; border:1px solid #30363d; border-radius:4px;
      padding:6px 10px; margin-top:6px; font-size:0.78rem;
      overflow-x:auto; white-space:pre-wrap; word-break:break-all; }}
    .cwe {{ display:inline-block; margin-top:4px; font-size:0.72rem;
      color:#8b949e; font-family:monospace; }}
    .src {{ font-size:0.72rem; color:#8b949e; font-family:monospace; white-space:nowrap; }}
    .empty {{ text-align:center; padding:32px; color:#3fb950; }}
    footer {{ padding:16px 32px; border-top:1px solid #30363d;
      color:#8b949e; font-size:0.78rem; }}
    input#search {{ background:#21262d; border:1px solid #30363d; border-radius:6px;
      color:#e0e0e0; padding:6px 12px; font-size:0.85rem;
      width:280px; margin-bottom:12px; outline:none; }}
    input#search:focus {{ border-color:#58a6ff; }}
    @media (max-width: 700px) {{ .omega-grid {{ grid-template-columns:1fr; }} }}
  </style>
</head>
<body>
<header>
  <h1>🔍 BB + Omega Unified Security Report</h1>
  <p>Target: <code>{esc(target_name)}</code> &nbsp;·&nbsp; Scanned: {run_ts}</p>
  <p style="margin-top:6px;font-size:0.8rem;color:#8b949e">
    Sources: TermScan rulesets + Omega Pipeline JS intelligence
  </p>
  <div class="status-badge">{badge_label}</div>
</header>

<div class="stats-bar">
  <div class="stat"><div class="num red">{err_cnt}</div><div class="lbl">Errors</div></div>
  <div class="stat"><div class="num yellow">{warn_cnt}</div><div class="lbl">Warnings</div></div>
  <div class="stat"><div class="num blue">{info_cnt}</div><div class="lbl">Info</div></div>
  <div class="stat"><div class="num">{stats.get("files_scanned",0)}</div><div class="lbl">Files Scanned</div></div>
  <div class="stat"><div class="num">{stats.get("rules_loaded",0)}</div><div class="lbl">Rules Loaded</div></div>
  <div class="stat"><div class="num purple">{len(omega_reports)}</div><div class="lbl">JS Bundles</div></div>
  <div class="stat"><div class="num">{stats.get("scan_time_ms",0):,}ms</div><div class="lbl">Scan Time</div></div>
</div>

<main>
  <div class="sources-box">
    <h2>Analysis Sources ({len(merged.get("sources",[]))})</h2>
    <ul>{sources_html}</ul>
  </div>

  {omega_section}

  <h2>All Findings ({len(results)} total)</h2>
  <input id="search" type="search" placeholder="Filter findings…" oninput="filterRows(this.value)">
  <table id="findings-table">
    <thead>
      <tr>
        <th>Severity</th><th>Rule ID</th><th>Location</th>
        <th>Message / Code</th><th>Source</th>
      </tr>
    </thead>
    <tbody id="tbody">
{rows_html}
    </tbody>
  </table>
</main>

<footer>
  Generated by <strong>bb_omega_scan.py</strong> &nbsp;·&nbsp;
  TermScan + Omega Pipeline &nbsp;·&nbsp;
  {len(results)} findings &nbsp;·&nbsp; {run_ts}
</footer>

<script>
function filterRows(q) {{
  q = q.toLowerCase();
  document.querySelectorAll('#tbody tr').forEach(function(tr) {{
    tr.style.display = tr.textContent.toLowerCase().includes(q) ? '' : 'none';
  }});
}}
</script>
</body>
</html>"""


# ─────────────────────────────────────────────────────────────
# TOOL AUTODISCOVERY
# ─────────────────────────────────────────────────────────────

def find_tool(name: str, hint: str | None, candidates: list[Path]) -> Path | None:
    if hint:
        p = Path(hint).expanduser()
        if p.is_file():
            return p.resolve()
        warn(f"--{name} path not found: {hint}")
    for p in candidates:
        if p.is_file():
            return p.resolve()
    return None


def auto_discover_tools(args) -> dict:
    """Locate all required tool scripts."""
    script_dir = Path(__file__).parent

    # Common Termux / project layouts
    home = Path.home()
    tools = {}

    tools["bb_scan"] = find_tool("bb-scan", getattr(args, "bb_scan", None), [
        script_dir / "tools" / "bb_scan.py",
        script_dir / "bb_scan.py",
        home / "bb-framework" / "tools" / "bb_scan.py",
        home / "tools" / "bb_scan.py",
    ])

    tools["termscan"] = find_tool("termscan", getattr(args, "termscan", None), [
        script_dir / "tools" / "termscan.py",
        script_dir / "termscan.py",
        home / "bb-framework" / "tools" / "termscan.py",
        home / "tools" / "termscan.py",
    ])

    tools["omega_lite"] = find_tool("omega-lite", getattr(args, "omega_lite", None), [
        script_dir / "omega_lite.py",
        home / "omega-pipeline" / "omega_lite.py",
        home / "tools" / "omega_lite.py",
    ])

    return tools


# ─────────────────────────────────────────────────────────────
# ARGUMENT PARSING
# ─────────────────────────────────────────────────────────────

def parse_args():
    p = argparse.ArgumentParser(
        prog="bb_omega_scan.py",
        description="Unified BB Framework + Omega Pipeline scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 bb_omega_scan.py --target ./repo --rules ./rules
  python3 bb_omega_scan.py --target ./repo --rules ./rules --only crypto,cloud
  python3 bb_omega_scan.py --js https://app.target.com/main.abc123.js --rules ./rules
  python3 bb_omega_scan.py --target ./repo --rules ./rules --no-omega
  python3 bb_omega_scan.py --target ./repo --rules ./rules --js-only
""",
    )
    # Target
    p.add_argument("--target",     default=None,
                   help="Repo/directory to scan for source code + JS bundles")
    p.add_argument("--js",         action="append", default=[],
                   help="Explicit JS bundle (file path or URL). Repeatable.")
    p.add_argument("--branch",     default=None,
                   help="Git branch/tag to check out when --target is a git URL")
    p.add_argument("--clone-dir",  default=None,
                   help="Where to clone repos (default: <out>/clones)")

    # Tool paths
    p.add_argument("--rules",      required=True,  help="BB ruleset directory")
    p.add_argument("--bb-scan",    default=None,   help="Path to bb_scan.py")
    p.add_argument("--termscan",   default=None,   help="Path to termscan.py")
    p.add_argument("--omega-lite", default=None,   help="Path to omega_lite.py")
    p.add_argument("--omega-bin",  default=None,
                   help="Path to js-decoder-omega.js (sets OMEGA_BIN env var)")

    # Scan options
    p.add_argument("--severity",   default="WARNING",
                   choices=["ERROR", "WARNING", "INFO"],
                   help="Minimum severity (default: WARNING)")
    p.add_argument("--only",       default=None,
                   help="Comma-separated ruleset name fragments (e.g. crypto,cloud)")
    p.add_argument("--jobs",       type=int, default=4,
                   help="Parallel workers for TermScan (default: 4)")
    p.add_argument("--timeout",    type=int, default=30,
                   help="Per-file scan timeout in seconds (default: 30)")
    p.add_argument("--max-bundles",type=int, default=5,
                   help="Max JS bundles to process per target (default: 5)")

    # Mode flags
    p.add_argument("--no-omega",   action="store_true",
                   help="Skip omega JS analysis, run only bb_scan")
    p.add_argument("--js-only",    action="store_true",
                   help="Only run JS analysis (no source repo scan)")
    p.add_argument("--all-js",     action="store_true",
                   help="Discover ALL .js files recursively, not just detected bundles")
    p.add_argument("--subtakeover-scan", default=None,
                   help="Path to subtakeover scan.json — integrate subtakeover findings into unified report")
    p.add_argument("--no-html",    action="store_true",
                   help="Skip HTML report generation")
    p.add_argument("--debug",      action="store_true",
                   help="Pass --debug to omega_lite for verbose output")

    # Output
    p.add_argument("--out",        default="./unified_reports",
                   help="Output directory (default: ./unified_reports)")

    return p.parse_args()


# ─────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────

def main():
    args = parse_args()

    banner("BB + OMEGA  ·  Unified Security Scanner")

    # ── Validate inputs ────────────────────────────────────────
    if not args.target and not args.js:
        err("Specify --target <dir> and/or --js <bundle> .")
        sys.exit(1)

    rules_dir = Path(args.rules).expanduser().resolve()
    if not rules_dir.is_dir():
        err(f"Rules directory not found: {rules_dir}")
        sys.exit(1)

    out_dir = Path(args.out).expanduser().resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    # ── Resolve / clone target ────────────────────────────────
    target_dir = None
    cloned = False
    if args.target:
        if is_git_url(args.target):
            section("Git Clone")
            clone_root = (
                Path(args.clone_dir).expanduser().resolve()
                if args.clone_dir
                else out_dir / "clones"
            )
            clone_root.mkdir(parents=True, exist_ok=True)
            target_dir = clone_repo(args.target, args.branch, clone_root)
            if not target_dir:
                sys.exit(1)
            cloned = True
        else:
            target_dir = Path(args.target).expanduser().resolve()
            if not target_dir.exists():
                err(f"Target not found: {target_dir}")
                sys.exit(1)

    only_frags = [f.strip() for f in args.only.split(",")] if args.only else None

    # ── Expand any --js directory arguments recursively ────────
    expanded_js: list[str] = []
    for js_arg in args.js:
        p = Path(js_arg).expanduser()
        if p.is_dir():
            section(f"Expanding JS directory: {p}")
            dir_files = [
                str(f) for f in sorted(p.rglob("*.js"))
                if ".git" not in f.parts
                and "node_modules" not in f.parts
                and f.stat().st_size >= 1024
            ]
            if dir_files:
                ok(f"Found {len(dir_files)} JS file(s) under {p.name}/")
                for f in dir_files:
                    info(f"  {Path(f).relative_to(p)}")
            else:
                warn(f"No JS files found under {p}")
            expanded_js.extend(dir_files)
        else:
            expanded_js.append(js_arg)
    args.js = expanded_js

    # ── Discover tools ─────────────────────────────────────────
    section("Tool Discovery")
    tools = auto_discover_tools(args)

    for name, path in tools.items():
        if path:
            ok(f"{name:12s} → {path}")
        else:
            warn(f"{name:12s} → NOT FOUND")

    if not tools["bb_scan"] and not args.js_only:
        err("bb_scan.py not found. Use --bb-scan PATH.")
        sys.exit(1)
    if not tools["omega_lite"] and not args.no_omega:
        warn("omega_lite.py not found — JS analysis will be skipped.")
        args.no_omega = True

    # ── Discover JS bundles ────────────────────────────────────
    js_targets: list[str] = list(args.js)  # explicit CLI bundles

    if target_dir and not args.no_omega:
        section("JS Bundle Discovery")
        auto_bundles = discover_js_bundles(
            target_dir,
            max_bundles=args.max_bundles,
            all_js=args.all_js,
        )
        if auto_bundles:
            for b in auto_bundles:
                rel = b.relative_to(target_dir)
                info(f"  {rel}  ({b.stat().st_size // 1024}KB)")
                js_targets.append(str(b))
            ok(f"Found {len(auto_bundles)} JS bundle(s)")
        else:
            info("No JS bundles auto-detected in repo")

    # ── Run omega pipeline on JS bundles ──────────────────────
    run_ts  = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ts_safe = datetime.now().strftime("%Y%m%d_%H%M%S")

    omega_reports: list[dict] = []
    omega_findings: list[dict] = []

    if js_targets and not args.no_omega:
        section(f"Omega JS Analysis ({len(js_targets)} bundle(s))")
        total = len(js_targets)
        for i, js_target in enumerate(js_targets, 1):
            step(i, total, f"omega_lite → {Path(js_target).name if not js_target.startswith('http') else js_target[:60]}")
            report = run_omega_lite(
                tools["omega_lite"], js_target, args.omega_bin, args.debug
            )
            if report:
                omega_reports.append(report)
                converted = omega_report_to_bb_findings(
                    report, source_label=js_target
                )
                omega_findings.extend(converted)
                ok(f"  {len(converted)} signals extracted")
            else:
                warn(f"  omega_lite returned no report for {js_target}")

    # ── Run bb_scan on source repo ─────────────────────────────
    all_sources: list[tuple[str, list[dict], dict]] = []

    if omega_findings:
        all_sources.append((
            "omega-pipeline",
            omega_findings,
            {"files_scanned": len(js_targets), "rules_loaded": 0,
             "rules_skipped": 0, "scan_time_ms": 0},
        ))

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)

        if target_dir and not args.js_only and tools["bb_scan"]:
            section("Source Code Analysis (bb_scan)")
            step(1, 1, f"scanning {target_dir.name}")
            result = run_bb_scan(
                tools["bb_scan"], rules_dir, target_dir,
                tools["termscan"], args.severity,
                args.jobs, args.timeout, only_frags, tmp
            )
            if result:
                all_sources.append((
                    f"bb_scan:{target_dir.name}",
                    result.get("results", []),
                    result.get("stats", {}),
                ))
                ok(f"  {len(result.get('results',[]))} findings from source scan")

        # Also scan omega's cleaned JS output (stage3) with relevant rulesets
        if omega_reports and tools["bb_scan"] and not args.no_omega:
            section("TermScan on Omega-Cleaned JS")
            for i, report in enumerate(omega_reports, 1):
                stage3 = find_omega_stage3(report)
                if not stage3:
                    warn(f"  stage3/ not found for bundle {i} — skipping JS ruleset scan")
                    continue

                step(i, len(omega_reports), f"bb_scan on stage3/ ({stage3})")
                result = run_bb_scan(
                    tools["bb_scan"], rules_dir, stage3,
                    tools["termscan"], args.severity,
                    args.jobs, args.timeout,
                    only_frags or JS_RULESET_FRAGMENTS,
                    tmp,
                )
                if result:
                    # Tag findings so report shows they came from omega's cleaned JS
                    for r in result.get("results", []):
                        r["_ruleset"] = f"termscan@omega-stage3"
                        r["path"] = f"[omega-cleaned] {r.get('path','')}"
                    all_sources.append((
                        f"termscan:omega-stage3-{i}",
                        result.get("results", []),
                        result.get("stats", {}),
                    ))
                    ok(f"  {len(result.get('results',[]))} findings from cleaned JS")

    # ── Merge all results ──────────────────────────────────────
    section("Merging Results")
    merged = merge_all(all_sources)
    total_findings = merged["stats"]["matches_found"]

    # Print summary
    by_sev: dict[str, int] = defaultdict(int)
    for r in merged["results"]:
        by_sev[r["extra"]["severity"]] += 1

    print(c("bold", "\n" + "─" * 60))
    print(c("bold", "  UNIFIED SUMMARY"))
    print(c("bold", "─" * 60))
    print(f"  {'Sources':14s}: {len(all_sources)}")
    print(f"  {'JS bundles':14s}: {len(omega_reports)}")
    print(f"  {c('red', 'ERROR   : ' + str(by_sev.get('ERROR',0)).rjust(4))}")
    print(f"  {c('yellow', 'WARNING : ' + str(by_sev.get('WARNING',0)).rjust(4))}")
    print(f"  {c('blue', 'INFO    : ' + str(by_sev.get('INFO',0)).rjust(4))}")
    print(f"  {'TOTAL   :':>16}{total_findings:>4}")
    print(c("bold", "─" * 60 + "\n"))

    # ── Write outputs ──────────────────────────────────────────
    section("Writing Reports")

    # JSON
    json_path = out_dir / f"unified_findings_{ts_safe}.json"
    json_path.write_text(
        json.dumps(merged, indent=2, default=str), encoding="utf-8"
    )
    ok(f"JSON → {json_path}")

    # latest symlink
    latest_json = out_dir / "latest_unified_findings.json"
    shutil.copy2(json_path, latest_json)

    # HTML
    if not args.no_html:
        html_path = out_dir / f"unified_report_{ts_safe}.html"
        html_path.write_text(
            build_unified_html(
                merged,
                target_name=str(target_dir.name if target_dir else args.js[0] if args.js else "scan"),
                run_ts=run_ts,
                omega_reports=omega_reports,
            ),
            encoding="utf-8",
        )
        ok(f"HTML → {html_path}")
        shutil.copy2(html_path, out_dir / "latest_unified_report.html")

    sys.exit(1 if total_findings > 0 else 0)


if __name__ == "__main__":
    main()
