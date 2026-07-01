#!/usr/bin/env python3
"""
bb_scan.py  —  Bug Bounty Auto-Scanner for TermScan
=====================================================
Runs every YAML ruleset in a rules folder against a target repo,
merges results, and writes a colour terminal report + HTML report.

Usage:
  python3 bb_scan.py --rules ./rules --target ./cloned-repo
  python3 bb_scan.py --rules ./rules --target ./repo --severity WARNING
  python3 bb_scan.py --rules ./rules --target ./repo --mode per-file
  python3 bb_scan.py --rules ./rules --target ./repo --only ecommerce,cloud
  python3 bb_scan.py --rules ./rules --target ./repo --jobs 8 --out ./reports

Options:
  --rules   DIR      Folder containing bb-*.yaml rulesets (required)
  --target  DIR      Repository to scan (required)
  --termscan PATH    Path to termscan.py (default: ./termscan.py)
  --mode    MODE     merged (default) | per-file
                       merged   = combine all rules, one fast scan
                       per-file = scan once per ruleset, separate stats
  --only    NAMES    Comma-separated ruleset name fragments to include
                       e.g. --only ecommerce,cloud,crypto
  --severity LEVEL   Minimum severity: ERROR | WARNING | INFO (default WARNING)
  --jobs    N        Parallel workers passed to termscan (default 4)
  --timeout N        Per-file timeout in seconds (default 30)
  --out     DIR      Output directory for reports (default ./scan_reports)
  --no-html          Skip HTML report generation
  --quiet            Suppress per-finding output, show summary only
"""

from __future__ import annotations
import argparse
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections import defaultdict
from datetime import datetime
from pathlib import Path

# ─────────────────────────────────────────────────────────────
# COLOURS
# ─────────────────────────────────────────────────────────────

USE_COLOR = sys.stderr.isatty()

C = {
    "red":     "\033[91m",
    "yellow":  "\033[93m",
    "green":   "\033[92m",
    "cyan":    "\033[96m",
    "blue":    "\033[94m",
    "bold":    "\033[1m",
    "dim":     "\033[2m",
    "reset":   "\033[0m",
}

SEV_COLOR = {"ERROR": C["red"], "WARNING": C["yellow"], "INFO": C["blue"]}
SEV_RANK  = {"ERROR": 3, "WARNING": 2, "INFO": 1}

def c(key, text):
    return f"{C[key]}{text}{C['reset']}" if USE_COLOR else text

def banner(text):
    bar = "═" * (len(text) + 4)
    print(c("bold", f"\n╔{bar}╗"))
    print(c("bold", f"║  {text}  ║"))
    print(c("bold", f"╚{bar}╝\n"))

def section(text):
    print(c("cyan", f"\n  ┌─ {text}"))

def ok(msg):   print(c("green",  f"  ✔  {msg}"))
def warn(msg): print(c("yellow", f"  ⚠  {msg}"), file=sys.stderr)
def err(msg):  print(c("red",    f"  ✘  {msg}"), file=sys.stderr)
def info(msg): print(c("dim",    f"     {msg}"))


# ─────────────────────────────────────────────────────────────
# YAML LOADER (used only for merging rule files)
# ─────────────────────────────────────────────────────────────

try:
    import yaml
    YAML_OK = True
except ImportError:
    YAML_OK = False


def load_yaml_rules(path: Path) -> list:
    """Return list of raw rule dicts from a YAML file."""
    if not YAML_OK:
        err("PyYAML not installed — run: pip install pyyaml")
        sys.exit(1)
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        return data.get("rules", []) if isinstance(data, dict) else []
    except yaml.YAMLError as e:
        warn(f"YAML error in {path.name}: {e}")
        return []


def write_merged_yaml(rule_files: list[Path], dest: Path) -> int:
    """Combine multiple rule files into one temp YAML. Returns rule count."""
    all_rules = []
    for f in rule_files:
        all_rules.extend(load_yaml_rules(f))
    if not all_rules:
        return 0
    doc = {"rules": all_rules}
    dest.write_text(yaml.dump(doc, default_flow_style=False, allow_unicode=True),
                    encoding="utf-8")
    return len(all_rules)


# ─────────────────────────────────────────────────────────────
# RULESET DISCOVERY
# ─────────────────────────────────────────────────────────────

def discover_rulesets(rules_dir: Path, only: list[str]) -> list[Path]:
    """Find all YAML files in rules_dir, optionally filtered by name fragments."""
    candidates = sorted(
        p for p in rules_dir.iterdir()
        if p.suffix.lower() in (".yaml", ".yml") and p.is_file()
    )
    if only:
        candidates = [
            p for p in candidates
            if any(frag.lower() in p.stem.lower() for frag in only)
        ]
    return candidates


# ─────────────────────────────────────────────────────────────
# TERMSCAN RUNNER
# ─────────────────────────────────────────────────────────────

def run_termscan(
    termscan: Path,
    rules_path: Path,
    target: Path,
    severity: str,
    jobs: int,
    timeout: int,
    output_json: Path,
) -> dict | None:
    """
    Invoke termscan.py scan and return parsed JSON output dict.
    Returns None on subprocess failure.
    """
    cmd = [
        sys.executable, str(termscan),
        "scan",
        "--rules",  str(rules_path),
        "--severity", severity,
        "--jobs",   str(jobs),
        "--timeout", str(timeout),
        "--output", str(output_json),
        "--quiet",                  # suppress termscan's own info lines
        str(target),
    ]

    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
        )
        # termscan exits 0 = no matches, 1 = matches found, 2 = error
        if proc.returncode == 2:
            warn(f"termscan error running {rules_path.name}:\n{proc.stderr.strip()}")
            return None

        if output_json.exists():
            return json.loads(output_json.read_text(encoding="utf-8"))
        else:
            warn(f"No output file written for {rules_path.name}")
            return None

    except FileNotFoundError:
        err(f"termscan.py not found at: {termscan}")
        sys.exit(1)
    except json.JSONDecodeError as e:
        warn(f"JSON parse error from {rules_path.name}: {e}")
        return None


# ─────────────────────────────────────────────────────────────
# RESULT MERGING
# ─────────────────────────────────────────────────────────────

def merge_results(results_list: list[tuple[str, dict]]) -> dict:
    """
    Merge multiple termscan output dicts into one combined dict.
    Attaches ruleset_source to each finding for traceability.
    results_list: [(ruleset_name, output_dict), ...]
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
    }

    seen_findings = set()

    for ruleset_name, output in results_list:
        if not output:
            continue

        merged["rulesets_run"].append(ruleset_name)

        for finding in output.get("results", []):
            # Deduplicate across ruleset runs by (rule_id, path, line)
            key = (
                finding.get("check_id"),
                finding.get("path"),
                finding.get("start", {}).get("line"),
            )
            if key in seen_findings:
                continue
            seen_findings.add(key)
            finding["_ruleset"] = ruleset_name
            merged["results"].append(finding)

        merged["errors"].extend(output.get("errors", []))
        merged["skipped_rules"].extend(output.get("skipped_rules", []))

        s = output.get("stats", {})
        # files_scanned: keep max (same repo scanned multiple times)
        merged["stats"]["files_scanned"] = max(
            merged["stats"]["files_scanned"],
            s.get("files_scanned", 0),
        )
        merged["stats"]["rules_loaded"]  += s.get("rules_loaded", 0)
        merged["stats"]["rules_skipped"] += s.get("rules_skipped", 0)
        merged["stats"]["scan_time_ms"]  += s.get("scan_time_ms", 0)

    merged["stats"]["matches_found"] = len(merged["results"])
    return merged


# ─────────────────────────────────────────────────────────────
# TERMINAL REPORT
# ─────────────────────────────────────────────────────────────

def print_findings(merged: dict, quiet: bool, severity_filter: str):
    """Print colour findings to stdout grouped by severity."""
    results = merged.get("results", [])
    if not results:
        print(c("green", "\n  ✔  No findings above threshold.\n"))
        return

    # Sort: ERROR first, then WARNING, then INFO; then by path
    rank = SEV_RANK
    min_rank = rank.get(severity_filter, 1)
    results = [r for r in results
               if rank.get(r["extra"]["severity"], 1) >= min_rank]
    results.sort(key=lambda r: (
        -rank.get(r["extra"]["severity"], 0),
        r.get("path", ""),
        r.get("start", {}).get("line", 0),
    ))

    if not quiet:
        for finding in results:
            sev  = finding["extra"]["severity"]
            col  = SEV_COLOR.get(sev, "")
            rule = finding["check_id"]
            path = finding.get("path", "")
            line = finding.get("start", {}).get("line", "?")
            msg  = finding["extra"]["message"]
            src  = finding.get("_ruleset", "")
            code = finding["extra"].get("lines", "").rstrip()

            print(f"\n{col}{C['bold']}[{sev}]{C['reset']} {c('bold', rule)}")
            print(f"  {c('dim', path)}:{c('bold', str(line))}")
            if src:
                print(f"  {c('dim', f'ruleset: {src}')}")
            print(f"  {msg}")
            if code:
                print(f"\n  {c('dim', str(line) + ' │')} {code}")
            print()

    # ── Summary table ────────────────────────────────────────
    by_sev: dict[str, int] = defaultdict(int)
    by_rule: dict[str, int] = defaultdict(int)
    by_cwe:  dict[str, int] = defaultdict(int)

    for r in results:
        sev  = r["extra"]["severity"]
        rule = r["check_id"]
        cwes = r["extra"].get("metadata", {}).get("cwe", [])
        by_sev[sev] += 1
        by_rule[rule] += 1
        for cwe in cwes:
            by_cwe[cwe] += 1

    stats = merged.get("stats", {})
    print(c("bold", "\n" + "─" * 60))
    print(c("bold", "  SCAN SUMMARY"))
    print(c("bold", "─" * 60))
    print(f"  Files scanned  : {stats.get('files_scanned', 0)}")
    print(f"  Rules loaded   : {stats.get('rules_loaded', 0)}")
    print(f"  Rules skipped  : {stats.get('rules_skipped', 0)}")
    print(f"  Scan time      : {stats.get('scan_time_ms', 0):,}ms")
    print(f"  Rulesets run   : {len(merged.get('rulesets_run', []))}")
    print()
    _e = by_sev.get("ERROR", 0)
    _w = by_sev.get("WARNING", 0)
    _i = by_sev.get("INFO", 0)
    print(f"  {c('red',    'ERROR   : ' + str(_e).rjust(4))}")
    print(f"  {c('yellow', 'WARNING : ' + str(_w).rjust(4))}")
    print(f"  {c('blue',   'INFO    : ' + str(_i).rjust(4))}")
    print(f"  {'TOTAL   : ':>12}{len(results):>4}")

    if by_rule:
        print(c("bold", "\n  TOP RULES TRIGGERED"))
        for rule, cnt in sorted(by_rule.items(), key=lambda x: -x[1])[:10]:
            bar = "█" * min(cnt * 2, 30)
            print(f"  {cnt:>3}  {c('dim', bar)}  {rule}")

    if by_cwe:
        print(c("bold", "\n  TOP CWEs"))
        for cwe, cnt in sorted(by_cwe.items(), key=lambda x: -x[1])[:8]:
            print(f"  {cnt:>3}  {cwe}")

    print(c("bold", "\n" + "─" * 60 + "\n"))


# ─────────────────────────────────────────────────────────────
# HTML REPORT
# ─────────────────────────────────────────────────────────────

def build_html(merged: dict, target: Path, run_ts: str) -> str:
    results = merged.get("results", [])
    stats   = merged.get("stats", {})

    by_sev: dict[str, list] = defaultdict(list)
    for r in results:
        by_sev[r["extra"]["severity"]].append(r)

    err_cnt  = len(by_sev.get("ERROR",   []))
    warn_cnt = len(by_sev.get("WARNING", []))
    info_cnt = len(by_sev.get("INFO",    []))

    # severity badge colour
    if err_cnt > 0:
        badge_bg, badge_label = "#c0392b", "CRITICAL FINDINGS"
    elif warn_cnt > 0:
        badge_bg, badge_label = "#d68910", "WARNINGS FOUND"
    else:
        badge_bg, badge_label = "#27ae60", "CLEAN"

    def sev_colour(sev):
        return {"ERROR": "#c0392b", "WARNING": "#d68910", "INFO": "#2980b9"}.get(sev, "#555")

    def escape(s):
        return (str(s)
                .replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace('"', "&quot;"))

    rows = []
    for sev in ("ERROR", "WARNING", "INFO"):
        for r in by_sev.get(sev, []):
            rule  = escape(r.get("check_id", ""))
            path  = escape(r.get("path", ""))
            line  = r.get("start", {}).get("line", "")
            msg   = escape(r["extra"].get("message", ""))
            code  = escape(r["extra"].get("lines", "").rstrip())
            cwes  = ", ".join(r["extra"].get("metadata", {}).get("cwe", []))
            src   = escape(r.get("_ruleset", ""))
            col   = sev_colour(sev)

            code_block = (
                f'<pre class="code">{code}</pre>' if code else ""
            )
            rows.append(f"""
      <tr>
        <td><span class="badge" style="background:{col}">{sev}</span></td>
        <td class="rule-id">{rule}</td>
        <td class="filepath">{path}<span class="lineno">:{line}</span></td>
        <td>{msg}{code_block}<span class="cwe">{cwes}</span></td>
        <td class="src">{src}</td>
      </tr>""")

    rows_html = "\n".join(rows) if rows else (
        '<tr><td colspan="5" class="empty">No findings above threshold.</td></tr>'
    )

    rulesets_html = "".join(
        f'<li><code>{escape(r)}</code></li>'
        for r in merged.get("rulesets_run", [])
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>TermScan Bug Bounty Report — {escape(target.name)}</title>
  <style>
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    body {{ font-family: 'Segoe UI', system-ui, sans-serif; background: #0f1117; color: #e0e0e0; }}
    a {{ color: #58a6ff; }}
    header {{ background: #161b22; border-bottom: 1px solid #30363d; padding: 24px 32px; }}
    header h1 {{ font-size: 1.4rem; font-weight: 600; color: #f0f6fc; }}
    header p  {{ color: #8b949e; font-size: 0.85rem; margin-top: 4px; }}
    .status-badge {{
      display: inline-block; padding: 4px 14px; border-radius: 20px;
      font-size: 0.78rem; font-weight: 700; letter-spacing: .05em;
      background: {badge_bg}; color: #fff; margin-top: 10px;
    }}
    .stats-bar {{
      display: flex; gap: 24px; padding: 16px 32px;
      background: #161b22; border-bottom: 1px solid #30363d;
      flex-wrap: wrap;
    }}
    .stat {{ text-align: center; }}
    .stat .num {{ font-size: 1.6rem; font-weight: 700; }}
    .stat .lbl {{ font-size: 0.72rem; color: #8b949e; text-transform: uppercase; letter-spacing: .06em; }}
    .num.red    {{ color: #f85149; }}
    .num.yellow {{ color: #e3b341; }}
    .num.blue   {{ color: #58a6ff; }}
    .num.green  {{ color: #3fb950; }}
    main {{ padding: 24px 32px; }}
    h2 {{ font-size: 1rem; color: #8b949e; font-weight: 500;
          text-transform: uppercase; letter-spacing: .08em; margin: 0 0 12px; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 0.83rem; }}
    th {{ background: #21262d; color: #8b949e; text-align: left;
          padding: 8px 10px; border-bottom: 1px solid #30363d;
          font-weight: 500; font-size: 0.78rem; text-transform: uppercase; letter-spacing: .05em; }}
    td {{ padding: 8px 10px; border-bottom: 1px solid #21262d; vertical-align: top; }}
    tr:hover td {{ background: #161b22; }}
    .badge {{ display: inline-block; padding: 2px 8px; border-radius: 4px;
              font-size: 0.72rem; font-weight: 700; color: #fff;
              letter-spacing: .05em; white-space: nowrap; }}
    .rule-id {{ font-family: monospace; font-size: 0.8rem; color: #79c0ff; white-space: nowrap; }}
    .filepath {{ font-family: monospace; font-size: 0.78rem; color: #8b949e; max-width: 280px;
                 word-break: break-all; }}
    .lineno   {{ color: #f0883e; }}
    pre.code  {{ background: #0d1117; border: 1px solid #30363d; border-radius: 4px;
                 padding: 6px 10px; margin-top: 6px; font-size: 0.78rem;
                 overflow-x: auto; white-space: pre-wrap; word-break: break-all; }}
    .cwe      {{ display: inline-block; margin-top: 4px; font-size: 0.72rem;
                 color: #8b949e; font-family: monospace; }}
    .src      {{ font-size: 0.72rem; color: #8b949e; font-family: monospace;
                 white-space: nowrap; }}
    .empty    {{ text-align: center; padding: 32px; color: #3fb950; }}
    .rulesets {{ background: #161b22; border: 1px solid #30363d; border-radius: 6px;
                 padding: 16px 20px; margin-bottom: 24px; }}
    .rulesets ul {{ list-style: none; display: flex; flex-wrap: wrap; gap: 8px; margin-top: 8px; }}
    .rulesets li code {{ background: #0d1117; border: 1px solid #30363d;
                         padding: 2px 8px; border-radius: 4px; font-size: 0.78rem; }}
    footer {{ padding: 16px 32px; border-top: 1px solid #30363d;
              color: #8b949e; font-size: 0.78rem; }}
    input#search {{ background: #21262d; border: 1px solid #30363d; border-radius: 6px;
                    color: #e0e0e0; padding: 6px 12px; font-size: 0.85rem;
                    width: 280px; margin-bottom: 12px; outline: none; }}
    input#search:focus {{ border-color: #58a6ff; }}
  </style>
</head>
<body>
<header>
  <h1>🔍 TermScan Bug Bounty Report</h1>
  <p>Target: <code>{escape(str(target.resolve()))}</code> &nbsp;·&nbsp; Scanned: {run_ts}</p>
  <div class="status-badge">{badge_label}</div>
</header>

<div class="stats-bar">
  <div class="stat"><div class="num red">{err_cnt}</div><div class="lbl">Errors</div></div>
  <div class="stat"><div class="num yellow">{warn_cnt}</div><div class="lbl">Warnings</div></div>
  <div class="stat"><div class="num blue">{info_cnt}</div><div class="lbl">Info</div></div>
  <div class="stat"><div class="num">{stats.get('files_scanned', 0)}</div><div class="lbl">Files Scanned</div></div>
  <div class="stat"><div class="num">{stats.get('rules_loaded', 0)}</div><div class="lbl">Rules Loaded</div></div>
  <div class="stat"><div class="num">{stats.get('scan_time_ms', 0):,}ms</div><div class="lbl">Scan Time</div></div>
</div>

<main>
  <div class="rulesets">
    <h2>Rulesets Applied ({len(merged.get('rulesets_run', []))})</h2>
    <ul>{rulesets_html}</ul>
  </div>

  <h2>Findings ({len(results)} total)</h2>
  <input id="search" type="search" placeholder="Filter findings…" oninput="filterRows(this.value)">
  <table id="findings-table">
    <thead>
      <tr>
        <th>Severity</th>
        <th>Rule ID</th>
        <th>Location</th>
        <th>Message / Code</th>
        <th>Ruleset</th>
      </tr>
    </thead>
    <tbody id="tbody">
{rows_html}
    </tbody>
  </table>
</main>

<footer>
  Generated by <strong>bb_scan.py</strong> + TermScan v1.0 &nbsp;·&nbsp;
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
# PROGRESS INDICATOR
# ─────────────────────────────────────────────────────────────

def progress(current: int, total: int, label: str, width: int = 28):
    filled = int(width * current / total) if total else 0
    bar    = "█" * filled + "░" * (width - filled)
    pct    = int(100 * current / total) if total else 0
    line   = f"\r  [{bar}] {pct:3d}%  {label[:40]:<40}"
    print(c("cyan", line), end="", flush=True)
    if current == total:
        print()


# ─────────────────────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────────────────────

def parse_args():
    p = argparse.ArgumentParser(
        prog="bb_scan.py",
        description="Bug Bounty Auto-Scanner — runs TermScan rulesets against a cloned repo",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 bb_scan.py --rules ./rules --target ./target-repo
  python3 bb_scan.py --rules ./rules --target ./repo --severity ERROR --quiet
  python3 bb_scan.py --rules ./rules --target ./repo --only crypto,cloud --mode per-file
  python3 bb_scan.py --rules ./rules --target ./repo --out ~/reports
""",
    )
    p.add_argument("--rules",     required=True,  help="Directory containing rule YAML files")
    p.add_argument("--target",    required=True,  help="Repo/directory to scan")
    p.add_argument("--termscan",  default=None,   help="Path to termscan.py (auto-detected if omitted)")
    p.add_argument("--mode",      default="merged",
                   choices=["merged", "per-file"],
                   help="merged = one combined scan | per-file = separate scan per ruleset")
    p.add_argument("--only",      default=None,
                   help="Comma-separated name fragments to filter rulesets (e.g. crypto,cloud)")
    p.add_argument("--severity",  default="WARNING",
                   choices=["ERROR", "WARNING", "INFO"],
                   help="Minimum severity to report (default: WARNING)")
    p.add_argument("--jobs",      type=int, default=4,
                   help="Parallel workers passed to termscan (default: 4)")
    p.add_argument("--timeout",   type=int, default=30,
                   help="Per-file scan timeout in seconds (default: 30)")
    p.add_argument("--out",       default="./scan_reports",
                   help="Output directory for report files (default: ./scan_reports)")
    p.add_argument("--no-html",   action="store_true",
                   help="Skip HTML report generation")
    p.add_argument("--quiet",     action="store_true",
                   help="Show summary only, suppress per-finding output")
    return p.parse_args()


def find_termscan(hint: str | None) -> Path:
    """Locate termscan.py: explicit hint → same dir as this script → cwd."""
    candidates = []
    if hint:
        candidates.append(Path(hint))
    candidates.append(Path(__file__).parent / "termscan.py")
    candidates.append(Path.cwd() / "termscan.py")

    for c_path in candidates:
        if c_path.is_file():
            return c_path.resolve()

    err("termscan.py not found. Use --termscan PATH to specify its location.")
    sys.exit(1)


def main():
    args = parse_args()

    banner("BB_SCAN  ·  Bug Bounty Auto-Scanner")

    # ── Resolve paths ──────────────────────────────────────────
    rules_dir  = Path(args.rules).expanduser().resolve()
    target     = Path(args.target).expanduser().resolve()
    termscan   = find_termscan(args.termscan)
    out_dir    = Path(args.out).expanduser().resolve()
    only_frags = [f.strip() for f in args.only.split(",")] if args.only else []

    out_dir.mkdir(parents=True, exist_ok=True)

    # ── Validate inputs ────────────────────────────────────────
    if not rules_dir.is_dir():
        err(f"Rules directory not found: {rules_dir}")
        sys.exit(1)
    if not target.exists():
        err(f"Target not found: {target}")
        sys.exit(1)
    if not termscan.is_file():
        err(f"termscan.py not found: {termscan}")
        sys.exit(1)
    if not YAML_OK:
        err("PyYAML required. Install with: pip install pyyaml")
        sys.exit(1)

    # ── Discover rulesets ──────────────────────────────────────
    section("Configuration")
    rule_files = discover_rulesets(rules_dir, only_frags)
    if not rule_files:
        err(f"No YAML rule files found in {rules_dir}" +
            (f" matching filter: {only_frags}" if only_frags else ""))
        sys.exit(1)

    print(f"  {'termscan':12s}: {termscan}")
    print(f"  {'rules dir':12s}: {rules_dir}")
    print(f"  {'target':12s}: {target}")
    print(f"  {'mode':12s}: {args.mode}")
    print(f"  {'severity':12s}: {args.severity}+")
    print(f"  {'rulesets':12s}: {len(rule_files)}")
    print(f"  {'workers':12s}: {args.jobs}")
    print(f"  {'output':12s}: {out_dir}")
    if only_frags:
        print(f"  {'filter':12s}: {only_frags}")

    for f in rule_files:
        info(f"  {f.name}")

    # ── Run scans ──────────────────────────────────────────────
    section("Scanning")
    run_ts   = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ts_safe  = datetime.now().strftime("%Y%m%d_%H%M%S")
    results_list: list[tuple[str, dict]] = []

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp = Path(tmpdir)

        if args.mode == "merged":
            # Combine everything into one YAML and run once
            merged_rules_path = tmp / "all_rules_merged.yaml"
            total_rules = write_merged_yaml(rule_files, merged_rules_path)
            if total_rules == 0:
                err("All rule files empty or unreadable. Aborting.")
                sys.exit(1)

            print(f"  Combined {total_rules} rules from {len(rule_files)} files")
            progress(0, 1, "Running merged scan…")
            out_json = tmp / "merged_output.json"
            output   = run_termscan(
                termscan, merged_rules_path, target,
                args.severity, args.jobs, args.timeout, out_json
            )
            progress(1, 1, "Done")

            if output:
                # Tag each result with its original ruleset name
                for finding in output.get("results", []):
                    rid = finding.get("check_id", "")
                    # Match rule_id prefix to a file name
                    matched = next(
                        (f.stem for f in rule_files
                         if rid.split("-")[0] in f.stem.lower()
                            or f.stem.lower().replace("bb-", "") in rid),
                        "merged",
                    )
                    finding["_ruleset"] = matched
                output["rulesets_run"] = [f.name for f in rule_files]
                merged_output = output
            else:
                merged_output = {"results": [], "stats": {}, "rulesets_run": []}

        else:
            # per-file mode: one scan per ruleset
            for idx, rule_file in enumerate(rule_files):
                label = rule_file.name
                progress(idx, len(rule_files), label)

                out_json = tmp / f"output_{idx}.json"
                output   = run_termscan(
                    termscan, rule_file, target,
                    args.severity, args.jobs, args.timeout, out_json
                )
                if output:
                    results_list.append((rule_file.stem, output))

                    # Print live per-file mini-summary
                    n = output.get("stats", {}).get("matches_found", 0)
                    if n:
                        print(f"  {c('yellow', f'{n:>3} findings')}  {label}")

            progress(len(rule_files), len(rule_files), "All rulesets complete")
            merged_output = merge_results(results_list)

    # ── Print terminal report ──────────────────────────────────
    section("Findings")
    print_findings(merged_output, args.quiet, args.severity)

    # ── Write JSON results ─────────────────────────────────────
    json_path = out_dir / f"findings_{ts_safe}.json"
    json_path.write_text(
        json.dumps(merged_output, indent=2, default=str),
        encoding="utf-8"
    )
    ok(f"JSON saved → {json_path}")

    # ── Write HTML report ──────────────────────────────────────
    if not args.no_html:
        html_path = out_dir / f"report_{ts_safe}.html"
        html_path.write_text(build_html(merged_output, target, run_ts), encoding="utf-8")
        ok(f"HTML saved → {html_path}")

    # ── Write latest symlink / copy ────────────────────────────
    latest_json = out_dir / "latest_findings.json"
    latest_html = out_dir / "latest_report.html"
    try:
        shutil.copy2(json_path, latest_json)
        if not args.no_html:
            shutil.copy2(html_path, latest_html)
        ok(f"Latest copies → {out_dir}/latest_*")
    except OSError:
        pass  # not critical

    # ── Exit code mirrors termscan convention ──────────────────
    n_findings = merged_output.get("stats", {}).get("matches_found", 0)
    sys.exit(1 if n_findings > 0 else 0)


if __name__ == "__main__":
    main()
