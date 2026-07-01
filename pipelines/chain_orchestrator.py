#!/usr/bin/env python3
"""
chain_orchestrator.py — Unified Pipeline Driver  (v2 — MERGED)
===============================================================
Merges:
  bb_toolkit     → Python DAG, topological sort, typed stage data contracts,
                   asyncio parallel wave execution, tmux/Termux integration,
                   BB_WAF_BYPASS_HEADERS propagation, checkpoint/resume
  bb-workflow-suite → payload_gen vertical integration, secret_rotator
                       post-scan pass, triage_engine priority scoring,
                       chatops notifications, vuln_kb knowledge base updates,
                       Rich progress UI (optional)

Pipeline modes:
  full    — 23 stages: full recon → active → JS → SAST → exploit → nuclei
            → validate secrets → triage → correlate → report → notify
  fast    — 15 stages: core path without deep recon or full SAST
  passive — 12 stages: recon + JS intel + SAST, no active fuzzing
  js_only — 6  stages: JS intelligence + secret validation + report
  monitor — continuous differential re-scan (long-running)

Usage:
  python3 chain_orchestrator.py -d target.com --mode full \\
          --oob server.oastify.com --rules ~/bb-framework/rules/

  python3 chain_orchestrator.py -d target.com --mode fast \\
          --proxies proxies.txt --chatops slack --webhook https://hooks.slack.com/...

  python3 chain_orchestrator.py -d target.com --resume
  python3 chain_orchestrator.py -d target.com --from-stage 5d_apifuzz
  python3 chain_orchestrator.py --list-stages

For authorized penetration testing and bug bounty research only.
"""

import argparse
import asyncio
import json
import logging
import os
import shlex
import shutil
import sys
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

log = logging.getLogger("orchestrator")

# ─────────────────────────────────────────────────────────────────────────────
# Stage definitions
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class Stage:
    id:          str
    tool:        str
    args_tpl:    list[str]
    output_key:  str
    output_path: str
    depends_on:  list[str] = field(default_factory=list)
    parallel:    bool      = False
    required:    bool      = False
    modes:       list[str] = field(default_factory=lambda: ["full","fast","passive","js_only"])
    timeout_s:   int       = 1800
    skip_if_exists: bool   = True


ALL_STAGES: list[Stage] = [

#    # ── Stage 0: Scope ────────────────────────────────────────────────────────
#    Stage("0_scope", "scope_enforcer.py",
#          ["--check","{domain}","--check","{workdir}/scope.json"],
#          "scope_file", "{workdir}/scope.json",
#          required=False, modes=["full","fast","passive","js_only","monitor"],
#          timeout_s=10),

    # ── Stage 1a: deep_recon ──────────────────────────────────────────────────
    Stage("1a_deep_recon", "deep_recon.sh",
          ["-d","{domain}","-o","{workdir}/deep_recon/","--passive-only"],
          "deep_recon_dir", "{workdir}/deep_recon/",
          depends_on=["0_scope"], parallel=True,
          modes=["full","passive"], timeout_s=2400),

    # ── Stage 1b: subtakeover ─────────────────────────────────────────────────
    Stage("1b_subtakeover", "subtakeover10.py",
          ["--domain","{domain}","--output","{workdir}/scan.json"],
          "scan_json", "{workdir}/scan.json",
          depends_on=["0_scope"], parallel=True,
          modes=["full","fast","passive"], timeout_s=2400),

    # ── Stage 1c: recon pipeline ──────────────────────────────────────────────
    Stage("1c_recon_pipeline", "recon_pipeline_v4.py",
          ["-u","https://{domain}","--generate-nuclei",
           "--out","{workdir}/recon_pipeline/"],
          "pipeline_v4_dir", "{workdir}/recon_pipeline/",
          depends_on=["0_scope"], parallel=True,
          modes=["full","passive"], timeout_s=1800),

    # ── Stage 2a: adapter ─────────────────────────────────────────────────────
    Stage("2a_adapter", "deep_recon_adapter.py",
          ["{workdir}/deep_recon/","--output","{workdir}/recon_state.json",
           "--scope","{workdir}/scope.json"],
          "recon_state_json", "{workdir}/recon_state.json",
          depends_on=["1a_deep_recon"], modes=["full","passive"], timeout_s=60),

    # ── Stage 2b: reconharvest ────────────────────────────────────────────────
    Stage("2b_reconharvest", "reconharvest.py",
          ["--scan","{workdir}/scan.json","--domain","{domain}",
           "--output","{workdir}/recon-report-v2"],
          "recon_harvest_json", "{workdir}/recon-report-v2.json",
          depends_on=["1b_subtakeover"],
          modes=["full","fast","passive"], timeout_s=1800),

    # ── Stage 2c: fingerprint ─────────────────────────────────────────────────
    Stage("2c_fingerprint", "recon-scan.sh",
          ["{domain}","--output","{workdir}/fingerprint.json"],
          "fingerprint_json", "{workdir}/fingerprint.json",
          depends_on=["1b_subtakeover"],
          modes=["full","fast"], timeout_s=600),

    # ── Stage 2d: payload_gen (NEW — from bb-workflow-suite) ──────────────────
    Stage("2d_payload_gen", "payload_gen.py",
          ["--tech","{workdir}/fingerprint.json",
           "--output","{workdir}/payloads/",
           "--nuclei"],
          "payloads_dir", "{workdir}/payloads/",
          depends_on=["2c_fingerprint"],
          modes=["full","fast"], timeout_s=120),

    # ── Stage 2e: gitdump ─────────────────────────────────────────────────────
    Stage("2e_gitdump", "gitdump.py",
          ["--subtakeover","{workdir}/scan.json","--domain","{domain}",
           "--output","{workdir}/git"],
          "git_findings_json", "{workdir}/git-findings.json",
          depends_on=["1b_subtakeover"], parallel=True,
          modes=["full","passive"], timeout_s=1800),

    # ── Stage 3a: WAF profile ─────────────────────────────────────────────────
    Stage("3a_waf", "waf_profiler.py",
          ["--domain","{domain}","--output","{workdir}/waf_profile.json"],
          "waf_profile_json", "{workdir}/waf_profile.json",
          depends_on=["2b_reconharvest"],
          modes=["full","fast"], timeout_s=120),

    # ── Stage 3b: jsreaper ────────────────────────────────────────────────────
    Stage("3b_jsreaper", "jsreaper.py",
          ["--scan","{workdir}/recon-report-v2.json","--domain","{domain}",
           "--output","{workdir}/js"],
          "js_findings_json", "{workdir}/js-findings.json",
          depends_on=["2b_reconharvest"],
          modes=["full","fast","passive","js_only"], timeout_s=1800),

    # ── Stage 3c: JS → Omega ──────────────────────────────────────────────────
    Stage("3c_omega", "js_to_omega.py",
          ["{workdir}/js-findings.json","--rules","{rules_dir}",
           "--out","{workdir}/omega_reports/",
           "--fingerprint","{workdir}/fingerprint.json","--max-bundles","8"],
          "omega_dir", "{workdir}/omega_reports/",
          depends_on=["3b_jsreaper"],
          modes=["full","passive","js_only"], timeout_s=2400),

    # ── Stage 3d: SAST ────────────────────────────────────────────────────────
    Stage("3d_sast", "bb_scan.py",
          ["--rules","{rules_dir}","--target","{workdir}/extracted_src/",
           "--only","{vertical}","--out","{workdir}/sast_reports/"],
          "sast_dir", "{workdir}/sast_reports/",
          depends_on=["2e_gitdump","2c_fingerprint"],
          modes=["full","passive"], timeout_s=1200),

    # ── Stage 4a–4g: exploitation (parallel) ─────────────────────────────────
    Stage("4a_headeraudit", "headeraudit.py",
          ["--scan","{workdir}/recon-report-v2.json","--domain","{domain}",
           "--output","{workdir}/headers"],
          "headers_json", "{workdir}/headers.json",
          depends_on=["3a_waf"], parallel=True,
          modes=["full","fast"], timeout_s=1200),

    Stage("4b_cloudexpose", "cloudexpose.py",
          ["--scan","{workdir}/recon-report-v2.json","--domain","{domain}",
           "--output","{workdir}/cloud"],
          "cloud_json", "{workdir}/cloud-findings.json",
          depends_on=["3a_waf"], parallel=True,
          modes=["full","fast"], timeout_s=120),

    Stage("4c_bypass", "4xxbypass.py",
          ["--recon","{workdir}/recon-report-v2.json","--domain","{domain}",
           "--output","{workdir}/bypass"],
          "bypass_json", "{workdir}/bypass.json",
          depends_on=["3a_waf"], parallel=True,
          modes=["full","fast"], timeout_s=1800),

    Stage("4d_apifuzz", "apifuzz.py",
          ["--js","{workdir}/js-findings.json","--domain","{domain}",
           "--output","{workdir}/api"],
          "api_json", "{workdir}/api-findings.json",
          depends_on=["3b_jsreaper","3a_waf"], parallel=True,
          modes=["full","fast"], timeout_s=2400),

    Stage("4e_paramfuzz", "paramfuzz.py",
          ["--js","{workdir}/js-findings.json","--domain","{domain}",
           "--output","{workdir}/params"],
          "params_json", "{workdir}/params.json",
          depends_on=["3b_jsreaper","3a_waf"], parallel=True,
          modes=["full","fast"], timeout_s=2400),

    Stage("4f_ssrfprobe", "ssrfprobe.py",
          ["--js","{workdir}/js-findings.json","--domain","{domain}",
           "--oob-domain","{oob_domain}","--output","{workdir}/ssrf"],
          "ssrf_json", "{workdir}/ssrf-findings.json",
          depends_on=["3b_jsreaper","3a_waf"], parallel=True,
          modes=["full","fast"], timeout_s=2400),

    Stage("4g_oauthprobe", "oauthprobe.py",
          ["--js","{workdir}/js-findings.json","--domain","{domain}",
           "--output","{workdir}/oauth"],
          "oauth_json", "{workdir}/oauth-findings.json",
          depends_on=["3b_jsreaper"], parallel=True,
          modes=["full","fast"], timeout_s=1800),

    # ── Stage 4h–4m: new attack surface (bb_toolkit) ─────────────────────────
    Stage("4h_sqlprobe", "sqlprobe.py",
          ["--js","{workdir}/js-findings.json","--domain","{domain}",
           "--output","{workdir}/sql-findings.json"],
          "sql_json", "{workdir}/sql-findings.json",
          depends_on=["3b_jsreaper","2d_payload_gen"], parallel=True,
          modes=["full","fast"], timeout_s=2400),

    Stage("4i_lfiprobe", "lfiprobe.py",
          ["--js","{workdir}/js-findings.json","--domain","{domain}",
           "--output","{workdir}/lfi-findings.json"],
          "lfi_json", "{workdir}/lfi-findings.json",
          depends_on=["3b_jsreaper","2d_payload_gen"], parallel=True,
          modes=["full","fast"], timeout_s=2400),

    Stage("4j_graphql", "graphql_depth_probe.py",
          ["--js","{workdir}/js-findings.json","--domain","{domain}",
           "--discover","--output","{workdir}/graphql-findings.json"],
          "graphql_json", "{workdir}/graphql-findings.json",
          depends_on=["3b_jsreaper"], parallel=True,
          modes=["full","fast"], timeout_s=1800),

    Stage("4k_jwtforge", "jwt_forge.py",
          ["--js","{workdir}/js-findings.json","--domain","{domain}",
           "--output","{workdir}/jwt-findings.json"],
          "jwt_json", "{workdir}/jwt-findings.json",
          depends_on=["3b_jsreaper"], parallel=True,
          modes=["full","fast"], timeout_s=600),

    Stage("3c_omega", "node",
          ["/data/data/com.termux/files/home/tools/js-decoder-omega.js",
           "{workdir}/js/app.js","--all","--report","--out","{workdir}/omega_out/"],
          "omega_json", "{workdir}/omega_out/report.json",
          depends_on=["3b_jsreaper"], parallel=True,
          modes=["full","fast"], timeout_s=300),

    Stage("4l_prototype", "prototype_polluter.py",
          ["--js","{workdir}/js-findings.json","--domain","{domain}",
           "--output","{workdir}/prototype-pollution-findings.json"],
          "pp_json", "{workdir}/prototype-pollution-findings.json",
          depends_on=["3b_jsreaper"], parallel=True,
          modes=["full"], timeout_s=1800),

    Stage("4m_depconscan", "depconscan.py",
          ["--dir","{workdir}/extracted_src/","--domain","{domain}",
           "--check-registry",
           "--output","{workdir}/depconscan-findings.json"],
          "depconscan_json", "{workdir}/depconscan-findings.json",
          depends_on=["2e_gitdump"], parallel=True,
          modes=["full"], timeout_s=600),

    # ── Stage 5: nuclei-go ────────────────────────────────────────────────────
    Stage("5_nuclei", "nuclei-go",
          ["scan","-l","/tmp/nuclei_targets.txt",
           "-t","{nuclei_templates}/dast/",
           "-s","critical,high,medium",
           "-o","{workdir}/nuclei-raw.json","--stats"],
          "nuclei_json", "{workdir}/nuclei-raw.json",
          depends_on=["4a_headeraudit","4b_cloudexpose","4c_bypass",
                      "4d_apifuzz","4e_paramfuzz","4f_ssrfprobe","4g_oauthprobe"],
          modes=["full","fast"], timeout_s=300),

    # ── Stage 5b: CORS chain exploiter ────────────────────────────────────────
    Stage("5b_cors", "cors_chain_exploiter.py",
          ["--cors","{workdir}/headers.json",
           "--api","{workdir}/api-findings.json",
           "--domain","{domain}",
           "--output","{workdir}/cors-chain-findings.json"],
          "cors_json", "{workdir}/cors-chain-findings.json",
          depends_on=["4a_headeraudit","4d_apifuzz"],
          modes=["full","fast"], timeout_s=600),

    # ── Stage 6: secret validation (NEW — bb-workflow-suite) ─────────────────
    Stage("6_secret_rotator", "secret_rotator.py",
          ["--findings-dir","{workdir}/",
           "--output","{workdir}/validated-secrets.json"],
          "validated_secrets", "{workdir}/validated-secrets.json",
          depends_on=["5_nuclei","3b_jsreaper","3c_omega"],
          modes=["full","fast","js_only"], timeout_s=300),

    # ── Stage 7: dedup ────────────────────────────────────────────────────────
    Stage("7_dedup", "vuln_deduplicator.py",
          ["--findings-dir","{workdir}/","--output","{workdir}/dedup.json"],
          "dedup_json", "{workdir}/dedup.json",
          depends_on=["6_secret_rotator"],
          modes=["full","fast","passive","js_only"], timeout_s=120),

    # ── Stage 7b: triage (NEW — bb-workflow-suite) ────────────────────────────
    Stage("7b_triage", "triage_engine.py",
          ["--findings","{workdir}/dedup.json",
           "--validate","--output","{workdir}/triaged.json"],
          "triaged_json", "{workdir}/triaged.json",
          depends_on=["7_dedup"],
          modes=["full","fast","passive"], timeout_s=300),

    # ── Stage 8: chain correlation ────────────────────────────────────────────
    Stage("8_correlate", "finding_correlator.py",
          ["--findings-dir","{workdir}/triaged.json",
           "--output","{workdir}/chains.json"],
          "chains_json", "{workdir}/chains.json",
          depends_on=["7b_triage"],
          modes=["full","fast","passive","js_only"], timeout_s=60),

    # ── Stage 8b: template fabrication ───────────────────────────────────────
    Stage("8b_templates", "template_fabricator.py",
          ["--findings","{workdir}/triaged.json",
           "--output-dir","{workdir}/fabricated-templates/",
           "--oob-domain","{oob_domain}"],
          "templates_dir", "{workdir}/fabricated-templates/",
          depends_on=["7b_triage"],
          modes=["full","fast"], timeout_s=60),

    # ── Stage 8c: knowledge base update (NEW — bb-workflow-suite) ────────────
    Stage("8c_vuln_kb", "vuln_kb.py",
          ["--import-findings","{workdir}/triaged.json",
           "--domain","{domain}"],
          "kb_updated", "{workdir}/.kb_updated",
          depends_on=["7b_triage"],
          modes=["full","fast"], timeout_s=60),

    # ── Stage 9: final report ─────────────────────────────────────────────────
    Stage("9_report", "nuclei-harvest.py",
          ["--domain","{domain}","--findings-dir","{workdir}/",
           "--nuclei-output","{workdir}/nuclei-raw.json",
           "--output","{workdir}/final"],
          "report_dir", "{workdir}/final.json",
          depends_on=["8_correlate"],
          modes=["full","fast","passive","js_only"], timeout_s=120),

    # ── Stage 9b: platform report (NEW — bb-workflow-suite) ──────────────────
    Stage("9b_platform_report", "report_templater.py",
          ["--findings","{workdir}/triaged.json",
           "--chains","{workdir}/chains.json",
           "--platform","generic",
           "--output-dir","{workdir}/reports/"],
          "platform_reports", "{workdir}/reports/",
          depends_on=["8_correlate"],
          modes=["full","fast"], timeout_s=60),

    # ── Stage 9c: ChatOps notify (NEW — bb-workflow-suite) ────────────────────
    Stage("9c_chatops", "chatops_bot.py",
          ["--findings","{workdir}/triaged.json",
           "--chains","{workdir}/chains.json",
           "--platform","{chatops}",
           "--webhook","{webhook}",
           "--domain","{domain}"],
          "chatops_done", "{workdir}/.chatops_sent",
          depends_on=["9b_platform_report"],
          modes=["full","fast"], timeout_s=30),
]

STAGE_MAP = {s.id: s for s in ALL_STAGES}

MODE_STAGES = {
    "full":    [s.id for s in ALL_STAGES],
    "fast":    ["0_scope","1b_subtakeover","2b_reconharvest","2c_fingerprint",
                "2d_payload_gen","3a_waf","3b_jsreaper","4a_headeraudit",
                "4b_cloudexpose","4c_bypass","4d_apifuzz","4e_paramfuzz",
                "4f_ssrfprobe","4g_oauthprobe","4h_sqlprobe","4i_lfiprobe",
                "4j_graphql","4k_jwtforge","5_nuclei","5b_cors",
                "6_secret_rotator","7_dedup","7b_triage","8_correlate",
                "9_report","9b_platform_report","9c_chatops"],
    "passive": ["0_scope","1a_deep_recon","1b_subtakeover","1c_recon_pipeline",
                "2a_adapter","2b_reconharvest","2e_gitdump","3b_jsreaper",
                "3c_omega","3d_sast","7_dedup","7b_triage","8_correlate","9_report"],
    "js_only": ["3b_jsreaper","3c_omega","6_secret_rotator","7_dedup",
                "7b_triage","8_correlate","9_report"],
}


# ─────────────────────────────────────────────────────────────────────────────
# Pipeline state
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class PipelineState:
    domain:           str
    workdir:          str
    run_id:           str
    mode:             str
    vertical:         str = ""
    oob_domain:       str = ""
    rules_dir:        str = ""
    nuclei_templates: str = ""
    platform:         str = "hackerone"
    chatops:          str = ""
    webhook:          str = ""
    proxies_file:     str = ""
    completed:  list[str] = field(default_factory=list)
    failed:     list[str] = field(default_factory=list)
    outputs:          dict = field(default_factory=dict)
    waf_vendor:       str = ""
    waf_bypass_headers: dict = field(default_factory=dict)
    waf_delay_ms:     int = 0
    started_at:       str = ""
    updated_at:       str = ""
    force:            bool = False

    def save(self, path: Path) -> None:
        self.updated_at = _now()
        path.write_text(json.dumps(asdict(self), indent=2))

    @classmethod
    def load(cls, path: Path) -> "PipelineState":
        data = json.loads(path.read_text())
        return cls(**{k: v for k, v in data.items() if k in cls.__dataclass_fields__})


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _state_path(workdir: str) -> Path:
    return Path(workdir) / ".orchestrator_state.json"


# ─────────────────────────────────────────────────────────────────────────────
# Template expansion
# ─────────────────────────────────────────────────────────────────────────────

def _expand(tpl: str, s: PipelineState) -> str:
    import os
    abs_workdir = os.path.abspath(s.workdir)
    return tpl.format(
        domain=s.domain, workdir=abs_workdir, mode=s.mode,
        vertical=s.vertical or "universal",
        oob_domain=s.oob_domain or "oast.pro",
        rules_dir=s.rules_dir,
        nuclei_templates=s.nuclei_templates,
        platform=s.platform,
        chatops=s.chatops,
        webhook=s.webhook,
    )


def _expand_args(tpl: list[str], s: PipelineState) -> list[str]:
    return [_expand(a, s) for a in tpl]


# ─────────────────────────────────────────────────────────────────────────────
# WAF + vertical loading
# ─────────────────────────────────────────────────────────────────────────────

def _load_waf_profile(state: PipelineState) -> None:
    p = Path(state.workdir) / "waf_profile.json"
    if not p.exists():
        return
    try:
        waf = json.loads(p.read_text())
        state.waf_vendor          = waf.get("vendor","")
        state.waf_bypass_headers  = waf.get("bypass_headers",{})
        state.waf_delay_ms        = waf.get("recommended_delay_ms",0)
        if state.waf_bypass_headers:
            os.environ["BB_WAF_BYPASS_HEADERS"] = json.dumps(state.waf_bypass_headers)
        if state.waf_delay_ms:
            os.environ["BB_RATE_DELAY_MS"] = str(state.waf_delay_ms)
        log.info(f"[waf] vendor={state.waf_vendor}, delay={state.waf_delay_ms}ms")
    except Exception as e:
        log.warning(f"[waf] Could not load profile: {e}")


def _load_vertical(state: PipelineState) -> None:
    if state.vertical:
        return
    fp = Path(state.workdir) / "fingerprint.json"
    if not fp.exists():
        return
    try:
        from fingerprint_to_vertical import detect_verticals  # type: ignore
        verticals = detect_verticals(json.loads(fp.read_text()))
        if verticals:
            state.vertical = ",".join(verticals[:3])
            log.info(f"[vertical] Auto-detected: {state.vertical}")
    except ImportError:
        pass


# ─────────────────────────────────────────────────────────────────────────────
# Topological sort → execution waves
# ─────────────────────────────────────────────────────────────────────────────

def _topo_waves(stage_ids: list[str]) -> list[list[str]]:
    id_set    = set(stage_ids)
    in_degree = {sid: 0 for sid in stage_ids}
    adj: dict[str, list[str]] = {sid: [] for sid in stage_ids}

    for sid in stage_ids:
        s = STAGE_MAP.get(sid)
        if not s:
            continue
        for dep in s.depends_on:
            if dep in id_set:
                in_degree[sid] += 1
                adj[dep].append(sid)

    waves, ready = [], [sid for sid in stage_ids if in_degree[sid] == 0]
    while ready:
        waves.append(sorted(ready))
        nxt = []
        for sid in ready:
            for child in adj.get(sid,[]):
                in_degree[child] -= 1
                if in_degree[child] == 0:
                    nxt.append(child)
        ready = nxt
    return waves


# ─────────────────────────────────────────────────────────────────────────────
# Tool resolution + command building
# ─────────────────────────────────────────────────────────────────────────────

def _find_tool(name: str, tools_dir: Optional[str]) -> Optional[str]:
    search = []
    if tools_dir:
        search += [
            str(Path(tools_dir)/name),
            str(Path(tools_dir)/"scripts"/name),
            str(Path(tools_dir)/"core"/name),
            str(Path(tools_dir)/"attack_surface"/name),
            str(Path(tools_dir)/"finding_pipeline"/name),
            str(Path(tools_dir)/"reporting"/name),
            str(Path(tools_dir)/"monitoring"/name),
            str(Path(tools_dir)/"connectors"/name),
        ]
    search += ["./" + name, shutil.which(name) or ""]
    for c in search:
        if c and Path(c).exists():
            return str(Path(c).resolve())
    return None


def _build_cmd(stage: Stage, state: PipelineState, tools_dir: Optional[str]) -> list[str]:
    path = _find_tool(stage.tool, tools_dir)
    if not path:
        raise FileNotFoundError(f"Tool not found: {stage.tool!r}")
    args = _expand_args(stage.args_tpl, state)
    if path.endswith(".py"):
        return [sys.executable, path] + args
    if path.endswith(".sh"):
        return ["bash", path] + args
    return [path] + args


# ─────────────────────────────────────────────────────────────────────────────
# Single stage runner
# ─────────────────────────────────────────────────────────────────────────────

def _is_termux() -> bool:
    return ("com.termux" in os.environ.get("PREFIX","")
            or os.path.exists("/data/data/com.termux"))


@dataclass
class StageResult:
    stage_id:    str
    success:     bool
    returncode:  Optional[int]
    elapsed_s:   float
    error:       str = ""
    output_path: str = ""


async def _run_stage(
    stage:     Stage,
    state:     PipelineState,
    tools_dir: Optional[str],
    tmux:      bool,
    dry_run:   bool,
    force:      bool = False,
) -> StageResult:
    t0       = time.perf_counter()
    out_path = Path(_expand(stage.output_path, state))

    # Create env at the VERY TOP (fixes UnboundLocalError)
    env = os.environ.copy()
    env.update({
        "BB_SCOPE_FILE":         str(Path(state.workdir)/"scope.json"),
        "BB_WAF_BYPASS_HEADERS": json.dumps(state.waf_bypass_headers),
        "BB_RATE_DELAY_MS":      str(state.waf_delay_ms),
    })
    Path(state.workdir).mkdir(parents=True, exist_ok=True)

    if stage.skip_if_exists and out_path.exists() and not force:
        # Validate output file has content (not empty/malformed)
        try:
            if out_path.stat().st_size > 0:
                log.info(f"[{stage.id}] Skipping — output exists")
                return StageResult(stage.id, True, 0, 0.0, output_path=str(out_path))
            else:
                log.info(f"[{stage.id}] Re-running — output file is empty")
        except Exception:
            log.info(f"[{stage.id}] Re-running — could not validate output")

    # For js-findings.json dependent tools, create fallback if missing
    if "js-findings.json" in str(out_path) or "js/" in str(out_path):
        # Check if this is a tool that depends on js-findings.json
        if stage.id.startswith("4") and stage.id not in ["4a_headeraudit", "4b_cloudexpose", "4c_bypass"]:
            js_path = Path(_expand("{workdir}/js-findings.json", state))
            if not js_path.exists() or js_path.stat().st_size == 0:
                log.warning(f"[{stage.id}] js-findings.json missing/empty, creating fallback")
                js_path.write_text('[]')
                # Also create output directory if needed
                out_path.parent.mkdir(parents=True, exist_ok=True)

    try:
        cmd = _build_cmd(stage, state, tools_dir)
    except FileNotFoundError as e:
        log.warning(f"[{stage.id}] {e}")
        return StageResult(stage.id, False, None, 0.0, error=str(e))

    if dry_run:
        print(f"  [DRY] {' '.join(cmd)}")
        return StageResult(stage.id, True, 0, 0.0)

    # Debug: print the actual command
    print(f"  [DEBUG] Executing: {' '.join(cmd)}")

    try:
        if tmux and _is_termux():
            log_f  = str(Path(state.workdir)/f".log_{stage.id}.txt")
            tmux_c = ["tmux","new-window","-n",f"bb-{stage.id}",
                      f"{' '.join(shlex.quote(c) for c in cmd)} 2>&1 | tee {log_f}"]
            import subprocess
            subprocess.Popen(tmux_c, env=env)
            deadline = time.time() + stage.timeout_s
            while time.time() < deadline:
                await asyncio.sleep(10)
                if out_path.exists():
                    break
            success = out_path.exists()
            rc      = 0 if success else 1
        else:
            proc = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                env=env, cwd=state.workdir,
            )
            try:
                stdout, stderr = await asyncio.wait_for(
                    proc.communicate(), timeout=stage.timeout_s
                )
            except asyncio.TimeoutError:
                proc.kill()
                return StageResult(stage.id, False, None,
                               round(time.perf_counter()-t0,2),
                               error=f"Timeout after {stage.timeout_s}s")
            rc      = proc.returncode
            success = rc == 0
            if not success:
                out = (stdout or b"").decode(errors="replace")[-400:]
                err = (stderr or b"").decode(errors="replace")[-400:]
                combined = out + err
                # Treat "No ... found" or "0 ..." as graceful (no data = nothing to do)
                graceful_patterns = ["No ", "0 JWT", "0 endpoints", "0 hosts", "0 findings", "!"]
                if any(p in combined for p in graceful_patterns):
                    log.info(f"[{stage.id}] No data found (graceful)")
                    success = True
                    rc = 0
                else:
                    log.warning(f"[{stage.id}] Exit {rc}: {err}")

        return StageResult(
            stage.id, success, rc,
            round(time.perf_counter()-t0, 2),
            output_path=str(out_path) if out_path.exists() else "",
        )
    except Exception as e:
        return StageResult(stage.id, False, None,
                           round(time.perf_counter()-t0,2), error=str(e))


# ─────────────────────────────────────────────────────────────────────────────
# Main pipeline executor
# ─────────────────────────────────────────────────────────────────────────────


# ─────────────────────────────────────────────────────────────────────
# Nuclei targets file helper
# ─────────────────────────────────────────────────────────────────────

def _ensure_nuclei_targets(workdir: str) -> str:
    """
    Create a URL list file for nuclei-go from recon-report-v2.json.
    Returns path to the targets file.
    """
    work_path = Path(workdir)
    # Use /tmp/ to avoid paths with colons (nuclei-go Termux bug)
    targets_file = Path("/tmp/nuclei_targets.txt")
    
    # Always update the file (never return early)
    recon_file = work_path / "recon-report-v2.json"
    urls = []
    
    if recon_file.exists():
        try:
            with open(recon_file) as f:
                data = json.load(f)
            if isinstance(data, dict) and "host_reports" in data:
                for hr in data["host_reports"]:
                    url = hr.get("url", "")
                    if url and url not in urls:
                        urls.append(url)
        except Exception as e:
            log.warning(f"[orch] Could not read recon file: {e}")
    
    if not urls:
        # Fallback: extract domain from workdir name
        dir_name = work_path.name
        if dir_name.startswith("bb_"):
            domain = dir_name[3:].replace("_current", "").replace("_", ".", 1)
            urls = [f"https://{domain}"]
    
    targets_file.write_text("\n".join(urls) + "\n")
    log.info(f"[orch] Created nuclei targets file: {len(urls)} URLs")
    return str(targets_file)

async def run_pipeline(
    domain: str, mode: str, workdir: str, tools_dir: Optional[str],
    oob_domain: str, rules_dir: str, vertical: str, nuclei_tpl: str,
    platform: str, chatops: str, webhook: str, proxies_file: str,
    resume: bool, from_stage: Optional[str],
    dry_run: bool, tmux: bool,
    single_target: bool = False, force: bool = False,
) -> None:
    run_id     = datetime.now().strftime("%Y%m%d_%H%M%S")
    state_path = _state_path(workdir)

    if resume and state_path.exists():
        state = PipelineState.load(state_path)
        state.force = force  # Update with current command-line flag
        log.info(f"[orch] Resuming {state.run_id} ({len(state.completed)} done)")
        if state.waf_bypass_headers:
            os.environ["BB_WAF_BYPASS_HEADERS"] = json.dumps(state.waf_bypass_headers)
    else:
        state = PipelineState(
            domain=domain, workdir=workdir, run_id=run_id, mode=mode,
            vertical=vertical, oob_domain=oob_domain, rules_dir=rules_dir,
            nuclei_templates=nuclei_tpl, platform=platform,
            chatops=chatops, webhook=webhook, proxies_file=proxies_file,
            started_at=_now(), force=force,
        )

    Path(workdir).mkdir(parents=True, exist_ok=True)
    os.environ["BB_SCOPE_FILE"] = str(Path(workdir)/"scope.json")

    # Create latest symlink for easy resume (do this early)
    if single_target:
        latest_link = Path(workdir).parent / "latest"
        if latest_link.exists():
            if latest_link.is_symlink():
                latest_link.unlink()
        try:
            latest_link.symlink_to(Path(workdir).resolve())
            log.info(f"[orch] Updated latest/ symlink -> {workdir}")
        except Exception as e:
            log.warning(f"[orch] Could not create latest symlink: {e}")

    # Load proxies into rate_budget_manager if supplied
    if proxies_file and Path(proxies_file).exists():
        try:
            from rate_budget_manager import RateBudget
            budget = RateBudget(domain)
            n = budget.add_proxies(Path(proxies_file).read_text().splitlines())
            log.info(f"[orch] Loaded {n} proxies from {proxies_file}")
        except Exception as e:
            log.warning(f"[orch] Proxy load failed: {e}")

    selected = list(MODE_STAGES.get(mode, MODE_STAGES["full"]))

        # Single-target handling: skip subdomain enumeration stages
    if single_target:
        # Filter out ALL Stage 1 and Stage 2 tools for single targets
        # Use minimal recon file instead
        selected = [s for s in selected
                    if not s.startswith("1") and not s.startswith("2")]
        log.info(f"[orch] Single-target mode: skipped Stage 1-2 (using minimal recon)")

        # Create minimal recon-report-v2.json
        recon_path = Path(workdir) / "recon-report-v2.json"
        if not recon_path.exists():
            port = 443
            if ":" in domain:
                try:
                    port = int(domain.split(":")[-1])
                except ValueError:
                    pass
            scheme = "https" if port == 443 or port == 4280 else "http"
            minimal_recon = {
                "host_reports": [
                    {
                        "host": f"{domain}",
                        "ip": f"{domain.split(':')[0]}",
                        "port": port,
                        "scheme": scheme,
                        "url": f"{scheme}://{domain}",
                        "status": 200,
                        "title": "Target",
                        "tech": [],
                        "open_ports": [port]
                    }
                ],
                "cloud": {},
                "vhosts": [],
                "ports": {domain: [80, 443, port]}
            }
            recon_path.write_text(json.dumps(minimal_recon, indent=2))
            log.info(f"[orch] Created minimal recon for single target: {domain}")

        # Create minimal scan.json for reconharvest
        scan_path = Path(workdir) / "scan.json"
        if not scan_path.exists():
            minimal_scan = {
                "domain": domain.split(':')[0],
                "hosts": [domain],
                "ips": []
            }
            scan_path.write_text(json.dumps(minimal_scan, indent=2))
            log.info(f"[orch] Created minimal scan.json for single target")

        # Create empty js-findings.json (dict format) to prevent cascade failures
        js_path = Path(workdir) / "js-findings.json"
        if not js_path.exists():
            empty_js = {
                "endpoints": [],
                "secrets": [],
                "tech": [],
                "sinks": [],
                "js_files": []
            }
            js_path.write_text(json.dumps(empty_js, indent=2))
            log.info(f"[orch] Created empty js-findings.json (dict format) for single target")

    if from_stage:
        try:
            idx = selected.index(from_stage)
            selected = selected[idx:]
        except ValueError:
            log.error(f"[orch] Unknown stage: {from_stage!r}")
            sys.exit(1)

    waves = _topo_waves(selected)
    total_elapsed = 0.0
    abort = False

    print(f"\n{'═'*64}")
    print(f"  Unified BB Pipeline  —  {domain}")
    print(f"  Mode: {mode.upper()}   Stages: {len(selected)}   Waves: {len(waves)}")
    print(f"  Workdir: {workdir}")
    if dry_run:
        print(f"  ⚠  DRY RUN")
    print(f"{'═'*64}\n")

    # Ensure nuclei targets file exists
    _ensure_nuclei_targets(workdir)

    for wave_num, wave in enumerate(waves, 1):
        to_run = [sid for sid in wave
                  if sid not in state.completed]
        if not to_run:
            continue

        # Inject WAF bypass before fuzzing stages
        if any(sid.startswith("4") for sid in to_run):
            _load_waf_profile(state)
            _load_vertical(state)

        print(f"Wave {wave_num}/{len(waves)}: {', '.join(to_run)}")

        par = [STAGE_MAP[s] for s in to_run if STAGE_MAP.get(s) and STAGE_MAP[s].parallel]
        seq = [STAGE_MAP[s] for s in to_run if STAGE_MAP.get(s) and not STAGE_MAP[s].parallel]

        results: list[StageResult] = []
        for stage in seq:
            results.append(await _run_stage(stage, state, tools_dir, tmux, dry_run, state.force))
        if par:
            results.extend(await asyncio.gather(*[
                _run_stage(s, state, tools_dir, tmux, dry_run, state.force) for s in par
            ]))

        for r in results:
            s = STAGE_MAP.get(r.stage_id)
            total_elapsed += r.elapsed_s
            if r.success:
                state.completed.append(r.stage_id)
                if r.output_path:
                    state.outputs[r.stage_id] = r.output_path
                print(f"  ✅ {r.stage_id} ({r.elapsed_s:.0f}s)")
            else:
                state.failed.append(r.stage_id)
                print(f"  ❌ {r.stage_id} — {r.error or f'exit {r.returncode}'} ({r.elapsed_s:.0f}s)")
                if s and s.required:
                    abort = True
            state.save(state_path)

        if abort:
            break

    print(f"\n{'═'*64}")
    print(f"  Done — {domain}")
    print(f"  Completed: {len(state.completed)}/{len(selected)}   "
          f"Failed: {len(state.failed)}   "
          f"Elapsed: {total_elapsed/60:.1f}m")
    if state.failed:
        print(f"  Failed: {', '.join(state.failed)}")
        print(f"  Resume: python3 chain_orchestrator.py -d {domain} --resume")
    final = Path(workdir) / "final.json"
    if final.exists():
        print(f"  Report: {final}")
    print(f"{'═'*64}\n")

    # ── Accumulated Findings Summary ────────────────────────────────
    _print_findings_summary(workdir)


def _print_findings_summary(workdir: str) -> None:
    """Print a unified summary of all findings across all tools."""
    import json
    wd = Path(workdir)
    SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

    print(f"\n{'═'*64}")
    print(f"  ACCUMULATED FINDINGS SUMMARY")
    print(f"{'═'*64}")

    # Collect findings from all sources
    all_findings: list[dict] = []
    sev_counts: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}

    # 1. Final report (highest priority)
    final = wd / "final.json"
    if final.exists():
        try:
            data = json.loads(final.read_text())
            findings = data.get("findings", [])
            for f in findings:
                sev = f.get("severity", "INFO").upper()
                sev_counts[sev] = sev_counts.get(sev, 0) + 1
                all_findings.append({
                    "tool": "final",
                    "severity": sev,
                    "title": f.get("title", "Unknown"),
                    "host": f.get("host", ""),
                })
        except Exception:
            pass

    # 2. Deduped findings
    dedup = wd / "dedup.json"
    if dedup.exists():
        try:
            data = json.loads(dedup.read_text())
            findings = data.get("findings", [])
            for f in findings:
                sev = f.get("severity", "INFO").upper()
                if not any(x for x in all_findings if x["title"] == f.get("title") and x["host"] == f.get("host")):
                    sev_counts[sev] = sev_counts.get(sev, 0) + 1
                    all_findings.append({
                        "tool": f.get("tool", "unknown"),
                        "severity": sev,
                        "title": f.get("title", "Unknown"),
                        "host": f.get("host", ""),
                    })
        except Exception:
            pass

    # 3. Nuclei raw findings
    nuclei = wd / "nuclei-raw.json"
    if nuclei.exists():
        try:
            for line in nuclei.read_text().splitlines():
                if not line.strip():
                    continue
                r = json.loads(line)
                sev = r.get("severity", "info").upper()
                if sev == "INFORMATIONAL":
                    sev = "INFO"
                title = r.get("name", r.get("template-id", "Unknown"))
                host = r.get("host", "")
                if not any(x for x in all_findings if x["title"] == title and x["host"] == host):
                    sev_counts[sev] = sev_counts.get(sev, 0) + 1
                    all_findings.append({"tool": "nuclei-go", "severity": sev, "title": title, "host": host})
        except Exception:
            pass

    # 4. Omega JS findings
    omega = wd / "omega_out" / "report.json"
    if omega.exists():
        try:
            data = json.loads(omega.read_text())
            findings = data.get("findings", data.get("secrets", []))
            for f in findings:
                sev = "MEDIUM"  # Omega doesn't always provide severity
                sev_counts[sev] = sev_counts.get(sev, 0) + 1
                all_findings.append({
                    "tool": "js-decoder-omega",
                    "severity": sev,
                    "title": f.get("type", f.get("title", "JS Finding")),
                    "host": "",
                })
        except Exception:
            pass

    # Print summary
    total = sum(sev_counts.values())
    print(f"\n  Total Findings: {total}")
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        n = sev_counts.get(sev, 0)
        if n > 0:
            print(f"    {sev:<10} {n}")

    # Print top findings
    if all_findings:
        print(f"\n  Top Findings:")
        sorted_f = sorted(all_findings, key=lambda x: SEV_ORDER.get(x["severity"], 9))
        for f in sorted_f[:15]:
            print(f"    [{f['severity']:<8}] {f['title'][:50]} ({f['tool']})")

    # Print chains if available
    chains_file = wd / "chains.json"
    if chains_file.exists():
        try:
            data = json.loads(chains_file.read_text())
            chains = data if isinstance(data, list) else data.get("chains", [])
            if chains:
                print(f"\n  Attack Chains: {len(chains)}")
                for c in chains[:3]:
                    print(f"    [{c.get('severity', '?')}] {c.get('title', 'Chain')[:60]}")
        except Exception:
            pass

    print(f"\n{'═'*64}\n")


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────

def _list_stages() -> None:
    print(f"\n{'Stage ID':<28} {'Tool':<25} {'Parallel':<10} Modes")
    print("─"*80)
    for s in ALL_STAGES:
        modes = ",".join(m[0] for m in [
            ("full",s.id in MODE_STAGES["full"]),
            ("fast",s.id in MODE_STAGES["fast"]),
            ("pass",s.id in MODE_STAGES["passive"]),
            ("js",  s.id in MODE_STAGES["js_only"]),
        ] if m[1])
        print(f"  {s.id:<26} {s.tool:<25} {'yes' if s.parallel else '':<10} {modes}")
    print()


def main() -> None:
    logging.basicConfig(
        level=logging.DEBUG if "-v" in sys.argv or "--verbose" in sys.argv else logging.INFO,
        format="%(asctime)s %(message)s", datefmt="%H:%M:%S",
    )
    p = argparse.ArgumentParser(
        prog="chain_orchestrator.py",
        description="Unified BB Pipeline Driver (v2 — merged)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    p.add_argument("-d","--domain")
    p.add_argument("--mode", choices=["full","fast","passive","js_only"], default="full")
    p.add_argument("--workdir", default=None)
    p.add_argument("--tools-dir", default=None)
    p.add_argument("--rules-dir", default="./bb-framework/rules/")
    p.add_argument("--nuclei-templates", default="/data/data/com.termux/files/home/.nuclei-go/templates/")
    p.add_argument("--oob", default="", help="OOB domain for SSRF callbacks")
    p.add_argument("--vertical", default="")
    p.add_argument("--platform", default="hackerone",
                   choices=["hackerone","bugcrowd","intigriti","yeswehack","custom"])
    p.add_argument("--chatops", default="",
                   choices=["","slack","discord","telegram"])
    p.add_argument("--webhook", default="")
    p.add_argument("--proxies", default="", metavar="FILE",
                   help="Proxy list file for proxy pool (one URL per line)")
    p.add_argument("--resume", action="store_true")
    p.add_argument("--resume-latest", action="store_true",
                   help="Resume from latest run (follows latest/ symlink)")
    p.add_argument("--from-stage", default=None)
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--tmux", action="store_true")
    p.add_argument("--list-stages", action="store_true")
    p.add_argument("--single-target", action="store_true",
                   help="Target is a single host (not a bug bounty scope with subdomains)")
    p.add_argument("--force", action="store_true",
                   help="Force re-run even if output exists")
    p.add_argument("-v","--verbose", action="store_true")
    args = p.parse_args()

    if args.list_stages:
        _list_stages()
        sys.exit(0)

    if not args.domain:
        p.error("-d/--domain is required")

    # Fixed workdir: use 'latest' symlink for resume-latest, or fixed name for single-target
    if args.single_target:
        # Single targets use fixed directory name (no date stamp)
        workdir = args.workdir or f"./bb_{args.domain.replace('.','_')}_current"
    else:
        workdir = args.workdir or (
            f"./bb_{args.domain.replace('.','_')}_{datetime.now().strftime('%Y%m%d')}"
        )

    # Handle --resume-latest: follow 'latest' symlink
    if args.resume_latest:
        latest_link = Path(workdir).parent / "latest"
        if latest_link.exists() and latest_link.is_symlink():
            workdir = str(latest_link.resolve())
            print(f"[orch] Resuming from latest: {workdir}")
        else:
            print(f"[orch] No latest symlink found, starting new run")

    asyncio.run(run_pipeline(
        domain=args.domain, mode=args.mode, workdir=workdir,
        tools_dir=args.tools_dir, oob_domain=args.oob,
        rules_dir=args.rules_dir,
        nuclei_tpl=os.path.expanduser(args.nuclei_templates),
        platform=args.platform, chatops=args.chatops, webhook=args.webhook,
        proxies_file=args.proxies,
        vertical=args.vertical,
        resume=args.resume or args.resume_latest, from_stage=args.from_stage,
        dry_run=args.dry_run, tmux=args.tmux,
        single_target=args.single_target, force=args.force,
    ))


if __name__ == "__main__":
    main()
