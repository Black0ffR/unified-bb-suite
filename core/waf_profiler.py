#!/usr/bin/env python3
"""
waf_profiler.py — WAF Fingerprinting & Bypass Header Generator
===============================================================
Identifies the WAF vendor protecting a target and probes for effective bypass
techniques using a minimal request set. Outputs a waf_profile.json consumed by
chain_orchestrator.py to inject bypass headers into ALL downstream fuzzers
(apifuzz, paramfuzz, ssrfprobe, oauthprobe, 4xxbypass).

Detection method:
  Phase 1: Fingerprint WAF vendor via error page signatures, response headers,
           and JS challenge patterns (20 known WAF signatures)
  Phase 2: Run a targeted 20-probe bypass battery against a known-403 URL
           to identify which techniques pass the WAF
  Phase 3: Estimate rate limit threshold via burst probing
  Phase 4: Write waf_profile.json + export instructions

Usage:
  python3 waf_profiler.py --domain target.com --output waf_profile.json
  python3 waf_profiler.py --domain target.com --probe-url https://target.com/admin

  # Load result into environment for all downstream tools:
  eval $(python3 waf_profiler.py --domain target.com --export-env)

For authorized penetration testing and bug bounty research only.
"""

import argparse
import asyncio
import json
import logging
import os
import re
import sys
import time
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

log = logging.getLogger("waf_profiler")

try:
    import httpx
    HAS_HTTPX = True
except ImportError:
    HAS_HTTPX = False
    log.error("httpx not installed. Install with: pip install httpx --break-system-packages")

UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"

# ─────────────────────────────────────────────────────────────────────────────
# WAF Signature Registry
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class WAFSignature:
    name:           str
    header_keys:    list[str]        # response header keys whose presence signals this WAF
    header_pairs:   list[tuple]      # (header_key, value_substring) pairs
    body_patterns:  list[str]        # substrings to find in 4xx response bodies
    challenge_js:   list[str]        # JS identifiers unique to this WAF's challenge page

WAF_SIGNATURES: list[WAFSignature] = [
    WAFSignature(
        name="cloudflare",
        header_keys=["cf-ray", "cf-cache-status", "cf-request-id"],
        header_pairs=[("server", "cloudflare"), ("expect-ct", "")],
        body_patterns=["Ray ID:", "cloudflare", "Attention Required", "cf-ray"],
        challenge_js=["__cf_chl_f_tk", "cf-challenge", "cloudflare-static"],
    ),
    WAFSignature(
        name="akamai",
        header_keys=["x-akamai-request-id", "x-check-cacheable", "akamai-x-cache"],
        header_pairs=[("server", "AkamaiGHost"), ("x-cache", "TCP_")],
        body_patterns=["Reference #", "akamai", "Access Denied"],
        challenge_js=["akam/", "akamaiHD", "AAAA"],
    ),
    WAFSignature(
        name="aws_waf",
        header_keys=["x-amzn-requestid", "x-amz-cf-id", "x-amz-id-2"],
        header_pairs=[("x-amzn-errortype", ""), ("server", "awselb")],
        body_patterns=["AWS WAF", "Request blocked by AWS WAF", "aws-waf"],
        challenge_js=["aws-waf-token", "AwsWafCaptcha"],
    ),
    WAFSignature(
        name="imperva",
        header_keys=["x-iinfo", "x-cdn"],
        header_pairs=[("x-cdn", "Imperva"), ("x-iinfo", "")],
        body_patterns=["incapsula", "Request unsuccessful", "Imperva"],
        challenge_js=["incapsula", "_Incapsula_Resource"],
    ),
    WAFSignature(
        name="modsecurity",
        header_keys=["x-mod-security-message", "x-mod-security"],
        header_pairs=[("server", "mod_security"), ("server", "ModSecurity")],
        body_patterns=["ModSecurity", "406 Not Acceptable", "not acceptable"],
        challenge_js=[],
    ),
    WAFSignature(
        name="f5_bigip",
        header_keys=["x-cnection", "x-wa-info"],
        header_pairs=[("server", "BIG-IP"), ("x-cnection", "close")],
        body_patterns=["BIG-IP", "F5 Networks", "Request Rejected"],
        challenge_js=["ts_", "F5_"],
    ),
    WAFSignature(
        name="sucuri",
        header_keys=["x-sucuri-id", "x-sucuri-cache"],
        header_pairs=[("server", "Sucuri"), ("x-sucuri-id", "")],
        body_patterns=["Sucuri WebSite Firewall", "Access Denied - Sucuri"],
        challenge_js=["sucuri"],
    ),
    WAFSignature(
        name="barracuda",
        header_keys=["x-barracuda-connect", "x-barracuda-start-time"],
        header_pairs=[("server", "Barracuda")],
        body_patterns=["Barracuda Networks", "barra_counter_session"],
        challenge_js=["barra_"],
    ),
    WAFSignature(
        name="fortiweb",
        header_keys=["x-fw-server"],
        header_pairs=[("server", "FortiWeb")],
        body_patterns=["FortiGuard", "FortiWeb", "Application Firewall"],
        challenge_js=["fortiweb"],
    ),
    WAFSignature(
        name="azure_front_door",
        header_keys=["x-azure-ref", "x-ms-ref"],
        header_pairs=[("server", "Microsoft-Azure-Application-Gateway"), ("via", "Azure")],
        body_patterns=["Azure Front Door", "Request blocked", "x-azure-ref"],
        challenge_js=[],
    ),
    WAFSignature(
        name="nginx_ingress",
        header_keys=["x-nginx-fw"],
        header_pairs=[("server", "openresty"), ("server", "nginx")],
        body_patterns=["nginx", "403 Forbidden"],
        challenge_js=[],
    ),
    WAFSignature(
        name="stackpath",
        header_keys=["x-sp-url", "x-hw"],
        header_pairs=[("server", "StackPath")],
        body_patterns=["StackPath", "Access Denied"],
        challenge_js=["stackpath"],
    ),
]

_WAF_FINGERPRINT_MAP: dict[str, WAFSignature] = {w.name: w for w in WAF_SIGNATURES}


# ─────────────────────────────────────────────────────────────────────────────
# Bypass Probe Battery
# ─────────────────────────────────────────────────────────────────────────────

# Each probe: (extra_headers_dict, path_suffix, probe_id)
# Applied to a known-403 URL. A probe "succeeds" when it returns 2xx/3xx
# with meaningful body content (not the WAF error page).
BYPASS_PROBES: list[tuple[dict, str, str]] = [
    ({"X-Forwarded-For":    "127.0.0.1"},         "",          "xff_localhost"),
    ({"X-Forwarded-For":    "::1"},               "",          "xff_ipv6_loopback"),
    ({"X-Real-IP":          "127.0.0.1"},         "",          "x_real_ip"),
    ({"X-Originating-IP":   "127.0.0.1"},         "",          "x_originating"),
    ({"X-Remote-IP":        "127.0.0.1"},         "",          "x_remote_ip"),
    ({"X-Client-IP":        "127.0.0.1"},         "",          "x_client_ip"),
    ({"CF-Connecting-IP":   "127.0.0.1"},         "",          "cf_connecting"),
    ({"True-Client-IP":     "127.0.0.1"},         "",          "true_client_ip"),
    ({"X-Forwarded-Host":   "localhost"},         "",          "x_forwarded_host"),
    ({"Forwarded":          "for=127.0.0.1"},     "",          "rfc7239_forwarded"),
    ({},                                           "/.",        "path_dot"),
    ({},                                           "//",        "path_double_slash"),
    ({},                                           "/./",       "path_dot_slash"),
    ({},                                           ";/",        "path_semicolon"),
    ({},                                           "%2f",       "path_encoded_slash"),
    ({},                                           "%252f",     "path_double_encoded"),
    ({"X-HTTP-Method-Override": "GET"},            "",          "method_override"),
    ({"Content-Type":           "application/json"}, "",       "content_type_json"),
    ({"Origin":                 "null"},           "",          "null_origin"),
    ({"Cache-Control":          "no-cache"},       "",          "cache_bypass"),
]


# ─────────────────────────────────────────────────────────────────────────────
# Output Schema
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class WAFProfile:
    domain:              str
    probe_url:           str
    vendor:              str                    = "unknown"
    confidence:          float                  = 0.0
    bypass_headers:      dict                   = field(default_factory=dict)
    effective_techniques: list[str]             = field(default_factory=list)
    failed_techniques:   list[str]              = field(default_factory=list)
    blocked_indicators:  list[str]              = field(default_factory=list)
    rate_limit_status:   Optional[int]          = None
    rate_limit_rps:      Optional[float]        = None
    recommended_delay_ms: int                   = 0
    baseline_status:     Optional[int]          = None
    scan_ts:             str                    = ""
    notes:               str                    = ""


# ─────────────────────────────────────────────────────────────────────────────
# HTTP helper
# ─────────────────────────────────────────────────────────────────────────────

async def _fetch(
    url:        str,
    headers:    Optional[dict] = None,
    timeout_s:  float = 10.0,
    method:     str = "GET",
) -> tuple[Optional[int], dict, str, float]:
    """Returns (status, resp_headers, body[:5000], elapsed_s). Never raises."""
    if not HAS_HTTPX:
        return None, {}, "", 0.0
    hdrs = {"User-Agent": UA, **(headers or {})}
    t0 = time.perf_counter()
    try:
        async with httpx.AsyncClient(
            timeout=timeout_s,
            verify=False,
            follow_redirects=False,
        ) as c:
            resp = await c.request(method, url, headers=hdrs)
            elapsed = time.perf_counter() - t0
            return resp.status_code, dict(resp.headers), resp.text[:5000], elapsed
    except Exception as e:
        log.debug(f"[fetch] {url}: {e}")
        return None, {}, "", time.perf_counter() - t0


# ─────────────────────────────────────────────────────────────────────────────
# Phase 1: Fingerprint
# ─────────────────────────────────────────────────────────────────────────────

async def fingerprint_waf(base_url: str) -> tuple[str, float, list[str]]:
    """
    Probe the target with a benign request and a 404/trigger-WAF request.
    Returns (vendor_name, confidence_0_to_1, blocked_indicators).
    """
    # Probe 1: benign root request
    status_root, hdrs_root, body_root, _ = await _fetch(base_url)

    # Probe 2: known-bad path to trigger WAF
    trigger_url = base_url.rstrip("/") + "/../etc/passwd"
    status_403, hdrs_403, body_403, _ = await _fetch(trigger_url)

    # Combine headers + bodies for matching
    combined_hdrs = {k.lower(): v.lower() for k, v in hdrs_403.items()}
    combined_hdrs.update({k.lower(): v.lower() for k, v in hdrs_root.items()})
    combined_body = (body_403 + body_root).lower()

    best_vendor     = "unknown"
    best_confidence = 0.0
    all_indicators  = []

    for sig in WAF_SIGNATURES:
        score = 0
        indicators = []

        # Header key presence
        for hk in sig.header_keys:
            if hk.lower() in combined_hdrs:
                score += 3
                indicators.append(f"header:{hk}")

        # Header key=value pairs
        for hk, hv in sig.header_pairs:
            if hk.lower() in combined_hdrs:
                if not hv or hv.lower() in combined_hdrs[hk.lower()]:
                    score += 4
                    indicators.append(f"header:{hk}={hv}")

        # Body patterns
        for bp in sig.body_patterns:
            if bp.lower() in combined_body:
                score += 2
                indicators.append(f"body:{bp[:30]}")

        # Challenge JS
        for js_id in sig.challenge_js:
            if js_id.lower() in combined_body:
                score += 5
                indicators.append(f"js:{js_id}")

        # Max possible score for this signature
        max_score = (len(sig.header_keys) * 3 + len(sig.header_pairs) * 4 +
                     len(sig.body_patterns) * 2 + len(sig.challenge_js) * 5)
        confidence = round(score / max(max_score, 1), 2)

        if score > 0 and confidence > best_confidence:
            best_confidence = confidence
            best_vendor     = sig.name
            all_indicators  = indicators

    log.info(f"[fingerprint] vendor={best_vendor} confidence={best_confidence:.0%}")
    return best_vendor, best_confidence, all_indicators


# ─────────────────────────────────────────────────────────────────────────────
# Phase 2: Bypass Probing
# ─────────────────────────────────────────────────────────────────────────────

async def probe_bypasses(
    probe_url:        str,
    baseline_status:  int,
    baseline_body:    str,
    blocked_indicators: list[str],
) -> tuple[dict, list[str], list[str]]:
    """
    Run the bypass probe battery against probe_url.
    A probe succeeds when:
      - Status is 200-399 (was originally 403/401)
      - OR status differs from baseline AND body doesn't contain WAF indicators

    Returns (bypass_headers, effective_techniques, failed_techniques).
    """
    bypass_headers: dict   = {}
    effective: list[str]   = []
    failed:    list[str]   = []

    # Extract WAF body markers from blocked indicators
    body_markers = [
        ind.split(":", 1)[1] for ind in blocked_indicators
        if ind.startswith("body:")
    ]

    async def _is_bypass(status: int, body: str) -> bool:
        if status is None:
            return False
        # Definite bypass: was blocked, now success
        if baseline_status in (403, 401) and status in range(200, 400):
            # Verify body doesn't contain WAF block page markers
            body_lower = body.lower()
            for marker in body_markers:
                if marker.lower() in body_lower:
                    return False  # WAF block page with different status
            return True
        # Partial signal: status changed
        if status != baseline_status and status not in (429, 503, 502):
            return True
        return False

    tasks = []
    for extra_headers, path_suffix, probe_id in BYPASS_PROBES:
        url = probe_url.rstrip("/") + path_suffix
        tasks.append((probe_id, extra_headers, _fetch(url, headers=extra_headers)))

    # Execute concurrently (20 probes, low rate)
    for probe_id, extra_headers, coro in tasks:
        status, _, body, _ = await coro
        if await _is_bypass(status, body):
            effective.append(probe_id)
            # Accumulate bypass headers (prefer header-based bypasses)
            if extra_headers:
                bypass_headers.update(extra_headers)
            log.info(f"[bypass] ✅ {probe_id} → status={status}")
        else:
            failed.append(probe_id)
            log.debug(f"[bypass] ❌ {probe_id} → status={status}")

    return bypass_headers, effective, failed


# ─────────────────────────────────────────────────────────────────────────────
# Phase 3: Rate Limit Detection
# ─────────────────────────────────────────────────────────────────────────────

async def detect_rate_limit(base_url: str) -> tuple[Optional[int], Optional[float], int]:
    """
    Send a burst of 25 requests at ~50 RPS and observe for 429s.
    Returns (rate_limit_status, observed_rps, recommended_delay_ms).
    """
    url         = base_url.rstrip("/") + "/"
    burst_count = 25
    delay_s     = 0.02   # 50 RPS burst

    statuses: list[int] = []
    t0 = time.perf_counter()

    for _ in range(burst_count):
        status, _, _, _ = await _fetch(url)
        if status:
            statuses.append(status)
        await asyncio.sleep(delay_s)

    elapsed = time.perf_counter() - t0
    obs_rps = round(burst_count / elapsed, 1)

    # Detect rate limiting
    rate_429_count = statuses.count(429)
    rate_503_count = statuses.count(503)

    rl_status: Optional[int] = None
    if rate_429_count > 2:
        rl_status = 429
    elif rate_503_count > 3:
        rl_status = 503

    # Recommend delay based on trigger point
    if rl_status:
        trigger_idx = next(
            (i for i, s in enumerate(statuses) if s == rl_status), burst_count
        )
        safe_rps    = max(1, trigger_idx // 2)      # half of trigger rate
        delay_ms    = max(100, int(1000 / safe_rps))
    else:
        delay_ms = 50   # default conservative delay

    log.info(
        f"[rate_limit] obs_rps={obs_rps}, 429s={rate_429_count}, "
        f"rl_status={rl_status}, recommended_delay={delay_ms}ms"
    )
    return rl_status, obs_rps, delay_ms


# ─────────────────────────────────────────────────────────────────────────────
# Main profiler
# ─────────────────────────────────────────────────────────────────────────────

async def profile(
    domain:     str,
    probe_url:  Optional[str],
    output:     str,
    export_env: bool = False,
) -> WAFProfile:
    """Run all three profiling phases and write waf_profile.json."""
    base_url  = probe_url or f"https://{domain}"
    parsed    = urlparse(base_url)
    base_root = f"{parsed.scheme}://{parsed.netloc}"

    print(f"\n[waf_profiler] Target: {domain}")
    print(f"[waf_profiler] Probe URL: {base_url}\n")

    # ── Phase 1: Fingerprint ─────────────────────────────────────────────────
    print("[Phase 1] Fingerprinting WAF vendor...")
    vendor, confidence, indicators = await fingerprint_waf(base_root)
    print(f"  Vendor:     {vendor} ({confidence:.0%} confidence)")
    print(f"  Indicators: {', '.join(indicators[:5]) or 'none'}")

    # ── Get baseline for bypass probing ─────────────────────────────────────
    probe_path = probe_url or (base_root + "/admin")
    bl_status, _, bl_body, _ = await _fetch(probe_path)
    print(f"\n[Phase 2] Bypass probing baseline: HTTP {bl_status}")

    # ── Phase 2: Bypass probing ──────────────────────────────────────────────
    bypass_headers, effective, failed = {}, [], []
    if bl_status in (401, 403, 404):
        print(f"  Running {len(BYPASS_PROBES)} bypass probes...")
        bypass_headers, effective, failed = await probe_bypasses(
            probe_path, bl_status, bl_body, indicators
        )
        print(f"  Effective bypasses: {len(effective)}")
        print(f"  Bypass headers:     {bypass_headers or 'none found'}")
    else:
        print(f"  Baseline is {bl_status} — not a blocked URL, skipping bypass probes")
        print(f"  Tip: Use --probe-url with a known 403 URL for better bypass detection")

    # ── Phase 3: Rate limit ──────────────────────────────────────────────────
    print("\n[Phase 3] Detecting rate limits (25-request burst)...")
    rl_status, rl_rps, delay_ms = await detect_rate_limit(base_root)
    print(f"  Rate limit status: {rl_status or 'not triggered'}")
    print(f"  Recommended delay: {delay_ms}ms between requests")

    # ── Build profile ────────────────────────────────────────────────────────
    waf_profile = WAFProfile(
        domain               = domain,
        probe_url            = probe_path,
        vendor               = vendor,
        confidence           = confidence,
        bypass_headers       = bypass_headers,
        effective_techniques = effective,
        failed_techniques    = failed[:10],     # cap for readability
        blocked_indicators   = indicators,
        rate_limit_status    = rl_status,
        rate_limit_rps       = rl_rps,
        recommended_delay_ms = delay_ms,
        baseline_status      = bl_status,
        scan_ts              = datetime.now(timezone.utc).isoformat(),
        notes                = (
            f"Profiled by waf_profiler.py. "
            f"Inject BB_WAF_BYPASS_HEADERS and BB_RATE_DELAY_MS into shell "
            f"session before running fuzzers."
        ),
    )

    # ── Write output ─────────────────────────────────────────────────────────
    out_path = Path(output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(asdict(waf_profile), indent=2))

    print(f"\n[waf_profiler] Profile written: {out_path}")

    # ── Export env instructions ───────────────────────────────────────────────
    env_export = ""
    if bypass_headers:
        hdr_json    = json.dumps(bypass_headers)
        env_export += f"export BB_WAF_BYPASS_HEADERS='{hdr_json}'\n"
    env_export += f"export BB_RATE_DELAY_MS='{delay_ms}'\n"

    if export_env:
        # Print env export block to stdout for eval $() usage
        print(env_export, end="")
    else:
        print("\n[waf_profiler] To inject bypass headers into all pipeline tools:")
        print(f"  {env_export.rstrip()}")
        print("\n  Or run: eval $(python3 waf_profiler.py --domain target.com --export-env)")

    return waf_profile


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────

def main() -> None:
    if not HAS_HTTPX:
        print("[!] httpx required: pip install httpx --break-system-packages")
        sys.exit(1)

    parser = argparse.ArgumentParser(
        prog="waf_profiler.py",
        description="WAF Fingerprinting & Bypass Header Generator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Basic fingerprint
  python3 waf_profiler.py --domain target.com --output waf_profile.json

  # With known 403 URL for bypass probing
  python3 waf_profiler.py --domain target.com \\
          --probe-url https://target.com/admin \\
          --output waf_profile.json

  # Export shell environment for downstream tools
  eval $(python3 waf_profiler.py --domain target.com --export-env)

  # Read profile into chain_orchestrator automatically:
  # chain_orchestrator.py reads waf_profile.json and exports vars before
  # launching Stage 5 (fuzzing tools).
""",
    )
    parser.add_argument("--domain",    required=True, help="Target domain")
    parser.add_argument("--probe-url", default=None,
                        help="URL to probe for bypass testing (should return 403/401)")
    parser.add_argument("--output",    default="waf_profile.json",
                        help="Output JSON path (default: waf_profile.json)")
    parser.add_argument("--export-env", action="store_true",
                        help="Print export statements for eval (suppresses other output)")
    parser.add_argument("--verbose", "-v", action="store_true")

    args = parser.parse_args()

    if args.verbose and not args.export_env:
        logging.basicConfig(level=logging.DEBUG, format="%(message)s")
    else:
        logging.basicConfig(level=logging.WARNING, format="%(message)s")

    asyncio.run(profile(
        domain     = args.domain,
        probe_url  = args.probe_url,
        output     = args.output,
        export_env = args.export_env,
    ))


if __name__ == "__main__":
    main()
