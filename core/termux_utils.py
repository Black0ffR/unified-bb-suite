#!/usr/bin/env python3
"""
termux_utils.py — Shared Termux/Android Hardening Primitives
=============================================================
Zero-dependency stdlib-only module providing:
  - OOM watchdog thread (prevents Android system OOM kills)
  - Adaptive concurrency (CPU-aware, Termux-safe)
  - WAF bypass header loader (BB_WAF_BYPASS_HEADERS env)
  - Scope-aware httpx client factory
  - Streaming JSON loader (ijson or fallback)
  - Rate delay enforcer (BB_RATE_DELAY_MS env)
  - is_termux() environment detection

Import pattern (add to each tool):
    from termux_utils import make_client, oom_watchdog, adaptive_concurrency, _waf_bypass_headers

For authorized penetration testing and bug bounty research only.
"""

import gc
import json
import logging
import os
import resource
import sys
import threading
import time
from pathlib import Path
from typing import Optional

log = logging.getLogger("termux_utils")


# ─────────────────────────────────────────────────────────────────────────────
# Environment Detection
# ─────────────────────────────────────────────────────────────────────────────

def is_termux() -> bool:
    """Detect if running inside Termux on Android."""
    return (
        "com.termux" in os.environ.get("PREFIX", "")
        or os.path.exists("/data/data/com.termux")
        or os.environ.get("TERMUX_VERSION") is not None
    )


def _cpu_count() -> int:
    """Return CPU count with safe fallback."""
    return os.cpu_count() or 4


# ─────────────────────────────────────────────────────────────────────────────
# Adaptive Concurrency
# ─────────────────────────────────────────────────────────────────────────────

def adaptive_concurrency(default: int = 20, max_cap: int = 100) -> int:
    """
    Return a safe asyncio worker/semaphore count for the current environment.

    On Termux/Android:
      - Android limits open file descriptors to 1024 by default.
      - Each httpx connection consumes ~2 FDs (socket + TLS).
      - We budget conservatively: 3 coroutines per CPU, never exceeding 30.

    On Linux desktop/server:
      - Returns min(default, max_cap).

    The BB_CONCURRENCY env var always overrides.
    """
    if env_val := os.environ.get("BB_CONCURRENCY"):
        try:
            return max(1, int(env_val))
        except ValueError:
            pass

    if is_termux():
        cpu  = _cpu_count()
        safe = max(5, min(30, cpu * 3))
        return safe

    return min(default, max_cap)


# ─────────────────────────────────────────────────────────────────────────────
# OOM Watchdog
# ─────────────────────────────────────────────────────────────────────────────

class OOMWatchdog:
    """
    Background daemon thread that monitors process RSS memory.
    When RSS exceeds threshold_mb:
      1. Sets the pause Event (callers should call .wait() before each batch).
      2. Runs gc.collect() to reclaim Python objects.
      3. Sleeps for cooldown_s seconds.
      4. Clears the pause Event (resuming callers).

    Prevents Android's LMKD (Low Memory Killer Daemon) from terminating
    long-running scans that would otherwise spike above the ~400MB Android
    background process limit.

    Usage:
        watchdog = OOMWatchdog(threshold_mb=350)
        watchdog.start()
        # In async loop:
        watchdog.gate.wait()   # blocks only when OOM risk is detected
        await do_request()
    """

    def __init__(
        self,
        threshold_mb: int = 350,
        check_interval_s: float = 5.0,
        cooldown_s: float = 3.0,
    ):
        self.threshold_mb     = threshold_mb
        self.check_interval_s = check_interval_s
        self.cooldown_s       = cooldown_s
        self.gate             = threading.Event()
        self.gate.set()           # starts unpaused
        self._thread: Optional[threading.Thread] = None
        self._stop            = threading.Event()

    def start(self) -> "OOMWatchdog":
        """Start watchdog thread. Returns self for chaining."""
        if self._thread and self._thread.is_alive():
            return self
        self._thread = threading.Thread(
            target=self._run, daemon=True, name="oom-watchdog"
        )
        self._thread.start()
        log.debug(f"[OOMWatchdog] Started (threshold={self.threshold_mb}MB)")
        return self

    def stop(self) -> None:
        """Signal watchdog to stop. Non-blocking."""
        self._stop.set()
        self.gate.set()   # unblock any waiting callers

    def _rss_mb(self) -> int:
        try:
            usage = resource.getrusage(resource.RUSAGE_SELF)
            # ru_maxrss is in KB on Linux, bytes on macOS
            if sys.platform == "darwin":
                return usage.ru_maxrss // (1024 * 1024)
            return usage.ru_maxrss // 1024
        except Exception:
            return 0

    def _run(self) -> None:
        while not self._stop.is_set():
            rss = self._rss_mb()
            if rss > self.threshold_mb:
                self.gate.clear()   # pause callers
                log.warning(
                    f"[OOMWatchdog] RSS={rss}MB > {self.threshold_mb}MB — "
                    f"pausing requests, running GC"
                )
                gc.collect()
                time.sleep(self.cooldown_s)
                log.debug(f"[OOMWatchdog] RSS after GC: {self._rss_mb()}MB — resuming")
                self.gate.set()     # resume
            self._stop.wait(timeout=self.check_interval_s)


# Module-level singleton for simple usage
_watchdog: Optional[OOMWatchdog] = None


def oom_watchdog(threshold_mb: int = 350) -> OOMWatchdog:
    """Start and return the module-level OOMWatchdog singleton."""
    global _watchdog
    if _watchdog is None:
        _watchdog = OOMWatchdog(threshold_mb=threshold_mb)
        _watchdog.start()
    return _watchdog


# ─────────────────────────────────────────────────────────────────────────────
# WAF Bypass Headers
# ─────────────────────────────────────────────────────────────────────────────

def _waf_bypass_headers() -> dict:
    """
    Load WAF bypass headers from BB_WAF_BYPASS_HEADERS environment variable.
    This variable is written by waf_profiler.py and read by chain_orchestrator.py
    into the session environment before launching fuzzing stages.

    Format: JSON object string
        export BB_WAF_BYPASS_HEADERS='{"X-Forwarded-For": "127.0.0.1", "CF-Connecting-IP": "127.0.0.1"}'

    Bypass headers are always merged BEFORE caller-supplied headers so that
    callers can explicitly override any bypass header when needed.

    Returns an empty dict if variable is unset, empty, or not valid JSON.
    """
    raw = os.environ.get("BB_WAF_BYPASS_HEADERS", "").strip()
    if not raw:
        return {}
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            return {str(k): str(v) for k, v in parsed.items()}
        log.debug("[WAF] BB_WAF_BYPASS_HEADERS is not a JSON object — ignoring")
    except json.JSONDecodeError:
        log.debug("[WAF] BB_WAF_BYPASS_HEADERS is not valid JSON — ignoring")
    return {}


# ─────────────────────────────────────────────────────────────────────────────
# Rate Delay
# ─────────────────────────────────────────────────────────────────────────────

def rate_delay_ms() -> float:
    """
    Return inter-request delay in seconds from BB_RATE_DELAY_MS environment variable.
    Written by waf_profiler.py based on observed rate-limit threshold.
    Returns 0.0 if variable is not set.
    """
    raw = os.environ.get("BB_RATE_DELAY_MS", "0").strip()
    try:
        return max(0.0, float(raw)) / 1000.0
    except ValueError:
        return 0.0


# ─────────────────────────────────────────────────────────────────────────────
# httpx Client Factory
# ─────────────────────────────────────────────────────────────────────────────

def make_client(
    bypass_headers:    bool  = True,
    verify_ssl:        bool  = False,
    follow_redirects:  bool  = True,
    timeout_s:         float = 15.0,
    connect_timeout_s: float = 8.0,
    max_connections:   Optional[int] = None,
    extra_headers:     Optional[dict] = None,
):
    """
    Create a pre-configured httpx.AsyncClient for Termux environments.

    Features:
      - Respects BB_WAF_BYPASS_HEADERS env (merged into default headers)
      - Adaptive connection pool limits (Termux-safe FD budget)
      - Disabled SSL verification (offensive tooling assumption)
      - Configurable redirect following
      - Generous keepalive pool to reduce connection overhead

    Returns httpx.AsyncClient or None if httpx is not installed.

    Usage (async context manager):
        async with make_client() as client:
            r = await client.get("https://target.com/api/users")
    """
    try:
        import httpx
    except ImportError:
        log.error("[termux_utils] httpx not installed — cannot create client")
        return None

    max_conns = max_connections or adaptive_concurrency(50)
    limits = httpx.Limits(
        max_keepalive_connections=min(10, max_conns // 5),
        max_connections=max_conns,
        keepalive_expiry=20.0,
    )

    headers = {
        "User-Agent": "Mozilla/5.0 (compatible; BBResearch/2.0)",
        "Accept":     "application/json, text/html, */*;q=0.8",
    }
    if bypass_headers:
        headers.update(_waf_bypass_headers())
    if extra_headers:
        headers.update(extra_headers)

    return httpx.AsyncClient(
        limits=limits,
        timeout=httpx.Timeout(timeout_s, connect=connect_timeout_s),
        follow_redirects=follow_redirects,
        headers=headers,
        verify=verify_ssl,
    )


# ─────────────────────────────────────────────────────────────────────────────
# Streaming JSON Loader
# ─────────────────────────────────────────────────────────────────────────────

def stream_json_list(path: str | Path, list_key: str):
    """
    Memory-efficient JSON list reader.

    For large scan.json files (3,000+ subdomain entries), json.load() can
    create 180MB+ peak RSS spikes. This function uses ijson for O(1) streaming
    if available, falling back to standard json.load() on a per-item generator.

    Args:
        path:     Path to JSON file
        list_key: Dot-separated ijson path to the list, e.g. "findings.item"

    Yields individual items from the specified list.

    Example:
        for finding in stream_json_list("scan.json", "findings.item"):
            process(finding)
    """
    path = Path(path)
    try:
        import ijson  # type: ignore
        with path.open("rb") as f:
            yield from ijson.items(f, list_key)
        return
    except ImportError:
        pass  # Fall through to standard json.load

    # Fallback: standard json.load — still correct, just uses more RAM
    with path.open() as f:
        data = json.load(f)

    # Navigate dot-separated key path (e.g. "probe_results.item" → data["probe_results"])
    parts = list_key.split(".")
    node  = data
    for part in parts:
        if part == "item":
            break           # "item" is ijson syntax for list iteration
        if isinstance(node, dict) and part in node:
            node = node[part]
        else:
            log.debug(f"[stream_json_list] Key path '{list_key}' not found in {path}")
            return

    if isinstance(node, list):
        yield from node
    else:
        log.debug(f"[stream_json_list] Node at '{list_key}' is not a list in {path}")


# ─────────────────────────────────────────────────────────────────────────────
# Scope Check Helper
# ─────────────────────────────────────────────────────────────────────────────

def is_in_scope(host: str, path: str = "/") -> tuple[bool, str]:
    """
    Check whether a host+path is in scope using scope_enforcer.py if available.
    Falls back to True (permissive) if BB_SCOPE_FILE is not set.

    Returns (in_scope: bool, reason: str).
    """
    scope_file = os.environ.get("BB_SCOPE_FILE", "").strip()
    if not scope_file:
        return True, "no scope file configured (BB_SCOPE_FILE not set)"
    try:
        from scope_enforcer import ScopeEnforcer  # type: ignore
        enforcer = ScopeEnforcer(scope_file)
        return enforcer.is_in_scope(host, path)
    except ImportError:
        log.debug("[termux_utils] scope_enforcer.py not found — scope checks disabled")
        return True, "scope_enforcer not available"
    except Exception as exc:
        log.debug(f"[termux_utils] Scope check error: {exc}")
        return True, f"scope check error: {exc}"


# ─────────────────────────────────────────────────────────────────────────────
# CLI self-test
# ─────────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    print(f"Termux:      {is_termux()}")
    print(f"CPUs:        {_cpu_count()}")
    print(f"Concurrency: {adaptive_concurrency()}")
    print(f"Rate delay:  {rate_delay_ms() * 1000:.0f}ms")
    print(f"WAF headers: {_waf_bypass_headers()}")
    wd = oom_watchdog(threshold_mb=350)
    print(f"OOMWatchdog: started (threshold=350MB, gate={'open' if wd.gate.is_set() else 'closed'})")
    print("OK")

# ────────────────────────────────────────────────────────────────
# JSON Format Validation & Conversion
# ────────────────────────────────────────────────────────────────

def validate_json_format(path: str, expected_keys: list[str] = None) -> tuple[bool, str]:
    """
    Validate JSON file format.
    Returns (is_valid: bool, message: str).
    
    For recon-report-v2.json:
      - Valid: {"host_reports": [...], ...}
      - Legacy: [...]
    """
    try:
        with open(path) as f:
            data = json.load(f)
    except FileNotFoundError:
        return False, f"File not found: {path}"
    except json.JSONDecodeError as e:
        return False, f"Invalid JSON: {e}"
    
    if expected_keys:
        if isinstance(data, dict):
            missing = [k for k in expected_keys if k not in data]
            if missing:
                return False, f"Missing keys: {missing}"
        else:
            return False, f"Expected dict, got {type(data).__name__}"
    
    return True, "OK"


def normalize_recon_json(path: str) -> tuple[bool, str]:
    """
    Normalize recon JSON to standard format.
    Converts legacy format [item1, item2, ...] to {"host_reports": [item1, item2, ...]}.
    Returns (was_changed: bool, message: str).
    """
    try:
        with open(path) as f:
            data = json.load(f)
    except FileNotFoundError:
        return False, f"File not found: {path}"
    except json.JSONDecodeError as e:
        return False, f"Invalid JSON: {e}"
    
    if isinstance(data, list):
        # Legacy format: convert to new format
        normalized = {"host_reports": data, "cloud": {}, "vhosts": [], "ports": {}}
        with open(path, "w") as f:
            json.dump(normalized, f, indent=2)
        return True, "Converted legacy format (list -> dict with host_reports)"
    
    if isinstance(data, dict) and "host_reports" in data:
        return False, "Already in correct format"
    
    return False, f"Unknown format: {type(data).__name__}"
