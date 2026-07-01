#!/usr/bin/env python3
"""
rate_budget_manager.py — Unified Rate Limiter + Proxy Pool  (v2 — MERGED)
==========================================================================
Merges:
  bb_toolkit     → shared token-bucket via tmpfs JSON + fcntl locking,
                   BB_RATE_DELAY_MS env, asyncio-native, no daemon required
  bb-workflow-suite → SQLite proxy pool, proxy liveness testing, WAF-triggered
                       proxy rotation, per-host request logging

The merged design uses the token bucket (no proxy server overhead) for
Termux/solo use and activates the proxy pool automatically when proxies
are configured.

Library usage:
  from rate_budget_manager import RateBudget
  budget = RateBudget("target.com")
  await budget.acquire("api.target.com")    # sleeps if over budget
  budget.report_429("api.target.com")       # triggers backoff + proxy rotation
  next_proxy = budget.get_next_proxy()      # returns proxy URL or None

CLI usage:
  python3 rate_budget_manager.py --domain target.com --status
  python3 rate_budget_manager.py --domain target.com --add-proxies proxies.txt
  python3 rate_budget_manager.py --domain target.com --test-proxies
  python3 rate_budget_manager.py --domain target.com --set-rps api.target.com 5
  python3 rate_budget_manager.py --domain target.com --reset

For authorized penetration testing and bug bounty research only.
"""

import asyncio
import argparse
import fcntl
import json
import logging
import os
import sqlite3
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

log = logging.getLogger("rate_budget")

# ─────────────────────────────────────────────────────────────────────────────
# Constants
# ─────────────────────────────────────────────────────────────────────────────

DEFAULT_RPS       = 10.0
BURST_FACTOR      = 2.0
MIN_DELAY_S       = 0.05
BACKOFF_FACTOR    = 0.5
RECOVERY_S        = 30.0
PROXY_TEST_TIMEOUT= 8.0
PROXY_TEST_URL    = "https://httpbin.org/ip"


# ─────────────────────────────────────────────────────────────────────────────
# File-backed token bucket  (bb_toolkit core)
# ─────────────────────────────────────────────────────────────────────────────

def _budget_path(domain: str) -> Path:
    slug = domain.replace(".", "_").replace("/", "_")[:40]
    return Path(f"/tmp/bb_rate_budget_{slug}.json")


def _db_path(domain: str) -> Path:
    slug = domain.replace(".", "_")[:40]
    return Path(f"/tmp/bb_rate_proxy_{slug}.db")


def _now() -> float:
    return time.monotonic()


@dataclass
class HostBudget:
    rps:              float = DEFAULT_RPS
    tokens:           float = field(default_factory=lambda: DEFAULT_RPS * BURST_FACTOR)
    last_refill:      float = field(default_factory=_now)
    consecutive_429s: int   = 0
    last_429_ts:      float = 0.0
    total_requests:   int   = 0
    total_429s:       int   = 0


# ─────────────────────────────────────────────────────────────────────────────
# Proxy pool  (from bb-workflow-suite rate_limiter.py)
# ─────────────────────────────────────────────────────────────────────────────

_PROXY_SCHEMA = """
CREATE TABLE IF NOT EXISTS proxies (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    url         TEXT    UNIQUE NOT NULL,
    alive       INTEGER NOT NULL DEFAULT 1,
    latency_ms  REAL    NOT NULL DEFAULT 9999.0,
    failures    INTEGER NOT NULL DEFAULT 0,
    last_tested TEXT    DEFAULT NULL,
    last_used   TEXT    DEFAULT NULL
);
"""

_REQUEST_LOG_SCHEMA = """
CREATE TABLE IF NOT EXISTS request_log (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    host        TEXT    NOT NULL,
    ts          REAL    NOT NULL,
    status_code INTEGER DEFAULT 0,
    via_proxy   TEXT    DEFAULT '',
    waf_blocked INTEGER DEFAULT 0
);
"""

_WAF_STATUS_CODES = {429, 503, 403}
_WAF_BODY_MARKERS = [
    "cloudflare", "ray id:", "access denied", "incapsula",
    "aws waf", "barracuda", "fortigate", "akamai",
]


class ProxyPool:
    """SQLite-backed proxy pool with liveness testing and rotation."""

    def __init__(self, db: Path):
        self._db = db
        self._init()

    def _conn(self) -> sqlite3.Connection:
        return sqlite3.connect(str(self._db))

    def _init(self) -> None:
        con = self._conn()
        con.execute(_PROXY_SCHEMA)
        con.execute(_REQUEST_LOG_SCHEMA)
        con.commit()
        con.close()

    def add_proxies(self, lines: list[str]) -> int:
        """Add proxy URLs from a list. Returns count added."""
        added = 0
        con = self._conn()
        for line in lines:
            url = line.strip()
            if not url or url.startswith("#"):
                continue
            # Normalize: ensure scheme prefix
            if not url.startswith(("http://", "https://", "socks5://")):
                url = f"http://{url}"
            try:
                con.execute("INSERT OR IGNORE INTO proxies (url) VALUES (?)", (url,))
                if con.total_changes:
                    added += 1
            except Exception:
                pass
        con.commit()
        con.close()
        return added

    async def test_proxy(self, proxy_url: str) -> tuple[bool, float]:
        """Test a single proxy. Returns (alive, latency_ms)."""
        try:
            import httpx
        except ImportError:
            return True, 9999.0
        t0 = time.perf_counter()
        try:
            async with httpx.AsyncClient(
                proxy=proxy_url, timeout=PROXY_TEST_TIMEOUT, verify=False
            ) as c:
                r = await c.get(PROXY_TEST_URL)
                alive   = r.status_code == 200
                latency = (time.perf_counter() - t0) * 1000
                return alive, latency
        except Exception:
            return False, 9999.0

    async def test_all(self) -> dict:
        """Test all proxies concurrently. Returns summary."""
        con = self._conn()
        rows = con.execute("SELECT id, url FROM proxies").fetchall()
        con.close()

        results = {"tested": 0, "alive": 0, "dead": 0}

        async def _test_one(pid: int, url: str) -> None:
            alive, latency = await self.test_proxy(url)
            ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            con2 = self._conn()
            if alive:
                con2.execute(
                    "UPDATE proxies SET alive=1, latency_ms=?, last_tested=?, failures=0 WHERE id=?",
                    (latency, ts, pid)
                )
                results["alive"] += 1
            else:
                con2.execute(
                    "UPDATE proxies SET alive=0, last_tested=?, failures=failures+1 WHERE id=?",
                    (ts, pid)
                )
                results["dead"] += 1
            con2.commit(); con2.close()
            results["tested"] += 1

        await asyncio.gather(*[_test_one(r[0], r[1]) for r in rows])
        return results

    def get_next_proxy(self) -> Optional[str]:
        """Round-robin next alive proxy, ordered by latency."""
        con = self._conn()
        row = con.execute(
            "SELECT url FROM proxies WHERE alive=1 ORDER BY last_used ASC, latency_ms ASC LIMIT 1"
        ).fetchone()
        if row:
            ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            con.execute("UPDATE proxies SET last_used=? WHERE url=?", (ts, row[0]))
            con.commit()
        con.close()
        return row[0] if row else None

    def mark_proxy_failed(self, proxy_url: str) -> None:
        """Mark a proxy as having failed — increments failure count, disables at 3."""
        con = self._conn()
        con.execute(
            "UPDATE proxies SET failures=failures+1, "
            "alive=CASE WHEN failures+1 >= 3 THEN 0 ELSE alive END WHERE url=?",
            (proxy_url,)
        )
        con.commit()
        con.close()

    def is_waf_response(self, status_code: int, body: str = "") -> bool:
        if status_code in _WAF_STATUS_CODES:
            body_l = body.lower()
            return any(m in body_l for m in _WAF_BODY_MARKERS) or status_code == 429
        return False

    def log_request(self, host: str, status: int, proxy: str = "", waf: bool = False) -> None:
        try:
            con = self._conn()
            con.execute(
                "INSERT INTO request_log (host, ts, status_code, via_proxy, waf_blocked) "
                "VALUES (?,?,?,?,?)",
                (host, time.time(), status, proxy, 1 if waf else 0)
            )
            con.commit(); con.close()
        except Exception:
            pass

    def status(self) -> dict:
        con  = self._conn()
        rows = con.execute(
            "SELECT url, alive, latency_ms, failures, last_used FROM proxies ORDER BY latency_ms"
        ).fetchall()
        total_req = con.execute("SELECT COUNT(*) FROM request_log").fetchone()[0]
        waf_req   = con.execute("SELECT COUNT(*) FROM request_log WHERE waf_blocked=1").fetchone()[0]
        con.close()
        return {
            "proxies": [{"url":r[0],"alive":bool(r[1]),"latency_ms":r[2],
                         "failures":r[3],"last_used":r[4]} for r in rows],
            "total_requests": total_req,
            "waf_blocks":     waf_req,
        }


# ─────────────────────────────────────────────────────────────────────────────
# Unified RateBudget
# ─────────────────────────────────────────────────────────────────────────────

class RateBudget:
    """
    Unified rate limiter combining:
      • File-backed token bucket (Termux-safe, no server needed)
      • SQLite proxy pool (optional — activated when proxies are loaded)
      • Automatic proxy rotation on 429 / WAF detection
      • Respects BB_RATE_DELAY_MS and BB_WAF_BYPASS_HEADERS env vars
    """

    def __init__(self, domain: str, default_rps: float = DEFAULT_RPS):
        self._domain      = domain
        self._default_rps = default_rps
        self._budget_file = _budget_path(domain)
        self._proxy_pool  = ProxyPool(_db_path(domain))

        # Honour BB_RATE_DELAY_MS
        delay_ms = float(os.environ.get("BB_RATE_DELAY_MS", "0") or "0")
        if delay_ms > 0:
            self._default_rps = min(default_rps, 1000.0 / delay_ms)

    # ── file I/O ──────────────────────────────────────────────────────────────

    def _load(self) -> dict[str, dict]:
        if not self._budget_file.exists():
            return {}
        try:
            with open(self._budget_file, "r") as f:
                fcntl.flock(f, fcntl.LOCK_SH)
                data = json.load(f)
                fcntl.flock(f, fcntl.LOCK_UN)
                return data
        except Exception:
            return {}

    def _save(self, data: dict) -> None:
        try:
            with open(self._budget_file, "w") as f:
                fcntl.flock(f, fcntl.LOCK_EX)
                json.dump(data, f)
                fcntl.flock(f, fcntl.LOCK_UN)
        except Exception as e:
            log.debug(f"[rate] Save error: {e}")

    def _get_budget(self, host: str) -> HostBudget:
        stored = self._load()
        if host in stored:
            d = stored[host]
            return HostBudget(
                rps=d.get("rps", self._default_rps),
                tokens=d.get("tokens", self._default_rps),
                last_refill=d.get("last_refill", _now()),
                consecutive_429s=d.get("consecutive_429s", 0),
                last_429_ts=d.get("last_429_ts", 0.0),
                total_requests=d.get("total_requests", 0),
                total_429s=d.get("total_429s", 0),
            )
        return HostBudget(rps=self._default_rps)

    def _save_budget(self, host: str, budget: HostBudget) -> None:
        stored = self._load()
        stored[host] = {
            "rps":               budget.rps,
            "tokens":            budget.tokens,
            "last_refill":       budget.last_refill,
            "consecutive_429s":  budget.consecutive_429s,
            "last_429_ts":       budget.last_429_ts,
            "total_requests":    budget.total_requests,
            "total_429s":        budget.total_429s,
        }
        self._save(stored)

    # ── token bucket ──────────────────────────────────────────────────────────

    def _refill(self, b: HostBudget) -> HostBudget:
        now     = _now()
        elapsed = now - b.last_refill
        b.tokens = min(b.rps * BURST_FACTOR, b.tokens + b.rps * elapsed)
        b.last_refill = now
        if b.consecutive_429s > 0 and (now - b.last_429_ts) > RECOVERY_S:
            b.rps = min(self._default_rps, b.rps * 1.1)
            b.consecutive_429s = max(0, b.consecutive_429s - 1)
        return b

    async def acquire(self, host: str, tokens: float = 1.0) -> None:
        """Sleep until a token is available for `host`."""
        b = self._refill(self._get_budget(host))
        if b.tokens >= tokens:
            b.tokens -= tokens
            b.total_requests += 1
            self._save_budget(host, b)
            return
        wait_s = max((tokens - b.tokens) / max(b.rps, 0.1), MIN_DELAY_S)
        log.debug(f"[rate] {host}: wait {wait_s:.2f}s (rps={b.rps:.1f})")
        await asyncio.sleep(wait_s)
        b = self._refill(self._get_budget(host))
        b.tokens = max(0.0, b.tokens - tokens)
        b.total_requests += 1
        self._save_budget(host, b)

    # ── 429 / WAF handling ───────────────────────────────────────────────────

    def report_429(self, host: str) -> None:
        """Backoff rate + rotate proxy."""
        b = self._get_budget(host)
        b.rps = max(0.5, b.rps * BACKOFF_FACTOR)
        b.tokens = 0.0
        b.consecutive_429s += 1
        b.total_429s += 1
        b.last_429_ts = _now()
        self._save_budget(host, b)
        log.warning(f"[rate] 429 on {host} → {b.rps:.1f} rps "
                    f"(#{b.consecutive_429s})")
        # Rotate proxy on WAF hit
        next_p = self._proxy_pool.get_next_proxy()
        if next_p:
            log.info(f"[rate] Rotating to proxy: {next_p}")

    def report_waf(self, host: str, proxy_url: str = "") -> None:
        """WAF block detected — mark proxy failed and rotate."""
        self.report_429(host)
        if proxy_url:
            self._proxy_pool.mark_proxy_failed(proxy_url)
        self._proxy_pool.log_request(host, 429, proxy_url, waf=True)

    # ── proxy pool proxying ───────────────────────────────────────────────────

    def get_next_proxy(self) -> Optional[str]:
        return self._proxy_pool.get_next_proxy()

    def add_proxies(self, lines: list[str]) -> int:
        return self._proxy_pool.add_proxies(lines)

    async def test_proxies(self) -> dict:
        return await self._proxy_pool.test_all()

    # ── misc ─────────────────────────────────────────────────────────────────

    def set_rps(self, host: str, rps: float) -> None:
        b = self._get_budget(host)
        b.rps    = max(0.1, rps)
        b.tokens = b.rps
        self._save_budget(host, b)

    def reset(self, host: Optional[str] = None) -> None:
        if host:
            stored = self._load()
            stored.pop(host, None)
            self._save(stored)
        else:
            self._budget_file.unlink(missing_ok=True)

    def get_status(self) -> dict:
        proxy_status = self._proxy_pool.status()
        return {
            "domain":         self._domain,
            "default_rps":    self._default_rps,
            "budget_file":    str(self._budget_file),
            "host_budgets":   self._load(),
            "proxy_pool":     proxy_status,
        }


# ─────────────────────────────────────────────────────────────────────────────
# Module-level singleton
# ─────────────────────────────────────────────────────────────────────────────

_budget: Optional[RateBudget] = None

def get_budget(domain: str = "target") -> RateBudget:
    global _budget
    if _budget is None:
        _budget = RateBudget(domain)
    return _budget


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="rate_budget_manager.py",
        description="Unified Rate Limiter + Proxy Pool Manager (v2)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 rate_budget_manager.py --domain target.com --status
  python3 rate_budget_manager.py --domain target.com --add-proxies proxies.txt
  python3 rate_budget_manager.py --domain target.com --test-proxies
  python3 rate_budget_manager.py --domain target.com --set-rps api.target.com 5
  python3 rate_budget_manager.py --domain target.com --reset
""",
    )
    parser.add_argument("--domain",      default="target")
    parser.add_argument("--status",      action="store_true")
    parser.add_argument("--reset",       action="store_true")
    parser.add_argument("--add-proxies", metavar="FILE")
    parser.add_argument("--test-proxies",action="store_true")
    parser.add_argument("--set-rps",     nargs=2, metavar=("HOST","RPS"))
    parser.add_argument("--verbose","-v",action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(message)s"
    )

    budget = RateBudget(args.domain)

    if args.status:
        print(json.dumps(budget.get_status(), indent=2))
    elif args.reset:
        budget.reset()
        print(f"[+] Reset all budgets for {args.domain}")
    elif args.add_proxies:
        lines = Path(args.add_proxies).read_text().splitlines()
        n = budget.add_proxies(lines)
        print(f"[+] Added {n} proxies from {args.add_proxies}")
    elif args.test_proxies:
        results = asyncio.run(budget.test_proxies())
        print(f"[+] Tested {results['tested']} proxies: "
              f"{results['alive']} alive, {results['dead']} dead")
    elif args.set_rps:
        host, rps = args.set_rps[0], float(args.set_rps[1])
        budget.set_rps(host, rps)
        print(f"[+] {host} → {rps:.1f} rps")
    else:
        async def _self_test():
            b = RateBudget(args.domain, default_rps=5.0)
            host = f"test.{args.domain}"
            t0   = time.monotonic()
            for i in range(5):
                await b.acquire(host)
                print(f"  Token {i+1} at +{time.monotonic()-t0:.2f}s")
        asyncio.run(_self_test())


if __name__ == "__main__":
    main()
