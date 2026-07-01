#!/usr/bin/env python3
"""
subdomain_monitor_alert.py — Real-Time CT Log Watcher & Differential Alerter
=============================================================================
Monitors Certificate Transparency logs for new certificates issued for target
domains and alerts within seconds of issuance — before competitors discover
newly-created subdomains.

Data sources:
  - crt.sh JSON API       (polling, no WebSocket needed — Termux compatible)
  - certspotter API       (secondary CT source for deduplication)
  - Wayback Machine CDX   (for historical baseline on first run)

Differential alerting:
  - On first run, builds a baseline of all known subdomains
  - On subsequent runs, alerts only on NEW subdomains not seen before
  - Persistent state in SQLite (same pattern as subtakeover10.py)
  - Immediate takeover check on newly-discovered subdomains

Alert channels:
  - Terminal (always)
  - Termux notification (if running on Android)
  - Webhook (Slack/Discord/custom) via --webhook

Usage:
  # One-shot check (run from cron or manually)
  python3 subdomain_monitor_alert.py --domain target.com

  # Continuous monitoring (poll every N minutes)
  python3 subdomain_monitor_alert.py --domain target.com --interval 5

  # First run with Wayback baseline
  python3 subdomain_monitor_alert.py --domain target.com --bootstrap

  # With Slack webhook
  python3 subdomain_monitor_alert.py --domain target.com \\
          --webhook https://hooks.slack.com/services/XXX/YYY/ZZZ

For authorized security research on domains you are authorized to test.
"""

import argparse
import asyncio
import json
import logging
import os
import re
import shutil
import sqlite3
import sys
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

log = logging.getLogger("subdomain_monitor")

try:
    import httpx
    HAS_HTTPX = True
except ImportError:
    HAS_HTTPX = False

UA = "Mozilla/5.0 (compatible; SubdomainMonitor/1.0)"

# ─────────────────────────────────────────────────────────────────────────────
# Subdomain validation
# ─────────────────────────────────────────────────────────────────────────────

_SUBDOMAIN_RE = re.compile(
    r'^(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$', re.I
)

def _clean(sub: str) -> Optional[str]:
    s = sub.strip().lower().lstrip("*.")
    if _SUBDOMAIN_RE.match(s) and len(s) < 256:
        return s
    return None


# ─────────────────────────────────────────────────────────────────────────────
# CT Log Queries
# ─────────────────────────────────────────────────────────────────────────────

async def _query_crtsh(
    client: "httpx.AsyncClient",
    domain: str,
    since_ts: Optional[int] = None,
) -> list[str]:
    """Poll crt.sh for certificates containing domain."""
    url = f"https://crt.sh/?q=%.{domain}&output=json"
    try:
        r = await client.get(url, timeout=20.0)
        if r.status_code != 200:
            return []
        entries = r.json()
        subdomains = set()
        for entry in entries:
            # Filter by entry_timestamp if since_ts provided
            if since_ts:
                ts_str = entry.get("entry_timestamp","")
                # Parse and compare — crt.sh returns ISO timestamps
                try:
                    ts = int(datetime.fromisoformat(
                        ts_str.replace("Z","+00:00")
                    ).timestamp())
                    if ts < since_ts:
                        continue
                except Exception:
                    pass
            # name_value may contain multiple CNs separated by \n
            for name in (entry.get("name_value","") or "").split("\n"):
                s = _clean(name)
                if s and domain in s:
                    subdomains.add(s)
        return list(subdomains)
    except Exception as e:
        log.debug(f"[crtsh] {e}")
        return []


async def _query_certspotter(
    client: "httpx.AsyncClient",
    domain: str,
) -> list[str]:
    """Poll certspotter as secondary CT source."""
    url = f"https://api.certspotter.com/v1/issuances?domain={domain}&include_subdomains=true&expand=dns_names"
    try:
        r = await client.get(url, timeout=15.0,
                             headers={"Authorization": ""})
        if r.status_code != 200:
            return []
        entries = r.json()
        subdomains = set()
        for entry in entries:
            for name in entry.get("dns_names", []):
                s = _clean(name)
                if s and domain in s:
                    subdomains.add(s)
        return list(subdomains)
    except Exception as e:
        log.debug(f"[certspotter] {e}")
        return []


async def _query_wayback(
    client: "httpx.AsyncClient",
    domain: str,
) -> list[str]:
    """Bootstrap from Wayback Machine CDX API."""
    url = (
        f"http://web.archive.org/cdx/search/cdx?url=*.{domain}"
        f"&output=json&fl=original&collapse=urlkey&limit=5000"
    )
    try:
        r = await client.get(url, timeout=30.0)
        if r.status_code != 200:
            return []
        subdomains = set()
        for row in r.json()[1:]:    # skip header row
            if row:
                s = _clean(row[0].split("/")[0].split(":")[0])
                if s and domain in s:
                    subdomains.add(s)
        return list(subdomains)
    except Exception as e:
        log.debug(f"[wayback] {e}")
        return []


# ─────────────────────────────────────────────────────────────────────────────
# Takeover Detection
# ─────────────────────────────────────────────────────────────────────────────

# Fingerprints for common dangling CNAME targets (from subtakeover10.py)
TAKEOVER_SIGNATURES = [
    ("github.io",             "There isn't a GitHub Pages site here"),
    ("heroku.com",            "No such app"),
    ("s3.amazonaws.com",      "NoSuchBucket"),
    ("azurewebsites.net",     "404 Web Site not found"),
    ("cloudfront.net",        "ERROR: The request could not be satisfied"),
    ("fastly.net",            "Fastly error: unknown domain"),
    ("ghost.io",              "The thing you were looking for is no longer here"),
    ("shopify.com",           "Sorry, this shop is currently unavailable"),
    ("squarespace.com",       "No Such Account"),
    ("tumblr.com",            "Whatever you were looking for doesn't currently exist"),
    ("pantheon.io",           "The gods are wise"),
    ("readme.io",             "Project doesnt exist"),
    ("zendesk.com",           "Help Center Closed"),
    ("surge.sh",              "project not found"),
    ("bitbucket.io",          "Repository not found"),
]

async def _check_takeover(client: "httpx.AsyncClient", sub: str) -> Optional[str]:
    """Quick takeover check on a newly discovered subdomain."""
    for scheme in ("https", "http"):
        try:
            r = await client.get(f"{scheme}://{sub}/", timeout=8.0,
                                  follow_redirects=True)
            body = r.text[:2000].lower()
            for cname_pattern, error_text in TAKEOVER_SIGNATURES:
                if error_text.lower() in body:
                    return f"Possible takeover via {cname_pattern}: {error_text!r}"
        except Exception:
            pass
    return None


# ─────────────────────────────────────────────────────────────────────────────
# State (SQLite)
# ─────────────────────────────────────────────────────────────────────────────

def _db_path(domain: str) -> Path:
    slug = domain.replace(".", "_")
    return Path(f"./subdomain_monitor_{slug}.db")


def _init_db(db_path: Path) -> sqlite3.Connection:
    con = sqlite3.connect(str(db_path))
    con.execute("""
        CREATE TABLE IF NOT EXISTS subdomains (
            subdomain   TEXT PRIMARY KEY,
            first_seen  INTEGER NOT NULL,
            sources     TEXT    NOT NULL DEFAULT '',
            takeover    TEXT    DEFAULT NULL
        )
    """)
    con.execute("""
        CREATE TABLE IF NOT EXISTS runs (
            run_id      INTEGER PRIMARY KEY AUTOINCREMENT,
            run_ts      INTEGER NOT NULL,
            new_count   INTEGER NOT NULL DEFAULT 0,
            total_count INTEGER NOT NULL DEFAULT 0
        )
    """)
    con.commit()
    return con


def _load_known(con: sqlite3.Connection) -> set:
    return {row[0] for row in con.execute("SELECT subdomain FROM subdomains")}


def _save_new(con: sqlite3.Connection, subdomains: list[str],
              source: str, takeover_map: dict) -> None:
    ts = int(time.time())
    for sub in subdomains:
        takeover = takeover_map.get(sub)
        con.execute("""
            INSERT OR IGNORE INTO subdomains (subdomain, first_seen, sources, takeover)
            VALUES (?, ?, ?, ?)
        """, (sub, ts, source, takeover))
    con.commit()


def _record_run(con: sqlite3.Connection, new_count: int, total_count: int) -> None:
    con.execute(
        "INSERT INTO runs (run_ts, new_count, total_count) VALUES (?, ?, ?)",
        (int(time.time()), new_count, total_count)
    )
    con.commit()


# ─────────────────────────────────────────────────────────────────────────────
# Alert Delivery
# ─────────────────────────────────────────────────────────────────────────────

def _termux_notify(title: str, body: str) -> None:
    """Send Termux notification if available."""
    if shutil.which("termux-notification"):
        try:
            import subprocess
            subprocess.run(
                ["termux-notification", "--title", title,
                 "--content", body, "--priority", "high"],
                timeout=5, capture_output=True
            )
        except Exception:
            pass


async def _send_webhook(
    client:      "httpx.AsyncClient",
    webhook_url: str,
    domain:      str,
    new_subs:    list[str],
    takeovers:   list[str],
) -> None:
    """Send Slack/Discord/custom webhook notification."""
    if not webhook_url:
        return
    takeover_text = (
        f"\n⚠️ *POSSIBLE TAKEOVERS:* {', '.join(takeovers)}" if takeovers else ""
    )
    # Discord/Slack compatible payload
    payload = {
        "text": (
            f"🔍 *Subdomain Monitor — {domain}*\n"
            f"📡 {len(new_subs)} new subdomain(s) discovered\n"
            f"```{chr(10).join(new_subs[:20])}```"
            f"{takeover_text}"
        ),
        "content": (   # Discord format
            f"**Subdomain Monitor — {domain}** | {len(new_subs)} new subdomains"
        ),
        "embeds": [{
            "title":       f"New Subdomains: {domain}",
            "description": "\n".join(new_subs[:20]),
            "color":       0xFF4444 if takeovers else 0x44AAFF,
            "fields":      [{"name":"Takeover Candidates","value":"\n".join(takeovers)}]
                           if takeovers else [],
        }],
    }
    try:
        await client.post(webhook_url, json=payload, timeout=10.0)
        log.info("[monitor] Webhook sent")
    except Exception as e:
        log.warning(f"[monitor] Webhook failed: {e}")


# ─────────────────────────────────────────────────────────────────────────────
# Main Monitor Loop
# ─────────────────────────────────────────────────────────────────────────────

async def run_once(
    domain:      str,
    db_path:     Path,
    webhook_url: str,
    bootstrap:   bool,
    check_takeover: bool,
) -> dict:
    """Single monitor run. Returns summary dict."""
    con = _init_db(db_path)
    known = _load_known(con)
    is_first_run = len(known) == 0

    async with httpx.AsyncClient(
        verify=False, timeout=25.0,
        headers={"User-Agent": UA}
    ) as client:

        # ── Collect subdomains ────────────────────────────────────────────────
        tasks = [
            _query_crtsh(client, domain),
            _query_certspotter(client, domain),
        ]
        if bootstrap or is_first_run:
            tasks.append(_query_wayback(client, domain))

        results = await asyncio.gather(*tasks)
        all_found: set = set()
        for result in results:
            all_found.update(result)

        # Filter to target domain only
        all_found = {s for s in all_found if s.endswith(f".{domain}") or s == domain}

        # ── Identify new subdomains ───────────────────────────────────────────
        new_subs = sorted(all_found - known)

        log.info(
            f"[monitor] {domain}: {len(all_found)} total found, "
            f"{len(new_subs)} new (known={len(known)})"
        )

        # ── Takeover checks on new subdomains ─────────────────────────────────
        takeover_map: dict = {}
        takeover_alerts: list = []
        if check_takeover and new_subs:
            log.info(f"[monitor] Checking {len(new_subs)} new subdomains for takeover...")
            tasks = [_check_takeover(client, sub) for sub in new_subs[:20]]
            takeover_results = await asyncio.gather(*tasks)
            for sub, result in zip(new_subs[:20], takeover_results):
                if result:
                    takeover_map[sub] = result
                    takeover_alerts.append(sub)
                    log.warning(f"[monitor] ⚠️  TAKEOVER CANDIDATE: {sub} — {result}")

        # ── Persist new subdomains ────────────────────────────────────────────
        if new_subs:
            _save_new(con, new_subs, "ct_monitor", takeover_map)

        _record_run(con, len(new_subs), len(all_found))
        con.close()

        # ── Alerts ───────────────────────────────────────────────────────────
        if new_subs and not is_first_run:
            summary = f"{len(new_subs)} new subdomains for {domain}"
            print(f"\n{'='*60}")
            print(f"[ALERT] {summary}")
            for sub in new_subs:
                takeover_note = f" ⚠️ TAKEOVER" if sub in takeover_alerts else ""
                print(f"  + {sub}{takeover_note}")
            print('='*60)

            _termux_notify(f"New subdomains: {domain}", summary)

            if webhook_url:
                await _send_webhook(client, webhook_url, domain, new_subs, takeover_alerts)

        elif is_first_run:
            print(f"\n[monitor] Bootstrap complete: {len(all_found)} subdomains indexed for {domain}")
            print(f"  Database: {db_path}")
        else:
            print(f"\n[monitor] No new subdomains for {domain} ({len(all_found)} known)")

    return {
        "domain":         domain,
        "run_ts":         datetime.now(timezone.utc).isoformat(),
        "total_found":    len(all_found),
        "new_subdomains": new_subs,
        "takeovers":      takeover_alerts,
        "is_bootstrap":   is_first_run,
    }


async def monitor_loop(
    domain:      str,
    interval_m:  int,
    webhook_url: str,
    bootstrap:   bool,
    check_takeover: bool,
    db_path:     Path,
) -> None:
    """Continuous monitoring loop."""
    print(f"[monitor] Starting continuous monitoring: {domain} (interval={interval_m}m)")
    while True:
        try:
            await run_once(domain, db_path, webhook_url, bootstrap, check_takeover)
            bootstrap = False   # only bootstrap on first run
        except Exception as e:
            log.error(f"[monitor] Run error: {e}")
        print(f"[monitor] Next check in {interval_m} minutes...")
        await asyncio.sleep(interval_m * 60)


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────

def main() -> None:
    if not HAS_HTTPX:
        print("[!] httpx required: pip install httpx --break-system-packages")
        sys.exit(1)

    parser = argparse.ArgumentParser(
        prog="subdomain_monitor_alert.py",
        description="Real-Time CT Log Watcher & Differential Subdomain Alerter",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # One-shot check (run from cron every 5 minutes)
  python3 subdomain_monitor_alert.py --domain target.com

  # Continuous monitoring
  python3 subdomain_monitor_alert.py --domain target.com --interval 5

  # First run — build baseline from CT + Wayback
  python3 subdomain_monitor_alert.py --domain target.com --bootstrap

  # With Discord webhook
  python3 subdomain_monitor_alert.py --domain target.com \\
          --webhook https://discord.com/api/webhooks/XXX/YYY

  # Cron (every 5 min):
  # */5 * * * * python3 /path/to/subdomain_monitor_alert.py --domain target.com
""",
    )
    parser.add_argument("--domain",    required=True, help="Target domain to monitor")
    parser.add_argument("--interval",  type=int, default=0,
                        help="Continuous monitoring interval in minutes (0=one-shot)")
    parser.add_argument("--webhook",   default="", help="Webhook URL for alerts")
    parser.add_argument("--bootstrap", action="store_true",
                        help="Build initial baseline from Wayback Machine on first run")
    parser.add_argument("--no-takeover", action="store_true",
                        help="Skip takeover checks on new subdomains")
    parser.add_argument("--db",        default=None, help="Custom SQLite database path")
    parser.add_argument("--verbose","-v", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(message)s", datefmt="%H:%M:%S",
    )

    db_path = Path(args.db) if args.db else _db_path(args.domain)
    check_takeover = not args.no_takeover

    if args.interval > 0:
        asyncio.run(monitor_loop(
            args.domain, args.interval, args.webhook,
            args.bootstrap, check_takeover, db_path
        ))
    else:
        result = asyncio.run(run_once(
            args.domain, db_path, args.webhook,
            args.bootstrap, check_takeover
        ))
        if result["new_subdomains"]:
            sys.exit(0)


if __name__ == "__main__":
    main()
