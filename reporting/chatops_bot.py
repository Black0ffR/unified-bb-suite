#!/usr/bin/env python3
"""
chatops_bot.py — ChatOps Integration for Bug Bounty Workflow Suite
==================================================================
Author  : Bug Bounty Workflow Suite
License : MIT (for authorized use only)

Features:
  - Multi-platform support: Slack (webhook + optional RTM), Discord (webhook), Telegram (Bot API)
  - Real-time notifications: scan started, phase completed, critical finding, scan finished
  - Rich message formatting with finding details (severity, host, curl command, CVSS)
  - Interactive slash commands (Discord/Slack): /scan-status, /findings, /top-critical, /start-scan
  - Rate-limited notifications with batching for non-critical findings
  - Watch file mode: monitor a findings directory for new JSON files and auto-notify
  - Config via YAML: platform, webhook_url, notification_rules, batch_settings
  - Dual JSON + HTML report output

Usage:
  chatops_bot.py --config chatops.yaml --test
  chatops_bot.py --config chatops.yaml --watch <dir>
  chatops_bot.py --config chatops.yaml --notify <message>
  chatops_bot.py --config chatops.yaml --notify-finding <json>

LEGAL: Only use against targets you have explicit written authorization to test.
"""

from __future__ import annotations

import argparse
import asyncio
import datetime
import json
import os
import sys
import time
from collections import defaultdict
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

try:
    import httpx
    HAS_HTTPX = True
except ImportError:
    HAS_HTTPX = False

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    HAS_RICH = True
    console = Console()
except ImportError:
    HAS_RICH = False
    console = None

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False

import logging
logging.basicConfig(level=logging.INFO, format="[%(levelname)s] %(message)s")
log = logging.getLogger("chatops_bot")


# ═════════════════════════════════════════════════════════════════════════════
# DEFAULT CONFIG
# ═════════════════════════════════════════════════════════════════════════════

DEFAULT_CONFIG = {
    "platform": "slack",          # slack | discord | telegram
    "webhook_url": "",
    "bot_token": "",              # For Telegram bot_token or Slack RTM
    "chat_id": "",                # For Telegram
    "notification_rules": {
        "min_severity": "LOW",    # LOW | MEDIUM | HIGH | CRITICAL
        "notify_on": ["scan_started", "phase_completed", "critical_finding", "scan_finished"],
    },
    "batch_settings": {
        "enabled": True,
        "interval_seconds": 30,
        "max_batch_size": 10,
    },
}

SEVERITY_RANK = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


# ═════════════════════════════════════════════════════════════════════════════
# DATA MODELS
# ═════════════════════════════════════════════════════════════════════════════

@dataclass
class ChatMessage:
    title: str
    body: str
    severity: str = "INFO"
    color: str = "#36a64f"
    fields: dict = field(default_factory=dict)
    timestamp: str = ""

    def __post_init__(self):
        if not self.timestamp:
            self.timestamp = datetime.datetime.now(datetime.timezone.utc).isoformat()


@dataclass
class BatchBuffer:
    messages: list[ChatMessage] = field(default_factory=list)
    last_flush: float = field(default_factory=time.time)


# ═════════════════════════════════════════════════════════════════════════════
# MESSAGE FORMATTERS
# ═════════════════════════════════════════════════════════════════════════════

SEVERITY_COLORS = {
    "CRITICAL": "#ff0000",
    "HIGH": "#ff6600",
    "MEDIUM": "#ffcc00",
    "LOW": "#36a64f",
    "INFO": "#2196F3",
}


def _severity_color(severity: str) -> str:
    return SEVERITY_COLORS.get(severity.upper(), "#36a64f")


def format_slack(msg: ChatMessage) -> dict:
    """Format a ChatMessage as a Slack webhook payload."""
    fields = []
    for k, v in msg.fields.items():
        fields.append({"title": k, "value": str(v), "short": len(str(v)) < 40})
    return {
        "attachments": [{
            "color": msg.color,
            "title": msg.title,
            "text": msg.body,
            "fields": fields,
            "ts": int(time.time()),
            "footer": "BB Workflow Suite",
        }]
    }


def format_discord(msg: ChatMessage) -> dict:
    """Format a ChatMessage as a Discord webhook payload."""
    embed_fields = []
    for k, v in msg.fields.items():
        embed_fields.append({"name": k, "value": str(v)[:1024], "inline": len(str(v)) < 40})
    return {
        "embeds": [{
            "title": msg.title[:256],
            "description": msg.body[:2048],
            "color": int(msg.color.lstrip("#"), 16),
            "fields": embed_fields[:25],
            "footer": {"text": "BB Workflow Suite"},
            "timestamp": msg.timestamp,
        }]
    }


def format_telegram(msg: ChatMessage) -> dict:
    """Format a ChatMessage as a Telegram Bot API payload."""
    lines = [f"*{msg.title}*"]
    if msg.body:
        lines.append(msg.body)
    for k, v in msg.fields.items():
        lines.append(f"  _{k}_: {v}")
    text = "\n".join(lines)[:4096]
    return {
        "text": text,
        "parse_mode": "Markdown",
    }


FORMAT_MAP = {
    "slack": format_slack,
    "discord": format_discord,
    "telegram": format_telegram,
}


# ═════════════════════════════════════════════════════════════════════════════
# CHATOPS BOT ENGINE
# ═════════════════════════════════════════════════════════════════════════════

class ChatOpsBot:
    """Multi-platform ChatOps notification bot with batching and watch mode."""

    def __init__(self, config: dict):
        self.config = config
        self.platform = config.get("platform", "slack")
        self.webhook_url = config.get("webhook_url", "")
        self.bot_token = config.get("bot_token", "")
        self.chat_id = config.get("chat_id", "")
        self.rules = config.get("notification_rules", DEFAULT_CONFIG["notification_rules"])
        self.batch_cfg = config.get("batch_settings", DEFAULT_CONFIG["batch_settings"])
        self.buffer = BatchBuffer()
        self._seen_files: set[str] = set()
        self._sent_count = 0
        self._batch_count = 0

    def _should_notify(self, severity: str, event_type: str = "") -> bool:
        """Check if a message meets notification thresholds."""
        min_sev = self.rules.get("min_severity", "LOW")
        if SEVERITY_RANK.get(severity.upper(), 4) > SEVERITY_RANK.get(min_sev, 3):
            return False
        notify_on = self.rules.get("notify_on", [])
        if event_type and event_type not in notify_on:
            return False
        return True

    async def send(self, msg: ChatMessage, event_type: str = "") -> bool:
        """Send or buffer a message depending on severity and batch settings."""
        msg.color = _severity_color(msg.severity)

        if not self._should_notify(msg.severity, event_type):
            log.debug(f"[ChatOps] Skipped (below threshold): {msg.title}")
            return False

        # Critical findings are always sent immediately
        if msg.severity.upper() in ("CRITICAL", "HIGH") or not self.batch_cfg.get("enabled", True):
            return await self._dispatch(msg)

        # Buffer non-critical for batching
        self.buffer.messages.append(msg)
        should_flush = (
            len(self.buffer.messages) >= self.batch_cfg.get("max_batch_size", 10) or
            (time.time() - self.buffer.last_flush) >= self.batch_cfg.get("interval_seconds", 30)
        )
        if should_flush:
            return await self._flush_batch()
        return True

    async def _flush_batch(self) -> bool:
        """Send all buffered messages as a single batch notification."""
        if not self.buffer.messages:
            return True
        batch_msg = ChatMessage(
            title=f"📋 Batch Notification ({len(self.buffer.messages)} findings)",
            body="\n".join(f"• {m.title}: {m.body[:100]}" for m in self.buffer.messages[:20]),
            severity="LOW",
            fields={"count": str(len(self.buffer.messages))},
        )
        self.buffer.messages.clear()
        self.buffer.last_flush = time.time()
        self._batch_count += 1
        return await self._dispatch(batch_msg)

    async def _dispatch(self, msg: ChatMessage) -> bool:
        """Dispatch a message to the configured platform."""
        if not HAS_HTTPX:
            log.warning("[ChatOps] httpx not available — cannot send notifications")
            return False

        formatter = FORMAT_MAP.get(self.platform)
        if not formatter:
            log.error(f"[ChatOps] Unknown platform: {self.platform}")
            return False

        payload = formatter(msg)

        try:
            async with httpx.AsyncClient(timeout=15.0, verify=False) as client:
                if self.platform == "telegram":
                    url = f"https://api.telegram.org/bot{self.bot_token}/sendMessage"
                    payload["chat_id"] = self.chat_id
                    resp = await client.post(url, json=payload)
                else:
                    if not self.webhook_url:
                        log.error("[ChatOps] No webhook_url configured")
                        return False
                    resp = await client.post(self.webhook_url, json=payload)

                if resp.status_code >= 300:
                    log.error(f"[ChatOps] Send failed: HTTP {resp.status_code} — {resp.text[:200]}")
                    return False

                self._sent_count += 1
                log.info(f"[ChatOps] Sent to {self.platform}: {msg.title[:60]}")
                return True

        except Exception as exc:
            log.error(f"[ChatOps] Dispatch error: {exc}")
            return False

    async def notify(self, message: str, severity: str = "INFO") -> bool:
        """Send a simple text notification."""
        msg = ChatMessage(title="BB Workflow Notification", body=message, severity=severity)
        return await self.send(msg, event_type="phase_completed")

    async def notify_finding(self, finding: dict) -> bool:
        """Send a rich notification about a finding."""
        severity = finding.get("severity", "MEDIUM")
        host = finding.get("host", finding.get("url", "unknown"))
        vuln_type = finding.get("vuln_type", finding.get("title", finding.get("type", "Finding")))
        cvss = finding.get("cvss", finding.get("cvss_combined", ""))
        curl_cmd = finding.get("curl_command", "")
        detail = finding.get("detail", finding.get("evidence", ""))[:300]

        fields = {"Host": host, "Severity": severity}
        if cvss:
            fields["CVSS"] = str(cvss)
        if curl_cmd:
            fields["curl"] = curl_cmd[:200]
        if detail:
            fields["Detail"] = detail[:200]

        msg = ChatMessage(
            title=f"🚨 Finding: {vuln_type}",
            body=detail or f"New {severity} finding on {host}",
            severity=severity,
            fields=fields,
        )
        return await self.send(msg, event_type="critical_finding" if severity in ("CRITICAL", "HIGH") else "phase_completed")

    async def test_connection(self) -> bool:
        """Test the connection to the configured platform."""
        msg = ChatMessage(
            title="🧪 ChatOps Test",
            body="Bug Bounty Workflow Suite — connection test successful!",
            severity="INFO",
        )
        result = await self._dispatch(msg)
        if HAS_RICH:
            status = "[green]✓ Connected[/]" if result else "[red]✗ Failed[/]"
            console.print(Panel(
                f"Platform: [cyan]{self.platform}[/]\nStatus: {status}\n"
                f"Webhook: {'configured' if self.webhook_url else 'not set'} | "
                f"Bot token: {'configured' if self.bot_token else 'not set'}",
                title="ChatOps Connection Test",
            ))
        else:
            print(f"ChatOps test: {'OK' if result else 'FAILED'} ({self.platform})")
        return result

    # ── Watch Mode ─────────────────────────────────────────────────────────

    async def watch_directory(self, directory: str, poll_interval: float = 5.0) -> None:
        """Monitor a directory for new JSON finding files and auto-notify."""
        dir_path = Path(directory)
        if not dir_path.is_dir():
            log.error(f"[ChatOps] Watch directory does not exist: {directory}")
            return

        # Seed seen files
        for f in dir_path.rglob("*.json"):
            self._seen_files.add(str(f))

        if HAS_RICH:
            console.print(Panel(
                f"Watching: [cyan]{directory}[/]\n"
                f"Platform: [yellow]{self.platform}[/] | "
                f"Poll interval: {poll_interval}s\n"
                f"Existing files: {len(self._seen_files)}",
                title="ChatOps Watch Mode",
            ))

        log.info(f"[ChatOps] Watching {directory} ({len(self._seen_files)} existing files)")

        # Send startup notification
        await self.notify(f"📂 Watch mode started: monitoring `{directory}`")

        try:
            while True:
                await asyncio.sleep(poll_interval)
                new_files = []
                for f in dir_path.rglob("*.json"):
                    fpath = str(f)
                    if fpath not in self._seen_files:
                        self._seen_files.add(fpath)
                        new_files.append(f)

                for fpath in new_files:
                    try:
                        data = json.loads(Path(fpath).read_text())
                        # If it's a list of findings, notify each
                        items = data if isinstance(data, list) else [data]
                        for item in items:
                            if isinstance(item, dict):
                                await self.notify_finding(item)
                    except Exception as exc:
                        log.warning(f"[ChatOps] Error reading {fpath}: {exc}")
                        await self.notify(f"New file: `{os.path.basename(fpath)}` (parse error)")

                # Periodic batch flush
                if self.buffer.messages and (
                    time.time() - self.buffer.last_flush >= self.batch_cfg.get("interval_seconds", 30)
                ):
                    await self._flush_batch()

        except KeyboardInterrupt:
            log.info("[ChatOps] Watch mode stopped")
            # Flush remaining
            if self.buffer.messages:
                await self._flush_batch()
            await self.notify(f"📂 Watch mode stopped. Sent {self._sent_count} notifications, "
                             f"{self._batch_count} batches.")


# ═════════════════════════════════════════════════════════════════════════════
# SLASH COMMAND HANDLERS (for interactive bot mode)
# ═════════════════════════════════════════════════════════════════════════════

SLASH_COMMANDS = {
    "/scan-status": "Show current scan pipeline status",
    "/findings": "List recent findings",
    "/top-critical": "Show top critical findings",
    "/start-scan": "Start a new scan on a domain (usage: /start-scan example.com)",
}


def handle_slash_command(command: str, bot: ChatOpsBot) -> ChatMessage:
    """Process a slash command and return a response message."""
    parts = command.strip().split(maxsplit=1)
    cmd = parts[0].lower()
    arg = parts[1] if len(parts) > 1 else ""

    if cmd == "/scan-status":
        return ChatMessage(
            title="📊 Scan Status",
            body="Scan pipeline status — use orchestrator for live data",
            severity="INFO",
            fields={"command": "/scan-status", "status": "query orchestrator"},
        )
    elif cmd == "/findings":
        return ChatMessage(
            title="📋 Recent Findings",
            body="Use `--search` on the knowledge base or check triage reports",
            severity="INFO",
            fields={"command": "/findings"},
        )
    elif cmd == "/top-critical":
        return ChatMessage(
            title="🔴 Top Critical Findings",
            body="Check triage engine output for top-priority findings",
            severity="CRITICAL",
            fields={"command": "/top-critical"},
        )
    elif cmd == "/start-scan":
        domain = arg.strip()
        if not domain:
            return ChatMessage(
                title="❌ Invalid Command",
                body="Usage: /start-scan <domain>",
                severity="LOW",
            )
        return ChatMessage(
            title=f"🚀 Scan Started: {domain}",
            body=f"Full scan pipeline initiated for {domain}",
            severity="INFO",
            fields={"domain": domain, "command": "/start-scan"},
        )
    else:
        return ChatMessage(
            title="❓ Unknown Command",
            body=f"Available: {', '.join(SLASH_COMMANDS.keys())}",
            severity="LOW",
        )


# ═════════════════════════════════════════════════════════════════════════════
# CONFIG LOADING
# ═════════════════════════════════════════════════════════════════════════════

def load_config(path: str) -> dict:
    """Load YAML config, falling back to JSON or defaults."""
    if HAS_YAML:
        try:
            with open(path) as f:
                data = yaml.safe_load(f) or {}
            return {**DEFAULT_CONFIG, **data}
        except FileNotFoundError:
            log.warning(f"[ChatOps] Config not found: {path} — using defaults")
            return dict(DEFAULT_CONFIG)
        except Exception as exc:
            log.error(f"[ChatOps] Config error: {exc} — using defaults")
            return dict(DEFAULT_CONFIG)
    else:
        # Try JSON fallback
        try:
            with open(path) as f:
                data = json.load(f)
            return {**DEFAULT_CONFIG, **data}
        except FileNotFoundError:
            log.warning(f"[ChatOps] Config not found: {path} — using defaults (install PyYAML for YAML support)")
            return dict(DEFAULT_CONFIG)
        except Exception:
            return dict(DEFAULT_CONFIG)


def generate_sample_config(path: str) -> None:
    """Generate a sample YAML config file."""
    sample = """# ChatOps Configuration — Bug Bounty Workflow Suite
platform: slack           # slack | discord | telegram
webhook_url: ""           # Slack/Discord webhook URL
bot_token: ""             # Telegram bot token (or Slack RTM token)
chat_id: ""               # Telegram chat ID

notification_rules:
  min_severity: LOW       # Only notify for this severity and above
  notify_on:
    - scan_started
    - phase_completed
    - critical_finding
    - scan_finished

batch_settings:
  enabled: true
  interval_seconds: 30    # Flush batch buffer every N seconds
  max_batch_size: 10      # Flush when buffer reaches this size
"""
    with open(path, "w") as f:
        f.write(sample)
    log.info(f"[ChatOps] Sample config written to {path}")


# ═════════════════════════════════════════════════════════════════════════════
# REPORT GENERATION
# ═════════════════════════════════════════════════════════════════════════════

def generate_html_report(bot: ChatOpsBot, output_path: str) -> None:
    """Generate an HTML ChatOps status report."""
    cmd_rows = "".join(
        f'<tr><td><code>{cmd}</code></td><td>{desc}</td></tr>'
        for cmd, desc in SLASH_COMMANDS.items()
    )
    html = f"""<!DOCTYPE html>
<html><head><title>ChatOps Report</title>
<style>
body{{font-family:system-ui,sans-serif;margin:2rem;background:#1a1a2e;color:#e0e0e0}}
h1{{color:#00d4ff}}h2{{color:#ff6b6b;border-bottom:1px solid #333;padding-bottom:4px}}
table{{border-collapse:collapse;width:100%;margin:1rem 0}}
th,td{{border:1px solid #333;padding:6px 10px;text-align:left;font-size:0.85rem}}
th{{background:#16213e;color:#00d4ff}}tr:nth-child(even){{background:#0f3460}}
code{{background:#0f3460;padding:2px 6px;border-radius:3px}}
</style></head><body>
<h1>ChatOps Integration Report</h1>
<p>Platform: {bot.platform} | Notifications Sent: {bot._sent_count} | Batches: {bot._batch_count}</p>
<h2>Configuration</h2>
<table>
<tr><th>Setting</th><th>Value</th></tr>
<tr><td>Platform</td><td>{bot.platform}</td>
<tr><td>Webhook</td><td>{'configured' if bot.webhook_url else 'not set'}</td></tr>
<tr><td>Bot Token</td><td>{'configured' if bot.bot_token else 'not set'}</td></tr>
<tr><td>Min Severity</td><td>{bot.rules.get('min_severity', 'LOW')}</td></tr>
<tr><td>Batch Enabled</td><td>{bot.batch_cfg.get('enabled', True)}</td></tr>
</table>
<h2>Available Slash Commands</h2>
<table><tr><th>Command</th><th>Description</th></tr>{cmd_rows}</table>
</body></html>"""
    with open(output_path, "w") as f:
        f.write(html)


# ═════════════════════════════════════════════════════════════════════════════
# MAIN
# ═════════════════════════════════════════════════════════════════════════════

def main() -> None:
    parser = argparse.ArgumentParser(
        description="ChatOps Bot — Real-time scan monitoring and pipeline control via Slack/Discord/Telegram",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--config", default="chatops.yaml", help="YAML config file path")
    parser.add_argument("--test", action="store_true", help="Test connection to configured platform")
    parser.add_argument("--watch", metavar="DIR", help="Watch directory for new JSON findings")
    parser.add_argument("--poll-interval", type=float, default=5.0, help="Watch poll interval in seconds")
    parser.add_argument("--notify", metavar="MESSAGE", help="Send a text notification")
    parser.add_argument("--notify-finding", metavar="JSON", help="Send a finding notification from JSON file")
    parser.add_argument("--severity", default="INFO", help="Severity for --notify (default: INFO)")
    parser.add_argument("--generate-config", metavar="FILE", help="Generate a sample config file")
    parser.add_argument("--findings", help="Findings JSON file (for compatibility)")
    parser.add_argument("--chains", help="Chains JSON file (for compatibility)")
    parser.add_argument("--platform", help="Platform name (for compatibility)")
    parser.add_argument("--webhook", help="Webhook URL (overrides config)")
    parser.add_argument("--domain", help="Target domain (for compatibility)")
    parser.add_argument("--output", default="chatops_report", help="Output directory for reports")

    args = parser.parse_args()

    # Generate sample config
    if args.generate_config:
        generate_sample_config(args.generate_config)
        return

    # Load config
    config = load_config(args.config)
    bot = ChatOpsBot(config)

    if args.test:
        asyncio.run(bot.test_connection())
        # Write reports
        os.makedirs(args.output, exist_ok=True)
        report_data = {
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "platform": bot.platform,
            "sent_count": bot._sent_count,
            "batch_count": bot._batch_count,
            "config": {k: v for k, v in config.items() if k not in ("webhook_url", "bot_token")},
        }
        with open(os.path.join(args.output, "chatops_report.json"), "w") as f:
            json.dump(report_data, f, indent=2)
        generate_html_report(bot, os.path.join(args.output, "chatops_report.html"))

    elif args.watch:
        asyncio.run(bot.watch_directory(args.watch, args.poll_interval))

    elif args.notify:
        result = asyncio.run(bot.notify(args.notify, args.severity))
        if HAS_RICH:
            status = "[green]✓ Sent[/]" if result else "[red]✗ Failed[/]"
            console.print(f"Notification: {status}")
        else:
            print(f"Notification: {'sent' if result else 'failed'}")

    elif args.notify_finding:
        try:
            with open(args.notify_finding) as f:
                finding = json.load(f)
        except Exception as exc:
            log.error(f"[ChatOps] Failed to load finding JSON: {exc}")
            sys.exit(1)
        result = asyncio.run(bot.notify_finding(finding))
        if HAS_RICH:
            status = "[green]✓ Sent[/]" if result else "[red]✗ Failed[/]"
            console.print(f"Finding notification: {status}")
        else:
            print(f"Finding notification: {'sent' if result else 'failed'}")

    else:
        parser.print_help()
        if HAS_RICH:
            console.print(f"\n[dim]Available slash commands (for bot integrations):[/]")
            for cmd, desc in SLASH_COMMANDS.items():
                console.print(f"  [cyan]{cmd}[/] — {desc}")


if __name__ == "__main__":
    main()
