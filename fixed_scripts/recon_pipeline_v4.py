#!/usr/bin/env python3
"""
recon_pipeline_v4.py — Bug Bounty Recon Pipeline (Termux-Native Edition)
Zero external dependencies · Python 3.9+ · aarch64/Termux · stdlib-only

Architecture — 8 linear stages with checkpoint/resume:
  [0] Connectivity + CSP fingerprint + connect-src API origin extraction
  [1] JS asset discovery — script tags, Next.js manifests, Vite manifests,
      CRA asset-manifest, inline JSON blobs, __NEXT_DATA__
  [2] Streaming JS fetch — SHA-256 dedup, OOM-guarded, chunk-based parsing
  [3] Param + endpoint extraction — 22 pattern classes (incl. ES6 tpl, URL ctor,
      PostMessage sinks, dynamic imports, GraphQL introspection)
  [4] Baseline + GraphQL introspection — 30+ probes, HEAD→GET fallback
  [5] Smart param fuzzing — JS-extracted-first, confidence-ordered, circuit-breaker,
      POST support, scope-locked, exponential backoff on 429/503
  [6] SSRF candidate analysis — netloc comparison + per-param severity tagging
  [7] JSON report (schema_version=4) + Nuclei templates + 4 aux files

Termux-Specific Hardening:
  - OOM watchdog thread  (RSS > threshold → throttle workers)
  - Adaptive WiFi/mobile rate limiting
  - Checkpoint/resume via atomic JSON state files per stage
  - Streaming chunk regex — never loads full 8MB JS bundle into a single string
  - Circuit breaker — auto-pause domain after N consecutive 429/503 errors

Usage:
  python3 recon_pipeline_v4.py -u https://target.com
  python3 recon_pipeline_v4.py -u https://target.com --fuzz-params
  python3 recon_pipeline_v4.py -u https://target.com --fuzz-params --threads 20
  python3 recon_pipeline_v4.py -u https://target.com --resume
  python3 recon_pipeline_v4.py -u https://target.com --generate-nuclei
  python3 recon_pipeline_v4.py --wordlist > params.txt
  python3 recon_pipeline_v4.py --wordlist-file custom.txt -u https://target.com

Chain:
  python3 recon_pipeline_v4.py -u https://t.com --quiet
  ffuf -u https://t.com/api/FUZZ -w ./recon_out/t.com/endpoints.txt
  ffuf -u https://t.com/app?FUZZ=x -w ./recon_out/t.com/extracted-params.txt
  nuclei -u https://t.com -t ./recon_out/t.com/nuclei-templates/
"""

from __future__ import annotations

import argparse
import base64 as _base64
import concurrent.futures
import dataclasses
import gzip as _gzip_mod
import hashlib
import html as _html
import http.cookiejar
import json
import os
import pathlib
import queue
import re
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib as _zlib_mod
from collections import defaultdict
from typing import Any, Iterator

# ─────────────────────────────────────────────────────────────────────────────
# VERSION
# ─────────────────────────────────────────────────────────────────────────────

SCHEMA_VERSION   = 4
PIPELINE_VERSION = "v4.0.0"

# ─────────────────────────────────────────────────────────────────────────────
# 2026 HIGH-VALUE HIDDEN PARAMETER WORDLIST
# (param_name, category, ssrf_risk: bool, severity: str)
# ─────────────────────────────────────────────────────────────────────────────

PARAM_WORDLIST: list[tuple[str, str, bool, str]] = [

    # ── URL / Redirect (SSRF + Open Redirect) ─────────────────────────────────
    ("url",                  "redirect",  True,  "high"),
    ("uri",                  "redirect",  True,  "high"),
    ("redirect",             "redirect",  True,  "high"),
    ("redirect_uri",         "redirect",  True,  "high"),
    ("redirect_url",         "redirect",  True,  "high"),
    ("return",               "redirect",  True,  "high"),
    ("return_url",           "redirect",  True,  "high"),
    ("returnUrl",            "redirect",  True,  "high"),
    ("returnTo",             "redirect",  True,  "high"),
    ("next",                 "redirect",  True,  "high"),
    ("nextUrl",              "redirect",  True,  "high"),
    ("dest",                 "redirect",  True,  "high"),
    ("destination",          "redirect",  True,  "high"),
    ("target",               "redirect",  True,  "high"),
    ("goto",                 "redirect",  True,  "high"),
    ("go",                   "redirect",  True,  "medium"),
    ("forward",              "redirect",  True,  "high"),
    ("continue",             "redirect",  True,  "medium"),
    ("continueTo",           "redirect",  True,  "high"),
    ("redir",                "redirect",  True,  "high"),
    ("ref",                  "redirect",  True,  "medium"),
    ("referer",              "redirect",  True,  "medium"),
    ("referrer",             "redirect",  True,  "medium"),
    ("link",                 "redirect",  True,  "medium"),
    ("out",                  "redirect",  True,  "medium"),
    ("open",                 "redirect",  True,  "medium"),
    ("view",                 "redirect",  True,  "medium"),
    ("to",                   "redirect",  True,  "medium"),
    ("successUrl",           "redirect",  True,  "high"),
    ("success_url",          "redirect",  True,  "high"),
    ("cancelUrl",            "redirect",  True,  "medium"),
    ("cancel_url",           "redirect",  True,  "medium"),
    ("errorUrl",             "redirect",  True,  "medium"),
    ("error_url",            "redirect",  True,  "medium"),
    ("login_redirect",       "redirect",  True,  "high"),
    ("post_logout_redirect_uri", "redirect", True, "high"),
    ("next_redirect",        "redirect",  True,  "high"),
    ("nuxt_redirect",        "redirect",  True,  "high"),
    ("remix_redirect",       "redirect",  True,  "high"),
    ("saml_redirect",        "redirect",  True,  "high"),
    ("sso_redirect",         "redirect",  True,  "high"),
    ("oauth_redirect",       "redirect",  True,  "high"),
    ("checkout_url",         "redirect",  True,  "high"),
    ("payment_callback",     "redirect",  True,  "high"),
    ("stripe_callback",      "redirect",  True,  "high"),
    ("paypal_return",        "redirect",  True,  "high"),

    # ── SSRF / Proxy / Fetch ──────────────────────────────────────────────────
    ("proxy",                "ssrf",      True,  "critical"),
    ("proxyUrl",             "ssrf",      True,  "critical"),
    ("proxy_url",            "ssrf",      True,  "critical"),
    ("fetch",                "ssrf",      True,  "high"),
    ("fetchUrl",             "ssrf",      True,  "critical"),
    ("request",              "ssrf",      True,  "high"),
    ("endpoint",             "ssrf",      True,  "high"),
    ("api",                  "ssrf",      True,  "high"),
    ("apiUrl",               "ssrf",      True,  "critical"),
    ("api_url",              "ssrf",      True,  "critical"),
    ("backendUrl",           "ssrf",      True,  "critical"),
    ("backend_url",          "ssrf",      True,  "critical"),
    ("host",                 "ssrf",      True,  "high"),
    ("hostname",             "ssrf",      True,  "high"),
    ("domain",               "ssrf",      True,  "high"),
    ("site",                 "ssrf",      True,  "high"),
    ("resource",             "ssrf",      True,  "high"),
    ("origin",               "ssrf",      True,  "high"),
    ("path",                 "ssrf",      True,  "medium"),
    ("page",                 "ssrf",      True,  "medium"),
    ("feed",                 "ssrf",      True,  "medium"),
    ("webhook",              "ssrf",      True,  "critical"),
    ("webhookUrl",           "ssrf",      True,  "critical"),
    ("webhook_url",          "ssrf",      True,  "critical"),
    ("notifyUrl",            "ssrf",      True,  "high"),
    ("notify_url",           "ssrf",      True,  "high"),
    ("pingUrl",              "ssrf",      True,  "high"),
    ("callback",             "ssrf",      True,  "high"),
    ("callbackUrl",          "ssrf",      True,  "critical"),
    ("callback_url",         "ssrf",      True,  "critical"),
    ("service",              "ssrf",      True,  "high"),
    ("serviceUrl",           "ssrf",      True,  "critical"),
    ("remoteUrl",            "ssrf",      True,  "critical"),
    ("remote",               "ssrf",      True,  "high"),
    ("remote_url",           "ssrf",      True,  "critical"),
    ("load",                 "ssrf",      True,  "medium"),
    ("import",               "ssrf",      True,  "high"),
    ("from",                 "ssrf",      True,  "medium"),
    ("source",               "ssrf",      True,  "high"),
    ("image_url",            "ssrf",      True,  "high"),
    ("imageUrl",             "ssrf",      True,  "high"),
    ("img",                  "ssrf",      True,  "medium"),
    ("avatar",               "ssrf",      True,  "medium"),
    ("thumbnail",            "ssrf",      True,  "medium"),
    ("logo",                 "ssrf",      True,  "medium"),
    ("icon",                 "ssrf",      True,  "medium"),
    ("file",                 "ssrf",      True,  "high"),
    ("fileUrl",              "ssrf",      True,  "high"),
    ("file_url",             "ssrf",      True,  "high"),
    ("download",             "ssrf",      True,  "high"),
    ("content",              "ssrf",      True,  "medium"),
    ("document",             "ssrf",      True,  "high"),
    ("doc",                  "ssrf",      True,  "medium"),
    ("pdf",                  "ssrf",      True,  "medium"),
    ("attachment",           "ssrf",      True,  "high"),
    ("template",             "ssrf",      True,  "high"),
    ("templateUrl",          "ssrf",      True,  "critical"),
    ("frame",                "ssrf",      True,  "high"),
    ("iframe",               "ssrf",      True,  "high"),
    ("embed",                "ssrf",      True,  "high"),
    ("include",              "ssrf",      True,  "high"),
    ("git_repo",             "ssrf",      True,  "high"),
    ("repo_url",             "ssrf",      True,  "high"),
    ("clone_url",            "ssrf",      True,  "high"),
    ("archive_url",          "ssrf",      True,  "high"),
    ("mirror_url",           "ssrf",      True,  "critical"),
    ("aws_metadata_url",     "ssrf",      True,  "critical"),
    ("gcp_metadata_url",     "ssrf",      True,  "critical"),
    ("azure_metadata_url",   "ssrf",      True,  "critical"),
    ("vault_addr",           "ssrf",      True,  "critical"),
    ("consul_addr",          "ssrf",      True,  "critical"),
    ("etcd_endpoint",        "ssrf",      True,  "critical"),
    ("k8s_api_server",       "ssrf",      True,  "critical"),
    ("kubeconfig_url",       "ssrf",      True,  "critical"),
    ("eventstream_url",      "ssrf",      True,  "critical"),
    ("ws_url",               "ssrf",      True,  "high"),
    ("wss_url",              "ssrf",      True,  "high"),
    ("socket_url",           "ssrf",      True,  "high"),
    ("graphql_url",          "ssrf",      True,  "high"),
    ("graphql_endpoint",     "ssrf",      True,  "high"),
    ("rpc_url",              "ssrf",      True,  "critical"),

    # ── Debug / Internal Toggle ───────────────────────────────────────────────
    ("debug",                "debug",     False, "medium"),
    ("dbg",                  "debug",     False, "medium"),
    ("trace",                "debug",     False, "medium"),
    ("verbose",              "debug",     False, "low"),
    ("test",                 "debug",     False, "low"),
    ("dev",                  "debug",     False, "medium"),
    ("development",          "debug",     False, "medium"),
    ("preview",              "debug",     False, "medium"),
    ("staging",              "debug",     False, "medium"),
    ("beta",                 "debug",     False, "low"),
    ("alpha",                "debug",     False, "low"),
    ("internal",             "debug",     False, "high"),
    ("mode",                 "debug",     False, "medium"),
    ("env",                  "debug",     False, "medium"),
    ("environment",          "debug",     False, "medium"),
    ("sandbox",              "debug",     False, "medium"),
    ("mock",                 "debug",     False, "medium"),
    ("fake",                 "debug",     False, "low"),
    ("dummy",                "debug",     False, "low"),
    ("log",                  "debug",     False, "low"),
    ("logging",              "debug",     False, "low"),
    ("logLevel",             "debug",     False, "low"),
    ("log_level",            "debug",     False, "low"),
    ("output",               "debug",     False, "low"),
    ("format",               "debug",     False, "low"),
    ("showErrors",           "debug",     False, "medium"),
    ("show_errors",          "debug",     False, "medium"),
    ("displayErrors",        "debug",     False, "medium"),
    ("error",                "debug",     False, "low"),
    ("errors",               "debug",     False, "low"),
    ("exception",            "debug",     False, "medium"),
    ("profiling",            "debug",     False, "medium"),
    ("profile",              "debug",     False, "medium"),
    ("inspect",              "debug",     False, "medium"),
    ("dump",                 "debug",     False, "medium"),
    ("export",               "debug",     False, "medium"),
    ("noCache",              "debug",     False, "low"),
    ("no_cache",             "debug",     False, "low"),
    ("nocache",              "debug",     False, "low"),
    ("bypass",               "debug",     False, "high"),
    ("skip",                 "debug",     False, "medium"),
    ("override",             "debug",     False, "high"),
    ("force",                "debug",     False, "medium"),
    ("forceRefresh",         "debug",     False, "low"),
    ("refresh",              "debug",     False, "low"),
    ("ai_prompt",            "debug",     False, "high"),
    ("ai_context",           "debug",     False, "high"),
    ("ai_model",             "debug",     False, "medium"),
    ("agent_tool",           "debug",     False, "high"),
    ("agent_memory",         "debug",     False, "high"),
    ("mcp_server",           "debug",     False, "high"),
    ("acp_session",          "debug",     False, "high"),

    # ── Identity / IDOR ───────────────────────────────────────────────────────
    ("id",                   "idor",      False, "high"),
    ("userId",               "idor",      False, "high"),
    ("user_id",              "idor",      False, "high"),
    ("uid",                  "idor",      False, "high"),
    ("account",              "idor",      False, "high"),
    ("accountId",            "idor",      False, "high"),
    ("account_id",           "idor",      False, "high"),
    ("orgId",                "idor",      False, "high"),
    ("org_id",               "idor",      False, "high"),
    ("organizationId",       "idor",      False, "high"),
    ("organization_id",      "idor",      False, "high"),
    ("teamId",               "idor",      False, "high"),
    ("team_id",              "idor",      False, "high"),
    ("groupId",              "idor",      False, "high"),
    ("group_id",             "idor",      False, "high"),
    ("customerId",           "idor",      False, "high"),
    ("customer_id",          "idor",      False, "high"),
    ("tenantId",             "idor",      False, "high"),
    ("tenant_id",            "idor",      False, "high"),
    ("projectId",            "idor",      False, "high"),
    ("project_id",           "idor",      False, "high"),
    ("resourceId",           "idor",      False, "high"),
    ("resource_id",          "idor",      False, "high"),
    ("objectId",             "idor",      False, "high"),
    ("object_id",            "idor",      False, "high"),
    ("workspaceId",          "idor",      False, "high"),
    ("workspace_id",         "idor",      False, "high"),
    ("memberId",             "idor",      False, "high"),
    ("member_id",            "idor",      False, "high"),
    ("sessionId",            "idor",      False, "high"),
    ("session_id",           "idor",      False, "high"),
    ("sid",                  "idor",      False, "high"),
    ("ref",                  "idor",      False, "medium"),
    ("hash",                 "idor",      False, "medium"),
    ("code",                 "idor",      False, "high"),
    ("invite",               "idor",      False, "high"),
    ("inviteCode",           "idor",      False, "high"),
    ("invite_code",          "idor",      False, "high"),
    ("coupon",               "idor",      False, "medium"),
    ("voucher",              "idor",      False, "medium"),
    ("promo",                "idor",      False, "medium"),
    ("promoCode",            "idor",      False, "medium"),
    ("promo_code",           "idor",      False, "medium"),
    ("accessCode",           "idor",      False, "high"),
    ("access_code",          "idor",      False, "high"),
    ("aws_account_id",       "idor",      False, "critical"),
    ("gcp_project_id",       "idor",      False, "critical"),
    ("azure_subscription_id","idor",      False, "critical"),
    ("cognito_user_id",      "idor",      False, "high"),
    ("iam_role_arn",         "idor",      False, "critical"),
    ("lambda_function_name", "idor",      False, "high"),

    # ── Privilege Escalation / Role ───────────────────────────────────────────
    ("role",                 "privesc",   False, "high"),
    ("roles",                "privesc",   False, "high"),
    ("admin",                "privesc",   False, "high"),
    ("isAdmin",              "privesc",   False, "critical"),
    ("is_admin",             "privesc",   False, "critical"),
    ("superuser",            "privesc",   False, "critical"),
    ("super",                "privesc",   False, "high"),
    ("privilege",            "privesc",   False, "high"),
    ("privileges",           "privesc",   False, "high"),
    ("permission",           "privesc",   False, "high"),
    ("permissions",          "privesc",   False, "high"),
    ("scope",                "privesc",   False, "high"),
    ("scopes",               "privesc",   False, "high"),
    ("access",               "privesc",   False, "high"),
    ("accessLevel",          "privesc",   False, "high"),
    ("access_level",         "privesc",   False, "high"),
    ("tier",                 "privesc",   False, "high"),
    ("plan",                 "privesc",   False, "high"),
    ("planId",               "privesc",   False, "high"),
    ("plan_id",              "privesc",   False, "high"),
    ("subscription",         "privesc",   False, "high"),
    ("subscriptionId",       "privesc",   False, "high"),
    ("subscription_id",      "privesc",   False, "high"),
    ("enterprise",           "privesc",   False, "high"),
    ("feature",              "privesc",   False, "medium"),
    ("features",             "privesc",   False, "medium"),
    ("flag",                 "privesc",   False, "medium"),
    ("flags",                "privesc",   False, "medium"),
    ("enabled",              "privesc",   False, "medium"),
    ("disabled",             "privesc",   False, "medium"),
    ("override",             "privesc",   False, "high"),
    ("type",                 "privesc",   False, "medium"),
    ("userType",             "privesc",   False, "high"),
    ("user_type",            "privesc",   False, "high"),
    ("accountType",          "privesc",   False, "high"),
    ("account_type",         "privesc",   False, "high"),
    ("impersonate",          "privesc",   False, "critical"),
    ("as_user",              "privesc",   False, "critical"),
    ("switch_user",          "privesc",   False, "critical"),

    # ── Injection Surface (XSS / SQLi / SSTI / RCE) ───────────────────────────
    ("q",                    "injection", False, "high"),
    ("query",                "injection", False, "high"),
    ("search",               "injection", False, "high"),
    ("s",                    "injection", False, "medium"),
    ("keyword",              "injection", False, "high"),
    ("keywords",             "injection", False, "high"),
    ("term",                 "injection", False, "high"),
    ("terms",                "injection", False, "high"),
    ("text",                 "injection", False, "high"),
    ("message",              "injection", False, "high"),
    ("msg",                  "injection", False, "high"),
    ("body",                 "injection", False, "high"),
    ("comment",              "injection", False, "high"),
    ("input",                "injection", False, "high"),
    ("data",                 "injection", False, "high"),
    ("value",                "injection", False, "medium"),
    ("val",                  "injection", False, "medium"),
    ("name",                 "injection", False, "medium"),
    ("title",                "injection", False, "medium"),
    ("description",          "injection", False, "medium"),
    ("label",                "injection", False, "medium"),
    ("subject",              "injection", False, "high"),
    ("payload",              "injection", False, "critical"),
    ("action",               "injection", False, "high"),
    ("cmd",                  "injection", False, "critical"),
    ("command",              "injection", False, "critical"),
    ("exec",                 "injection", False, "critical"),
    ("execute",              "injection", False, "critical"),
    ("run",                  "injection", False, "critical"),
    ("eval",                 "injection", False, "critical"),
    ("expr",                 "injection", False, "high"),
    ("expression",           "injection", False, "high"),
    ("script",               "injection", False, "critical"),
    ("filter",               "injection", False, "high"),
    ("where",                "injection", False, "high"),
    ("conditions",           "injection", False, "high"),
    ("sql",                  "injection", False, "critical"),
    ("order",                "injection", False, "high"),
    ("orderBy",              "injection", False, "high"),
    ("order_by",             "injection", False, "high"),
    ("sort",                 "injection", False, "high"),
    ("sortBy",               "injection", False, "high"),
    ("sort_by",              "injection", False, "high"),
    ("dir",                  "injection", False, "medium"),
    ("direction",            "injection", False, "medium"),
    ("group",                "injection", False, "high"),
    ("groupBy",              "injection", False, "high"),
    ("group_by",             "injection", False, "high"),
    ("limit",                "injection", False, "medium"),
    ("offset",               "injection", False, "medium"),
    ("fields",               "injection", False, "high"),
    ("expand",               "injection", False, "high"),
    ("select",               "injection", False, "high"),
    ("columns",              "injection", False, "high"),
    ("column",               "injection", False, "high"),
    ("table",                "injection", False, "critical"),
    ("schema",               "injection", False, "critical"),

    # ── Path Traversal / LFI ──────────────────────────────────────────────────
    ("filename",             "traversal", False, "high"),
    ("filepath",             "traversal", False, "high"),
    ("file_path",            "traversal", False, "high"),
    ("directory",            "traversal", False, "high"),
    ("folder",               "traversal", False, "high"),
    ("root",                 "traversal", False, "critical"),
    ("base",                 "traversal", False, "high"),
    ("basePath",             "traversal", False, "high"),
    ("base_path",            "traversal", False, "high"),
    ("prefix",               "traversal", False, "medium"),
    ("suffix",               "traversal", False, "medium"),
    ("ext",                  "traversal", False, "medium"),
    ("extension",            "traversal", False, "medium"),
    ("template",             "traversal", False, "high"),
    ("layout",               "traversal", False, "high"),
    ("theme",                "traversal", False, "high"),
    ("lang",                 "traversal", False, "medium"),
    ("language",             "traversal", False, "medium"),
    ("locale",               "traversal", False, "medium"),
    ("config",               "traversal", False, "high"),
    ("conf",                 "traversal", False, "high"),
    ("setting",              "traversal", False, "high"),
    ("settings",             "traversal", False, "high"),
    ("module",               "traversal", False, "high"),
    ("plugin",               "traversal", False, "high"),
    ("component",            "traversal", False, "medium"),
    ("widget",               "traversal", False, "medium"),
    ("section",              "traversal", False, "medium"),
    ("step",                 "traversal", False, "medium"),
    ("tab",                  "traversal", False, "low"),
    ("panel",                "traversal", False, "medium"),

    # ── Cache / CDN Control ───────────────────────────────────────────────────
    ("cache",                "cache",     False, "low"),
    ("cacheKey",             "cache",     False, "medium"),
    ("cache_key",            "cache",     False, "medium"),
    ("cacheBuster",          "cache",     False, "low"),
    ("cb",                   "cache",     False, "low"),
    ("v",                    "cache",     False, "low"),
    ("version",              "cache",     False, "low"),
    ("rev",                  "cache",     False, "low"),
    ("revision",             "cache",     False, "low"),
    ("ts",                   "cache",     False, "low"),
    ("timestamp",            "cache",     False, "low"),
    ("t",                    "cache",     False, "low"),
    ("ttl",                  "cache",     False, "medium"),
    ("maxAge",               "cache",     False, "low"),
    ("max_age",              "cache",     False, "low"),
    ("expires",              "cache",     False, "low"),
    ("nocache",              "cache",     False, "low"),
    ("noCache",              "cache",     False, "low"),
    ("purge",                "cache",     False, "medium"),
    ("flush",                "cache",     False, "medium"),
    ("fresh",                "cache",     False, "low"),
    ("revalidate",           "cache",     False, "low"),
    ("vary",                 "cache",     False, "low"),
    ("edge",                 "cache",     False, "medium"),
    ("cdn",                  "cache",     False, "medium"),
    ("bust",                 "cache",     False, "low"),
    ("_",                    "cache",     False, "low"),
    ("__ts",                 "cache",     False, "low"),
    ("_nocache",             "cache",     False, "low"),
    ("_cb",                  "cache",     False, "low"),

    # ── Auth / Token ──────────────────────────────────────────────────────────
    ("token",                "auth",      False, "critical"),
    ("access_token",         "auth",      False, "critical"),
    ("accessToken",          "auth",      False, "critical"),
    ("auth",                 "auth",      False, "high"),
    ("auth_token",           "auth",      False, "critical"),
    ("authToken",            "auth",      False, "critical"),
    ("api_key",              "auth",      False, "critical"),
    ("apiKey",               "auth",      False, "critical"),
    ("key",                  "auth",      False, "critical"),
    ("secret",               "auth",      False, "critical"),
    ("api_secret",           "auth",      False, "critical"),
    ("client_id",            "auth",      False, "high"),
    ("client_secret",        "auth",      False, "critical"),
    ("bearer",               "auth",      False, "critical"),
    ("jwt",                  "auth",      False, "critical"),
    ("session",              "auth",      False, "high"),
    ("sessionToken",         "auth",      False, "critical"),
    ("session_token",        "auth",      False, "critical"),
    ("csrfToken",            "auth",      False, "high"),
    ("csrf",                 "auth",      False, "high"),
    ("xsrf",                 "auth",      False, "high"),
    ("nonce",                "auth",      False, "high"),
    ("state",                "auth",      False, "high"),
    ("code",                 "auth",      False, "high"),
    ("otp",                  "auth",      False, "high"),
    ("mfa",                  "auth",      False, "high"),
    ("totp",                 "auth",      False, "high"),
    ("password",             "auth",      False, "critical"),
    ("passwd",               "auth",      False, "critical"),
    ("pass",                 "auth",      False, "critical"),
    ("pin",                  "auth",      False, "critical"),
    ("credential",           "auth",      False, "critical"),
    ("credentials",          "auth",      False, "critical"),
    ("signature",            "auth",      False, "high"),
    ("sig",                  "auth",      False, "high"),
    ("hmac",                 "auth",      False, "high"),
    ("passkey_challenge",    "auth",      False, "high"),
    ("webauthn_credential",  "auth",      False, "high"),
    ("magic_link_token",     "auth",      False, "critical"),
    ("device_trust_token",   "auth",      False, "critical"),
    ("aws_session_token",    "auth",      False, "critical"),
    ("cognito_id_token",     "auth",      False, "critical"),
    ("cognito_access_token", "auth",      False, "critical"),
    ("cognito_refresh_token","auth",      False, "critical"),
    ("firebase_id_token",    "auth",      False, "critical"),
    ("gcp_access_token",     "auth",      False, "critical"),
    ("azure_access_token",   "auth",      False, "critical"),

    # ── Business Logic / Payment ──────────────────────────────────────────────
    ("price",                "bizlogic",  False, "high"),
    ("amount",               "bizlogic",  False, "high"),
    ("total",                "bizlogic",  False, "high"),
    ("cost",                 "bizlogic",  False, "high"),
    ("fee",                  "bizlogic",  False, "high"),
    ("discount",             "bizlogic",  False, "high"),
    ("coupon",               "bizlogic",  False, "medium"),
    ("promo",                "bizlogic",  False, "medium"),
    ("credit",               "bizlogic",  False, "high"),
    ("balance",              "bizlogic",  False, "high"),
    ("currency",             "bizlogic",  False, "medium"),
    ("quantity",             "bizlogic",  False, "high"),
    ("qty",                  "bizlogic",  False, "high"),
    ("count",                "bizlogic",  False, "medium"),
    ("number",               "bizlogic",  False, "medium"),
    ("num",                  "bizlogic",  False, "medium"),
    ("rate",                 "bizlogic",  False, "high"),
    ("free",                 "bizlogic",  False, "high"),
    ("trial",                "bizlogic",  False, "high"),
    ("trialDays",            "bizlogic",  False, "high"),
    ("trial_days",           "bizlogic",  False, "high"),
    ("expire",               "bizlogic",  False, "medium"),
    ("expiry",               "bizlogic",  False, "medium"),
    ("expiresAt",            "bizlogic",  False, "medium"),
    ("expires_at",           "bizlogic",  False, "medium"),
    ("validity",             "bizlogic",  False, "medium"),
    ("period",               "bizlogic",  False, "medium"),
    ("duration",             "bizlogic",  False, "medium"),
    ("billing",              "bizlogic",  False, "high"),
    ("invoice",              "bizlogic",  False, "high"),
    ("orderId",              "bizlogic",  False, "high"),
    ("order_id",             "bizlogic",  False, "high"),
    ("transactionId",        "bizlogic",  False, "high"),
    ("transaction_id",       "bizlogic",  False, "high"),
    ("paymentId",            "bizlogic",  False, "high"),
    ("payment_id",           "bizlogic",  False, "high"),
    ("stripeToken",          "bizlogic",  False, "critical"),
    ("stripe_token",         "bizlogic",  False, "critical"),
    ("cardToken",            "bizlogic",  False, "critical"),
    ("card_token",           "bizlogic",  False, "critical"),
    ("refundId",             "bizlogic",  False, "high"),
    ("refund_id",            "bizlogic",  False, "high"),
    ("chargeId",             "bizlogic",  False, "high"),
    ("charge_id",            "bizlogic",  False, "high"),
    ("wallet_address",       "bizlogic",  False, "critical"),
    ("private_key",          "bizlogic",  False, "critical"),
    ("mnemonic",             "bizlogic",  False, "critical"),
    ("seed_phrase",          "bizlogic",  False, "critical"),
    ("gas_price",            "bizlogic",  False, "high"),
    ("chain_id",             "bizlogic",  False, "medium"),
    ("contract_address",     "bizlogic",  False, "high"),

    # ── 2026 AI/LLM-Specific Params ──────────────────────────────────────────
    ("model",                "ai",        False, "high"),
    ("modelId",              "ai",        False, "high"),
    ("model_id",             "ai",        False, "high"),
    ("modelVersion",         "ai",        False, "medium"),
    ("model_version",        "ai",        False, "medium"),
    ("provider",             "ai",        False, "high"),
    ("llm",                  "ai",        False, "high"),
    ("llmProvider",          "ai",        False, "high"),
    ("llm_provider",         "ai",        False, "high"),
    ("agent",                "ai",        False, "high"),
    ("agentId",              "ai",        False, "high"),
    ("agent_id",             "ai",        False, "high"),
    ("prompt",               "ai",        False, "critical"),
    ("system",               "ai",        False, "high"),
    ("systemPrompt",         "ai",        False, "critical"),
    ("system_prompt",        "ai",        False, "critical"),
    ("instructions",         "ai",        False, "high"),
    ("persona",              "ai",        False, "high"),
    ("context",              "ai",        False, "high"),
    ("history",              "ai",        False, "high"),
    ("conversation",         "ai",        False, "high"),
    ("conversationId",       "ai",        False, "high"),
    ("conversation_id",      "ai",        False, "high"),
    ("stream",               "ai",        False, "medium"),
    ("streaming",            "ai",        False, "medium"),
    ("tokens",               "ai",        False, "medium"),
    ("maxTokens",            "ai",        False, "medium"),
    ("max_tokens",           "ai",        False, "medium"),
    ("temperature",          "ai",        False, "medium"),
    ("topP",                 "ai",        False, "medium"),
    ("top_p",                "ai",        False, "medium"),
    ("topK",                 "ai",        False, "medium"),
    ("top_k",                "ai",        False, "medium"),
    ("stopSequence",         "ai",        False, "medium"),
    ("stop_sequence",        "ai",        False, "medium"),
    ("guardrails",           "ai",        False, "high"),
    ("guardrailId",          "ai",        False, "high"),
    ("guardrail_id",         "ai",        False, "high"),
    ("safety",               "ai",        False, "high"),
    ("safetySettings",       "ai",        False, "high"),
    ("safety_settings",      "ai",        False, "high"),
    ("jailbreak",            "ai",        False, "critical"),
    ("bypass_safety",        "ai",        False, "critical"),
    ("unsafe",               "ai",        False, "critical"),
    ("tool",                 "ai",        False, "high"),
    ("tools",                "ai",        False, "high"),
    ("toolUse",              "ai",        False, "high"),
    ("tool_use",             "ai",        False, "high"),
    ("functionCall",         "ai",        False, "high"),
    ("function_call",        "ai",        False, "high"),
    ("mcpServer",            "ai",        False, "high"),
    ("mcp_server",           "ai",        False, "high"),
    ("rag",                  "ai",        False, "high"),
    ("ragContext",           "ai",        False, "high"),
    ("knowledge_base",       "ai",        False, "high"),
    ("knowledgeBaseId",      "ai",        False, "high"),
    ("embedding",            "ai",        False, "medium"),
    ("embeddingModel",       "ai",        False, "medium"),
    ("vectorStore",          "ai",        False, "high"),
    ("vector_store",         "ai",        False, "high"),
    ("indexId",              "ai",        False, "high"),
    ("index_id",             "ai",        False, "high"),
    ("bedrockAgent",         "ai",        False, "high"),
    ("bedrock_agent",        "ai",        False, "high"),
    ("bedrock_model_id",     "ai",        False, "high"),
    ("invoke",               "ai",        False, "high"),
    ("invokeUrl",            "ai",        True,  "critical"),
    ("autonomy",             "ai",        False, "high"),
    ("autopilot",            "ai",        False, "high"),
    ("hooks",                "ai",        False, "high"),
    ("hookUrl",              "ai",        True,  "critical"),
    ("hook_url",             "ai",        True,  "critical"),
    ("specPath",             "ai",        True,  "high"),
    ("spec_path",            "ai",        True,  "high"),
    ("mcp",                  "ai",        False, "high"),
    ("mcpUrl",               "ai",        True,  "critical"),
    ("mcp_url",              "ai",        True,  "critical"),
    ("langchainModel",       "ai",        False, "high"),
    ("langchainPrompt",      "ai",        False, "critical"),
    ("langchainMemory",      "ai",        False, "high"),
    ("langchainTool",        "ai",        False, "high"),
    ("crewAITask",           "ai",        False, "high"),
    ("crewAIAgent",          "ai",        False, "high"),
    ("autoGenAgent",         "ai",        False, "high"),
    ("autoGenConfig",        "ai",        False, "high"),

    # ── GraphQL-Specific ──────────────────────────────────────────────────────
    ("query",                "graphql",   False, "high"),
    ("mutation",             "graphql",   False, "high"),
    ("subscription",         "graphql",   False, "high"),
    ("operationName",        "graphql",   False, "medium"),
    ("operation_name",       "graphql",   False, "medium"),
    ("variables",            "graphql",   False, "high"),
    ("extensions",           "graphql",   False, "high"),
    ("introspection",        "graphql",   False, "high"),
    ("persisted",            "graphql",   False, "medium"),
    ("documentId",           "graphql",   False, "medium"),
    ("document_id",          "graphql",   False, "medium"),
    ("queryId",              "graphql",   False, "medium"),
    ("query_id",             "graphql",   False, "medium"),
    ("queryHash",            "graphql",   False, "medium"),

    # ── Webhook / Event System ─────────────────────────────────────────────────
    ("event",                "webhook",   False, "medium"),
    ("eventType",            "webhook",   False, "medium"),
    ("event_type",           "webhook",   False, "medium"),
    ("eventId",              "webhook",   False, "medium"),
    ("event_id",             "webhook",   False, "medium"),
    ("handler",              "webhook",   True,  "critical"),
    ("handlerUrl",           "webhook",   True,  "critical"),
    ("listener",             "webhook",   True,  "high"),
    ("listenerUrl",          "webhook",   True,  "critical"),
    ("sink",                 "webhook",   True,  "critical"),
    ("sinkUrl",              "webhook",   True,  "critical"),
    ("targetUrl",            "webhook",   True,  "critical"),
    ("notificationUrl",      "webhook",   True,  "critical"),
    ("notification_url",     "webhook",   True,  "critical"),
    ("reportUrl",            "webhook",   True,  "high"),
    ("report_url",           "webhook",   True,  "high"),
    ("alertUrl",             "webhook",   True,  "high"),
    ("alert_url",            "webhook",   True,  "high"),
    ("subscribeUrl",         "webhook",   True,  "critical"),
    ("subscribe_url",        "webhook",   True,  "critical"),
    ("publishUrl",           "webhook",   True,  "critical"),
    ("publish_url",          "webhook",   True,  "critical"),
    ("pushUrl",              "webhook",   True,  "critical"),
    ("push_url",             "webhook",   True,  "critical"),
    ("deliveryUrl",          "webhook",   True,  "critical"),
    ("delivery_url",         "webhook",   True,  "critical"),
    ("receiveUrl",           "webhook",   True,  "critical"),
    ("receive_url",          "webhook",   True,  "critical"),

    # ── Infrastructure / Cloud ────────────────────────────────────────────────
    ("region",               "cloud",     False, "medium"),
    ("zone",                 "cloud",     False, "medium"),
    ("bucket",               "cloud",     True,  "critical"),
    ("bucketName",           "cloud",     True,  "critical"),
    ("bucket_name",          "cloud",     True,  "critical"),
    ("s3Bucket",             "cloud",     True,  "critical"),
    ("s3_bucket",            "cloud",     True,  "critical"),
    ("s3Key",                "cloud",     False, "high"),
    ("s3_key",               "cloud",     False, "high"),
    ("blobContainer",        "cloud",     True,  "critical"),
    ("blob_container",       "cloud",     True,  "critical"),
    ("storageAccount",       "cloud",     True,  "critical"),
    ("storage_account",      "cloud",     True,  "critical"),
    ("roleArn",              "cloud",     False, "critical"),
    ("role_arn",             "cloud",     False, "critical"),
    ("iamRole",              "cloud",     False, "critical"),
    ("iam_role",             "cloud",     False, "critical"),
    ("functionName",         "cloud",     False, "high"),
    ("function_name",        "cloud",     False, "high"),
    ("lambdaArn",            "cloud",     False, "high"),
    ("lambda_arn",           "cloud",     False, "high"),
    ("queue",                "cloud",     False, "high"),
    ("queueUrl",             "cloud",     True,  "critical"),
    ("queue_url",            "cloud",     True,  "critical"),
    ("topic",                "cloud",     False, "high"),
    ("topicArn",             "cloud",     False, "high"),
    ("topic_arn",            "cloud",     False, "high"),
    ("cluster",              "cloud",     False, "high"),
    ("namespace",            "cloud",     False, "high"),
    ("container",            "cloud",     False, "medium"),
    ("image",                "cloud",     False, "medium"),
    ("registry",             "cloud",     True,  "high"),
    ("registryUrl",          "cloud",     True,  "critical"),
    ("registry_url",         "cloud",     True,  "critical"),
    ("vpcId",                "cloud",     False, "high"),
    ("vpc_id",               "cloud",     False, "high"),
    ("subnetId",             "cloud",     False, "medium"),
    ("subnet_id",            "cloud",     False, "medium"),
    ("securityGroup",        "cloud",     False, "high"),
    ("security_group",       "cloud",     False, "high"),
    ("k8s_namespace",        "cloud",     False, "high"),
    ("k8s_service",          "cloud",     False, "high"),
    ("k8s_secret",           "cloud",     False, "critical"),
    ("vault_path",           "cloud",     False, "critical"),
    ("vault_token",          "cloud",     False, "critical"),
    ("vault_policy",         "cloud",     False, "critical"),
    ("vault_role",           "cloud",     False, "critical"),
    ("terraform_state",      "cloud",     False, "critical"),
    ("pulumi_stack",         "cloud",     False, "critical"),
]

# ─────────────────────────────────────────────────────────────────────────────
# JS EXTRACTION PATTERNS — 22 pattern classes
# ─────────────────────────────────────────────────────────────────────────────

JS_PATTERNS: list[tuple[str, re.Pattern | None]] = [
    # 1. fetch / axios / got / ky / wretch / superagent
    ("api_call", re.compile(
        r'(?:fetch|wretch|got|ky|superagent|request)\s*\(\s*[\'"`]((?:https?://|/)[^\'"` \t\n]{2,300})[\'"`]'
        r'|(?:axios|http(?:Client)?|\$|jQuery|superagent)\.(?:get|post|put|patch|delete|head|options|request|send)'
        r'\s*\(\s*[\'"`]((?:https?://|/)[^\'"` \t\n]{2,300})[\'"`]',
        re.I
    )),
    # 2. XHR .open()
    ("xhr_open", re.compile(
        r'\.open\s*\(\s*[\'"`](?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)[\'"`]\s*,'
        r'\s*[\'"`]((?:https?://|/)[^\'"` \t\n]{2,300})[\'"`]',
        re.I
    )),
    # 3. JSON key-value pairs with URL-like values
    ("json_kv", re.compile(
        r'[\'"](?:url|endpoint|api|apiUrl|apiEndpoint|baseUrl|baseURL|basePath|path|route|routes'
        r'|callback|callbackUrl|redirect|redirectUrl|returnUrl|successUrl|cancelUrl|errorUrl'
        r'|webhookUrl|notifyUrl|pingUrl|uri|resource|service|serviceUrl|proxyUrl|remoteUrl'
        r'|fetchUrl|requestUrl|gatewayUrl|backendUrl|origin|host(?:name)?)[\'"]'
        r'[\s:]+[\'"`]((?:https?://|/)[^\'"` \t\n,;]{2,300})[\'"`]',
        re.I
    )),
    # 4. TypeScript/JS unquoted object literal keys
    ("ts_kv", re.compile(
        r'\b(?:url|endpoint|api(?:Url|Endpoint|Base)|baseUrl|baseURL|basePath|apiPath'
        r'|serviceUrl|proxyUrl|gatewayUrl|backendUrl|remoteUrl|fetchUrl|webhookUrl'
        r'|callbackUrl|redirectUrl)\s*:\s*[\'"`]((?:https?://|/)[^\'"` \t\n,;]{2,300})[\'"`]',
        re.I
    )),
    # 5. API path literals /api/v* style
    ("api_path", re.compile(
        r'''(?<=[\'"`\s=:,(\[{])(\/(?:api|v\d+|graphql|gql|rest|rpc|internal|admin|auth|oauth'''
        r'''|token|users?|accounts?|orgs?|teams?|data|upload|download|search|query|reports?'''
        r'''|webhooks?|callbacks?|health|status|metrics|config|settings|debug|test|dev|staging'''
        r'''|dashboard|panel|management|console|portal|backend|proxy|relay|feed|stream|ws'''
        r'''|socket|events?|notifications?|flags?|features?|experiments?|analytics|logs?'''
        r'''|audit|monitor|password|reset|verify|invite|signup|login|logout|refresh|session'''
        r'''|csrf|captcha|2fa|mfa|sso|saml|oidc|public|private|internal|secrets?|keys?|tokens?)'''
        r'''[/\w\-.?=&#%+@:~!$&()*+,;[\]]{0,300})(?=[\'"`\s,;)\]}]|$)''',
        re.I | re.X
    )),
    # 6. Same-origin full URLs — compiled per-target in __init__
    ("same_origin", None),
    # 7. WebSocket URLs
    ("websocket", re.compile(r'(wss?://[^\s\'"` <>{}\\^\[\]]{4,300})', re.I)),
    # 8. Sensitive file extensions
    ("sensitive_ext", re.compile(
        r'''(?<=[\'"`\s=:,(\[{])([a-zA-Z0-9_\-/]{1,150}'''
        r'''\.(?:php|aspx?|jsp|cfm|ashx|asmx|do|action|cgi|pl|rb|py|go'''
        r'''|json|xml|yaml|yml|graphql|env|bak|sql|conf|config|ini|dump|backup'''
        r'''|pem|key|crt|pfx|p12|htaccess|htpasswd)(?:\?[^\s\'"` \n]{0,200})?)'''
        r'''(?=[\'"`\s,;)\]}]|$)''',
        re.I | re.X
    )),
    # 9. Query parameter names in URL strings
    ("url_param_names", re.compile(r'[?&]([a-zA-Z_][a-zA-Z0-9_\-]{1,60})=', re.I)),
    # 10. Object property/variable names (params.x, body['x'], etc.)
    ("obj_param_names", re.compile(
        r'(?:params?|query|qs|queryString|searchParams?|formData|body|payload|data)\s*[\[.]'
        r'\s*[\'"`]([a-zA-Z_][a-zA-Z0-9_\-]{1,60})[\'"`]',
        re.I
    )),
    # 11. URLSearchParams append/set/get
    ("url_search_params", re.compile(
        r'(?:searchParams|params?|qs)\.(?:append|set|get|has|delete)\s*\(\s*[\'"`]([a-zA-Z_][a-zA-Z0-9_\-]{1,60})[\'"`]',
        re.I
    )),
    # 12. FormData append
    ("formdata_append", re.compile(
        r'formData\.append\s*\(\s*[\'"`]([a-zA-Z_][a-zA-Z0-9_\-]{1,60})[\'"`]',
        re.I
    )),
    # 13. Template literal URL params  `...?param=${expr}`
    ("template_param", re.compile(
        r'`[^`]*[?&]([a-zA-Z_][a-zA-Z0-9_\-]{1,60})=\$\{',
        re.I
    )),
    # 14. ES6 template literal path segments  `/api/${userId}/profile`
    ("template_path_segment", re.compile(
        r'`(?:https?://[^\s`]*)?/[a-zA-Z0-9/_\-]*\$\{([a-zA-Z_][a-zA-Z0-9_]{1,40})\}[^\s`]*`',
        re.I
    )),
    # 15. Router/route placeholders  :param  {param}
    ("route_param", re.compile(
        r'(?:/|[\'"`]):[a-zA-Z_][a-zA-Z0-9_]{1,40}(?=/|[\'"`]|\s|$)'
        r'|/\{([a-zA-Z_][a-zA-Z0-9_]{1,40})\}',
        re.I
    )),
    # 16. Swagger/OpenAPI inline param definitions
    ("openapi_param", re.compile(
        r'[\'"](?:name|in)[\'"]:\s*[\'"]([a-zA-Z_][a-zA-Z0-9_\-]{1,60})[\'"]',
        re.I
    )),
    # 17. AWS Amplify / AppSync config patterns
    ("aws_amplify_param", re.compile(
        r'(?:identityPoolId|userPoolId|userPoolWebClientId|clientId|region|graphqlEndpoint'
        r'|aws_cognito_identity_pool_id|aws_user_pools_id|aws_user_pools_web_client_id'
        r'|aws_appsync_graphqlEndpoint|aws_appsync_region|aws_appsync_authenticationType)'
        r'\s*[:\s=]+\s*[\'"`]([^\'"` \t\n]{4,200})[\'"`]',
        re.I
    )),
    # 18. Next.js / Nuxt runtime config exposure
    ("nextjs_config", re.compile(
        r'(?:publicRuntimeConfig|serverRuntimeConfig|runtimeConfig|env)\s*[=:]\s*\{([^}]{0,2000})\}',
        re.I | re.S
    )),
    # 19. AI/LLM-specific config leaks (2026)
    ("llm_config", re.compile(
        r'(?:modelId|model_id|agentId|agent_id|knowledgeBaseId|knowledge_base_id'
        r'|bedrockAgentId|bedrock_agent_id|guardrailId|guardrail_id'
        r'|invokeUrl|invoke_url|mcpUrl|mcp_url|hookUrl|hook_url'
        r'|systemPrompt|system_prompt|promptTemplate|prompt_template)'
        r'\s*[:\s=]+\s*[\'"`]([^\'"` \t\n]{2,300})[\'"`]',
        re.I
    )),
    # 20. URL constructor usage:  new URL('/api/path', base)
    ("url_constructor", re.compile(
        r'new\s+URL\s*\(\s*[\'"`]((?:https?://|/)[^\'"` \t\n]{2,300})[\'"`]',
        re.I
    )),
    # 21. PostMessage / addEventListener('message') sink patterns
    ("postmessage_sink", re.compile(
        r'(?:window|self|top|parent)\s*\.\s*postMessage\s*\('
        r'|addEventListener\s*\(\s*[\'"]message[\'"]',
        re.I
    )),
    # 22. Dynamic import() / require() paths
    ("dynamic_import", re.compile(
        r'(?:import|require)\s*\(\s*[\'"`]((?:/|\.\.?/)[^\'"` \t\n]{2,200})[\'"`]\s*\)',
        re.I
    )),
]

# ─────────────────────────────────────────────────────────────────────────────
# SECRET PATTERNS  (type, label, severity, compiled_regex)
# ─────────────────────────────────────────────────────────────────────────────

SECRET_PATTERNS: list[tuple[str, str, str, re.Pattern]] = [
    ("aws_key",        "AWS Key ID",            "critical", re.compile(r'\b(AKIA[A-Z0-9]{16})\b')),
    ("aws_secret",     "AWS Secret",            "critical", re.compile(r'(?:aws_secret_access_key|AWS_SECRET)[^=:\n]{0,5}[=:\s]+([A-Za-z0-9/+]{40})\b', re.I)),
    ("cognito_pool",   "Cognito Identity Pool", "high",     re.compile(r'\b((?:us|eu|ap|ca|sa|me|af)-(?:east|west|north|south|central|northeast|southeast)-\d:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b', re.I)),
    ("cognito_up",     "Cognito User Pool",     "high",     re.compile(r'\b((?:us|eu|ap|ca|sa|me|af)-(?:east|west|north|south|central|northeast|southeast)-\d_[A-Za-z0-9]{9})\b')),
    ("cognito_client", "Cognito App Client ID", "high",     re.compile(r'(?:userPoolWebClientId|clientId|client_id)\s*[:=]\s*[\'"`]([a-z0-9]{26})[\'"`]', re.I)),
    ("jwt",            "JWT Token",             "critical", re.compile(r'(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})')),
    ("gh_token",       "GitHub Token",          "critical", re.compile(r'\b(gh[pousr]_[A-Za-z0-9]{36,})\b')),
    ("google_key",     "Google API Key",        "critical", re.compile(r'\b(AIza[A-Za-z0-9\-_]{35})\b')),
    ("slack_token",    "Slack Token",           "critical", re.compile(r'\b(xox[baprs]-[A-Za-z0-9\-]{10,})\b')),
    ("stripe_key",     "Stripe Key",            "critical", re.compile(r'\b((?:sk|pk)_(?:live|test)_[A-Za-z0-9]{24,})\b')),
    ("appsync_ep",     "AppSync Endpoint",      "high",     re.compile(r'((?:https?|wss?)://[a-z0-9]+\.appsync-(?:api|realtime-api)\.[a-z0-9-]+\.amazonaws\.com/graphql)', re.I)),
    ("generic_secret", "Generic Secret",        "high",     re.compile(r'(?:secret|api_?key|access_?key|auth_?key|client_?secret)\s*[:=]\s*[\'"`]([A-Za-z0-9!@#$%^&*\-_+=]{12,})[\'"`]', re.I)),
    ("private_key",    "Private Key",           "critical", re.compile(r'(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)')),
    ("sendgrid_key",   "SendGrid API Key",      "high",     re.compile(r'\b(SG\.[A-Za-z0-9\-_]{22,}\.[A-Za-z0-9\-_]{43,})\b')),
    ("twilio_token",   "Twilio Auth Token",     "high",     re.compile(r'(?:twilio|auth_token)\s*[:=]\s*[\'"`]([0-9a-f]{32})[\'"`]', re.I)),
    ("firebase_key",   "Firebase API Key",      "high",     re.compile(r'(?:apiKey|firebase_api_key)\s*[:=]\s*[\'"`](AIza[A-Za-z0-9\-_]{35})[\'"`]', re.I)),
]

# ─────────────────────────────────────────────────────────────────────────────
# JS RESERVED WORD FILTER
# Prevents minified JS keywords from being harvested as param/route names.
# Covers ES2026 reserved words + common identifiers that appear in minified code.
# ─────────────────────────────────────────────────────────────────────────────

_JS_KEYWORDS: frozenset[str] = frozenset({
    # ES reserved words
    "break","case","catch","class","const","continue","debugger","default",
    "delete","do","else","export","extends","false","finally","for","function",
    "if","import","in","instanceof","let","new","null","of","return","static",
    "super","switch","this","throw","true","try","typeof","var","void","while",
    "with","yield","async","await","enum","implements","interface","package",
    "private","protected","public","abstract","native","synchronized","throws",
    "transient","volatile","goto",
    # Common minified single-letter / short variable names that pollute results
    "e","t","n","r","i","o","a","s","u","l","c","f","d","p","h","v","m","g","b","w","y","x","k",
    # Common values that appear after `?` in ternary and get matched as URL params
    "undefined","NaN","Infinity","arguments","prototype","constructor",
    # Common identifiers in minified webpack/babel output
    "module","exports","require","define","Object","Array","String","Number",
    "Boolean","Symbol","Map","Set","WeakMap","WeakSet","Promise","Proxy","Reflect",
    "JSON","Math","Date","RegExp","Error","TypeError","RangeError",
    "document","window","navigator","location","history","console","process",
    "global","globalThis","self","top","parent","frames","event","target","src",
})

# ─────────────────────────────────────────────────────────────────────────────
# DATA CLASSES
# ─────────────────────────────────────────────────────────────────────────────

@dataclasses.dataclass
class JSAsset:
    url:        str
    size:       int  = 0
    sha256:     str  = ""
    text:       str  = ""
    fetched:    bool = False
    occurrences:int  = 1

@dataclasses.dataclass
class ExtractedParam:
    name:           str
    source_pattern: str
    js_file:        str
    context:        str = ""
    occurrences:    int = 1
    confidence:     int = 1   # 0=low 1=med 2=high

@dataclasses.dataclass
class ExtractedEndpoint:
    url:         str
    pattern:     str
    js_file:     str
    category:    str  = "other"
    sensitive:   bool = False
    occurrences: int  = 1

@dataclasses.dataclass
class Secret:
    type_:    str
    label:    str
    severity: str
    value:    str
    js_file:  str
    context:  str = ""

@dataclasses.dataclass
class FuzzResult:
    endpoint:      str
    param:         str
    category:      str
    method:        str
    status_before: int
    status_after:  int
    length_before: int
    length_after:  int
    reflected:     bool
    ssrf_flagged:  bool
    interesting:   bool
    severity:      str = "medium"
    note:          str = ""

# ─────────────────────────────────────────────────────────────────────────────
# HTTP HELPER — stdlib urllib only, Termux-compatible
# ─────────────────────────────────────────────────────────────────────────────

_SSL_CTX = ssl.create_default_context()
_SSL_CTX.check_hostname = False
_SSL_CTX.verify_mode    = ssl.CERT_NONE

# NOTE: NO Accept-Encoding: gzip — urllib does NOT auto-decompress.
# We handle gzip/deflate ourselves via _decompress().
_DEFAULT_HEADERS = {
    "User-Agent":      "Mozilla/5.0 (X11; Linux aarch64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36",
    "Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Accept-Encoding": "gzip, deflate",
}

# ── Cookie-aware opener ───────────────────────────────────────────────────────
# Single module-level cookie jar shared across all requests in one pipeline run.
# Cookies from the initial page GET (CF clearance __cf_bm/cf_clearance, Drupal
# session SESS*, etc.) are automatically replayed on every subsequent JS fetch.
# This is the primary fix for Cloudflare bot-check and Drupal session-gated assets.
_COOKIE_JAR = http.cookiejar.CookieJar()
_OPENER     = urllib.request.build_opener(
    urllib.request.HTTPCookieProcessor(_COOKIE_JAR),
    urllib.request.HTTPSHandler(context=_SSL_CTX),
    urllib.request.HTTPHandler(),
)


def _decompress(body: bytes, content_encoding: str) -> bytes:
    """Decompress gzip / deflate responses — stdlib only."""
    enc = content_encoding.lower().strip()
    if not enc or enc == "identity":
        return body
    try:
        if "gzip" in enc:
            return _gzip_mod.decompress(body)
        if "deflate" in enc:
            try:
                return _zlib_mod.decompress(body)
            except _zlib_mod.error:
                return _zlib_mod.decompress(body, -15)
    except Exception:
        pass
    return body


def _decode_drupal_include(url: str) -> list[str]:
    """
    Drupal JS aggregation encodes its file manifest in ?include= as
    base64url(zlib(json)).  Decoding gives the real individual JS paths
    so we can fetch them directly — bypassing the session-gated endpoint.
    """
    try:
        qs   = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
        vals = qs.get("include", [])
        if not vals:
            return []
        b64 = vals[0].replace("-", "+").replace("_", "/")
        b64 += "=" * (-len(b64) % 4)
        data = json.loads(_zlib_mod.decompress(_base64.b64decode(b64)).decode("utf-8"))
        if isinstance(data, list):
            return [str(p) for p in data if p]
        if isinstance(data, dict):
            for key in ("files", "items", "paths"):
                if isinstance(data.get(key), list):
                    return [str(p) for p in data[key] if p]
            return [str(v) for v in data.values() if isinstance(v, str)]
    except Exception:
        pass
    return []


def http_get(
    url: str,
    timeout: int = 10,
    headers: dict | None = None,
    max_size: int = 8 * 1024 * 1024,
) -> tuple[int, dict, bytes]:
    rh = dict(_DEFAULT_HEADERS)
    if headers:
        rh.update(headers)
    req = urllib.request.Request(url, headers=rh)
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            raw  = resp.read(max_size)
            hdrs = dict(resp.headers)
            body = _decompress(raw, hdrs.get("Content-Encoding", hdrs.get("content-encoding", "")))
            return resp.status, hdrs, body
    except urllib.error.HTTPError as e:
        try:   raw = e.read(8192)
        except Exception: raw = b""
        hdrs = dict(e.headers)
        body = _decompress(raw, hdrs.get("Content-Encoding", hdrs.get("content-encoding", "")))
        return e.code, hdrs, body
    except Exception:
        return 0, {}, b""


def http_head(url: str, timeout: int = 8) -> tuple[int, dict]:
    req = urllib.request.Request(url, method="HEAD", headers=dict(_DEFAULT_HEADERS))
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            return resp.status, dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers)
    except Exception:
        return 0, {}


def http_post(
    url: str,
    data: bytes,
    content_type: str = "application/json",
    timeout: int = 10,
    extra_headers: dict | None = None,
) -> tuple[int, dict, bytes]:
    rh = dict(_DEFAULT_HEADERS)
    rh["Content-Type"] = content_type
    if extra_headers:
        rh.update(extra_headers)
    req = urllib.request.Request(url, data=data, headers=rh, method="POST")
    try:
        with _OPENER.open(req, timeout=timeout) as resp:
            raw  = resp.read(65536)
            hdrs = dict(resp.headers)
            body = _decompress(raw, hdrs.get("Content-Encoding", hdrs.get("content-encoding", "")))
            return resp.status, hdrs, body
    except urllib.error.HTTPError as e:
        try:   raw = e.read(8192)
        except Exception: raw = b""
        hdrs = dict(e.headers)
        body = _decompress(raw, hdrs.get("Content-Encoding", hdrs.get("content-encoding", "")))
        return e.code, hdrs, body
    except Exception:
        return 0, {}, b""

# ─────────────────────────────────────────────────────────────────────────────
# LOGGING — pure ANSI, safe on every Termux terminal
# ─────────────────────────────────────────────────────────────────────────────

class Log:
    RESET   = "\x1b[0m"; BOLD    = "\x1b[1m";  DIM     = "\x1b[2m"
    RED     = "\x1b[31m"; GREEN  = "\x1b[32m"; YELLOW  = "\x1b[33m"
    CYAN    = "\x1b[36m"; MAGENTA= "\x1b[35m"; BLUE    = "\x1b[34m"

    _lock = threading.Lock()
    quiet = False

    @classmethod
    def _print(cls, prefix: str, color: str, msg: str) -> None:
        if cls.quiet: return
        with cls._lock:
            ts = time.strftime("%H:%M:%S")
            print(f"{cls.DIM}[{ts}]{cls.RESET} {color}{prefix}{cls.RESET} {msg}", flush=True)

    @classmethod
    def info(cls, m: str)  -> None: cls._print("INFO ", cls.CYAN,              m)
    @classmethod
    def good(cls, m: str)  -> None: cls._print("GOOD ", cls.GREEN,             m)
    @classmethod
    def warn(cls, m: str)  -> None: cls._print("WARN ", cls.YELLOW,            m)
    @classmethod
    def error(cls, m: str) -> None: cls._print("ERR  ", cls.RED,               m)
    @classmethod
    def hit(cls, m: str)   -> None: cls._print("HIT  ", cls.MAGENTA+cls.BOLD,  m)

    @classmethod
    def stage(cls, n: int, msg: str) -> None:
        if cls.quiet: return
        with cls._lock:
            bar = "─" * 58
            print(f"\n{cls.BOLD}{cls.CYAN}{bar}{cls.RESET}", flush=True)
            print(f"{cls.BOLD}{cls.CYAN}  Stage {n}: {msg}{cls.RESET}", flush=True)
            print(f"{cls.BOLD}{cls.CYAN}{bar}{cls.RESET}", flush=True)

# ─────────────────────────────────────────────────────────────────────────────
# OOM WATCHDOG — Termux RSS protection
# ─────────────────────────────────────────────────────────────────────────────

class OOMWatchdog:
    """Background thread: throttle workers when RSS > threshold."""
    def __init__(self, rss_limit_mb: int = 400, interval: float = 5.0) -> None:
        self.rss_limit = rss_limit_mb * 1024 * 1024
        self.interval  = interval
        self._stop     = threading.Event()
        self.throttled = threading.Event()
        self._t        = threading.Thread(target=self._loop, daemon=True, name="oom-watchdog")

    def start(self) -> None: self._t.start()
    def stop(self)  -> None: self._stop.set()

    def _rss_bytes(self) -> int:
        try:
            with open("/proc/self/status") as fh:
                for line in fh:
                    if line.startswith("VmRSS:"):
                        return int(line.split()[1]) * 1024
        except Exception: pass
        return 0

    def _loop(self) -> None:
        while not self._stop.wait(self.interval):
            rss = self._rss_bytes()
            if rss > self.rss_limit:
                Log.warn(f"OOM watchdog: RSS {rss//1024//1024}MB > limit — throttling")
                self.throttled.set()
            elif rss < self.rss_limit * 0.70:
                self.throttled.clear()

# ─────────────────────────────────────────────────────────────────────────────
# CHECKPOINT / RESUME — atomic JSON state files per stage
# ─────────────────────────────────────────────────────────────────────────────

class Checkpoint:
    def __init__(self, out_dir: pathlib.Path) -> None:
        self.out_dir = out_dir

    def _path(self, stage: int) -> pathlib.Path:
        return self.out_dir / f".ckpt_stage{stage}.json"

    def save(self, stage: int, data: Any) -> None:
        tmp = self._path(stage).with_suffix(".tmp")
        tmp.write_text(json.dumps(data, default=str))
        tmp.replace(self._path(stage))

    def load(self, stage: int) -> Any | None:
        p = self._path(stage)
        if not p.exists(): return None
        try:    return json.loads(p.read_text())
        except: return None

    def exists(self, stage: int) -> bool:
        return self._path(stage).exists()

    def clear_all(self) -> None:
        for p in self.out_dir.glob(".ckpt_stage*.json"):
            p.unlink(missing_ok=True)

# ─────────────────────────────────────────────────────────────────────────────
# CIRCUIT BREAKER — prevent WAF lockout
# ─────────────────────────────────────────────────────────────────────────────

class CircuitBreaker:
    def __init__(self, fail_threshold: int = 5, reset_after: float = 30.0) -> None:
        self.fail_threshold = fail_threshold
        self.reset_after    = reset_after
        self._errors: dict[str, list[float]] = defaultdict(list)
        self._open:   dict[str, float]       = {}
        self._lock    = threading.Lock()

    def record_error(self, host: str, status: int) -> None:
        if status not in (429, 503, 0): return
        with self._lock:
            now = time.time()
            self._errors[host] = [t for t in self._errors[host] if now-t < 60] + [now]
            if len(self._errors[host]) >= self.fail_threshold and host not in self._open:
                Log.warn(f"Circuit breaker OPEN for {host}")
                self._open[host] = now

    def is_open(self, host: str) -> bool:
        with self._lock:
            if host not in self._open: return False
            if time.time() - self._open[host] > self.reset_after:
                del self._open[host]
                Log.info(f"Circuit breaker RESET for {host}")
                return False
            return True

    def wait_if_open(self, host: str) -> None:
        while self.is_open(host): time.sleep(2.0)

# ─────────────────────────────────────────────────────────────────────────────
# MAIN PIPELINE CLASS
# ─────────────────────────────────────────────────────────────────────────────

class ReconPipeline:

    HOT_RX = re.compile(
        r'admin|debug|internal|secret|token|key(?:s)?(?:/|$|[?#=])|auth|passwd|password'
        r'|credential|config(?:/|$)|backup|dump|export|delete|reset|exec|eval|shell|cmd'
        r'|root|sudo|shadow|private|ssrf|redirect|webhook|relay|proxy|\.env|\.git|\.ssh'
        r'|\.aws|s3bucket|bucket|payment|billing|checkout|subscribe|invoice|cancel'
        r'|refund|stripe|coupon|appsync|bedrock|llm|prompt|agent|graphql|introspect',
        re.I
    )

    CATEGORY_RX: list[tuple[str, re.Pattern]] = [
        ("websocket",      re.compile(r'wss?://')),
        ("graphql",        re.compile(r'/graphql|/gql(?:/|$)|/mutation|/subscription')),
        ("auth",           re.compile(r'/auth|/oauth|/login|/logout|/token|/sso|/saml|/oidc|/session|/refresh|/password|/mfa|/2fa|/verify|/signup|/register|/forgot')),
        ("admin",          re.compile(r'/admin|/management|/manage|/console|/panel|/dashboard|/portal|/control|/superuser|/backstage|/cms')),
        ("file",           re.compile(r'/upload|/file(?:s)?(?:/|$)|/attachment|/media(?:/|$)|/asset|/blob|/object|/bucket|/s3|/storage|/download')),
        ("debug",          re.compile(r'/debug|/test(?:s)?(?:/|$)|/dev(?:/|$)|/staging|/internal|/health|/metrics|/status|/monitor|/log(?:s)?(?:/|$)|/audit|/trace|/diag|/actuator')),
        ("api",            re.compile(r'/api(?:/|$)|/v\d+(?:/|$)|/rest(?:/|$)|/rpc(?:/|$)|/service(?:/|$)|/endpoint')),
        ("sensitive-file", re.compile(r'\.(?:json|xml|yaml|yml|env|conf|config|bak|sql|log|dump|backup|pem|key|crt)(?:[?#]|$)')),
        ("static",         re.compile(r'\.(?:js|mjs|cjs|map)(?:[?#]|$)')),
    ]

    def __init__(self, target_url: str, args: argparse.Namespace) -> None:
        parsed        = urllib.parse.urlparse(target_url)
        self.scheme   = parsed.scheme or "https"
        self.hostname = parsed.netloc or parsed.path
        self.base_url = f"{self.scheme}://{self.hostname}"
        self.args     = args
        self.threads  = args.threads
        self.out_dir  = pathlib.Path(args.out) / self.hostname
        self.out_dir.mkdir(parents=True, exist_ok=True)

        # Per-target same_origin pattern (pattern index 5)
        host_esc = re.escape(self.hostname)
        JS_PATTERNS[5] = ("same_origin", re.compile(
            rf"(?<=['\"`\s=:,(\[{{]])(https?://{host_esc}(?::\d+)?[^\s'\"`<>{{}}\\^\[\]{{}}]{{2,300}})"
            rf"(?=['\"`\s,;)\]}}]|$)",
            re.I
        ))

        # Results
        self.js_assets:           list[JSAsset]           = []
        self.extracted_params:    list[ExtractedParam]    = []
        self.extracted_endpoints: list[ExtractedEndpoint] = []
        self.secrets:             list[Secret]            = []
        self.fuzz_results:        list[FuzzResult]        = []
        self.csp_origins:         list[str]               = []
        self.graphql_schema:      dict                    = {}

        # Infrastructure
        self.checkpoint   = Checkpoint(self.out_dir)
        self.oom_watchdog = OOMWatchdog(rss_limit_mb=getattr(args, "oom_limit", 400))
        self.breaker      = CircuitBreaker()

        # Dedup maps
        self._seen_js:          set[str]                       = set()
        self._seen_params_map:  dict[str, ExtractedParam]      = {}
        self._seen_eps_map:     dict[str, ExtractedEndpoint]   = {}
        self._seen_secret_vals: set[str]                       = set()

        # Wordlist — merge external if supplied
        self.wordlist_params: list[tuple[str, str, bool, str]] = list(PARAM_WORDLIST)
        if getattr(args, "wordlist_file", None):
            self._load_external_wordlist(args.wordlist_file)

        self._ssrf_names: set[str] = {n for n, _, s, _ in self.wordlist_params if s}

    def _load_external_wordlist(self, path: str) -> None:
        try:
            existing = {n for n, _, _, _ in self.wordlist_params}
            added = 0
            with open(path) as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split("\t")
                    pname = parts[0].strip()
                    if pname and pname not in existing:
                        cat  = parts[1].strip()  if len(parts) > 1 else "custom"
                        ssrf = parts[2].strip().lower() == "ssrf" if len(parts) > 2 else False
                        sev  = parts[3].strip()  if len(parts) > 3 else "medium"
                        self.wordlist_params.append((pname, cat, ssrf, sev))
                        existing.add(pname)
                        added += 1
            Log.info(f"External wordlist: +{added} params from {path}")
        except Exception as e:
            Log.warn(f"Could not load wordlist file: {e}")

    # ── Stage 0: Connectivity + CSP fingerprint ────────────────────────────────

    def stage0_check(self) -> bool:
        Log.stage(0, "Connectivity + CSP fingerprint")
        if self.args.resume and self.checkpoint.exists(0):
            d = self.checkpoint.load(0)
            self.csp_origins = d.get("csp_origins", [])
            Log.info("[resume] Stage 0 loaded from checkpoint")
            return True

        status, hdrs, body = http_get(self.base_url, timeout=12)
        if status == 0:
            Log.error(f"Cannot reach {self.base_url}")
            return False

        server   = hdrs.get("Server", hdrs.get("server", "?"))
        cf_id    = hdrs.get("X-Amz-Cf-Id", hdrs.get("x-amz-cf-id", ""))
        csp_raw  = hdrs.get("Content-Security-Policy", hdrs.get("content-security-policy", ""))
        powered  = hdrs.get("X-Powered-By", "")

        Log.good(f"Target alive — HTTP {status} | server: {server}")
        if powered:
            Log.info(f"X-Powered-By: {powered}")
        if cf_id:
            Log.info("CloudFront detected (x-amz-cf-id)")
        if "cloudflare" in server.lower():
            Log.warn("Cloudflare WAF detected — fuzzing will trigger rate-limits")
        if not hdrs.get("Strict-Transport-Security", ""):
            Log.warn("No HSTS header")

        # CSP analysis
        if csp_raw:
            if "'unsafe-inline'" in csp_raw and "'unsafe-eval'" in csp_raw:
                Log.warn("CSP: unsafe-inline + unsafe-eval — XSS unrestricted")
            elif "'unsafe-inline'" in csp_raw:
                Log.warn("CSP: unsafe-inline present")
            # Extract connect-src API origins
            for directive in csp_raw.split(";"):
                d = directive.strip()
                if d.lower().startswith("connect-src"):
                    for token in d.split()[1:]:
                        if token.startswith(("http", "wss", "ws")):
                            self.csp_origins.append(token)
            if self.csp_origins:
                Log.info(f"CSP connect-src: {', '.join(self.csp_origins[:5])}")

        self.checkpoint.save(0, {"csp_origins": self.csp_origins, "status": status, "server": server})
        return True

    # ── Stage 1: JS asset discovery ───────────────────────────────────────────

    def stage1_discover_js(self) -> None:
        Log.stage(1, "JS asset discovery")
        if self.args.resume and self.checkpoint.exists(1):
            for item in (self.checkpoint.load(1) or {}).get("assets", []):
                asset = JSAsset(**item)
                self.js_assets.append(asset)
                self._seen_js.add(asset.url)
            Log.info(f"[resume] {len(self.js_assets)} assets from checkpoint")
            return

        _, _, body = http_get(self.base_url, timeout=12)
        if not body:
            Log.warn("Empty root response")
            return
        html_text = body.decode("utf-8", errors="replace")
        self._discover_from_html(html_text)

        # Next.js: buildId → _buildManifest (also extracted inside _discover_from_html via __NEXT_DATA__)
        next_m = re.search(r'"buildId"\s*:\s*"([^"]{8,64})"', html_text)
        if next_m:
            bid = next_m.group(1)
            self._try_next_manifest(f"/_next/static/{bid}/_buildManifest.js")
            self._try_next_manifest(f"/_next/static/{bid}/_ssgManifest.js")

        for mp in ["/_next/static/chunks/webpack.js", "/_buildManifest.js"]:
            self._try_next_manifest(mp)
        for vp in ["/.vite/manifest.json", "/assets/manifest.json", "/vite-manifest.json"]:
            self._try_vite_manifest(vp)
        self._try_cra_manifest("/asset-manifest.json")

        # ── Aggressive fallback when standard discovery yields nothing ──────────
        if not self.js_assets:
            Log.warn("No JS assets from standard discovery — running aggressive SPA fallback")
            self._aggressive_fallback_discovery(html_text)

        Log.info(f"Discovered {len(self.js_assets)} JS assets")
        self.checkpoint.save(1, {"assets": [dataclasses.asdict(a) for a in self.js_assets]})

    def _add_js(self, url: str) -> None:
        url = url.strip()
        if not url:
            return
        # HTML-unescape first — URLs extracted from raw HTML often contain &amp;
        # instead of & (e.g. Drupal ?scope=header&amp;include=eJxV...).
        # Without unescaping, parse_qs sees "amp;include" not "include".
        url = _html.unescape(url)

        if not url.startswith("http"):
            url = self.base_url + ("" if url.startswith("/") else "/") + url

        # ── Drupal JS aggregation intercept ───────────────────────────────────
        # URLs like /js_ABC.js?scope=header&include=eJxV... are session-gated.
        # Decode the include= manifest and register the individual files instead.
        if "include=" in url and re.search(r'/js_[A-Za-z0-9_-]+\.js', url):
            paths = _decode_drupal_include(url)
            if paths:
                Log.info(f"Drupal include= decoded: {len(paths)} individual JS paths")
                for p in paths:
                    # Paths are relative (e.g. "core/misc/jquery.js") or absolute
                    self._add_js(p if p.startswith("/") else "/" + p)
                return
            # If decode failed, fall through and try fetching the aggregated URL normally

        parsed    = urllib.parse.urlparse(url)
        netloc    = parsed.netloc
        host_parts = self.hostname.split(".")
        root_domain = ".".join(host_parts[-2:]) if len(host_parts) >= 2 else self.hostname

        in_scope = (self.hostname in netloc) or (root_domain in netloc and netloc.endswith(root_domain))
        if not in_scope:
            self._seen_js.add(url)
            return

        if url in self._seen_js:
            for a in self.js_assets:
                if a.url == url:
                    a.occurrences += 1
            return
        self._seen_js.add(url)
        self.js_assets.append(JSAsset(url=url))

    def _discover_from_html(self, html_text: str) -> None:
        # 1. <script> tags — any src= regardless of surrounding attributes (type="module", integrity=, crossorigin=, etc.)
        for m in re.finditer(
            r'<script\b[^>]*?\bsrc=([\'"]?)([^\'">\s]+\.(?:js|mjs|cjs)(?:[?#][^\'">\s]*)?)\1',
            html_text, re.I | re.S
        ):
            self._add_js(m.group(2))

        # 2. <link rel="preload/modulepreload"> as="script" — any attribute order
        for m in re.finditer(
            r'<link\b[^>]*?\bhref=([\'"]?)([^\'">\s]+\.(?:js|mjs|cjs)(?:[?#][^\'">\s]*)?)\1[^>]*>',
            html_text, re.I | re.S
        ):
            self._add_js(m.group(2))

        # 3. data-main / data-entry / data-src (RequireJS, webpack chunked loaders)
        for m in re.finditer(
            r'\bdata-(?:main|entry|chunk|src|page|bundle)=([\'"]?)(/[^\'">\s]+\.(?:js|mjs|cjs)(?:[?#][^\'">\s]*)?)\1',
            html_text, re.I
        ):
            self._add_js(m.group(2))

        # 4. Protocol-relative //hostname/path.js — admit only same hostname
        for m in re.finditer(
            r'''[\'"`](//[a-zA-Z0-9._\-]+/[^\s\'"`,;>)]+\.(?:js|mjs|cjs)(?:[?#][^\s\'"`,;>)]*)?)[\'"`]''',
            html_text
        ):
            candidate = "https:" + m.group(1)
            if self.hostname in candidate:
                self._add_js(candidate)

        # 5. Bare /path.js strings in JSON blobs / __NEXT_DATA__ / inline config
        for m in re.finditer(r'[\'"`](/[^\s\'"`,;>)]+\.(?:js|mjs|cjs))[\'"`]', html_text):
            self._add_js(m.group(1))

        # 6. __NEXT_DATA__ pages manifest → extract page chunk names
        nd_m = re.search(r'<script[^>]+id=[\'"]__NEXT_DATA__[\'"][^>]*>\s*(\{.*?\})\s*</script>',
                         html_text, re.S | re.I)
        if nd_m:
            try:
                nd = json.loads(nd_m.group(1))
                build_id = nd.get("buildId", "")
                if build_id:
                    self._try_next_manifest(f"/_next/static/{build_id}/_buildManifest.js")
                    self._try_next_manifest(f"/_next/static/{build_id}/_ssgManifest.js")
                    # pages from __NEXT_DATA__ → fetch each page chunk
                    page = nd.get("page", "")
                    if page and page != "/":
                        slug = page.strip("/").replace("/", "-") or "index"
                        self._add_js(f"/_next/static/{build_id}/pages/{slug}.js")
            except Exception:
                pass

    def _try_next_manifest(self, path: str) -> None:
        url = self.base_url + path
        status, _, body = http_get(url, timeout=8, max_size=512*1024)
        if status not in (200, 304) or not body:
            return
        text = body.decode("utf-8", errors="replace")
        for m in re.finditer(r'[\'"`](/(?:_next|static)/[^\s\'"` ,;>)]+\.m?js)[\'"`]', text):
            self._add_js(m.group(1))
        Log.good(f"Next.js manifest: {path}")

    def _try_vite_manifest(self, path: str) -> None:
        status, _, body = http_get(self.base_url + path, timeout=8, max_size=256*1024)
        if status != 200 or not body:
            return
        try:
            manifest = json.loads(body)
            for entry in manifest.values():
                if isinstance(entry, dict):
                    if entry.get("file"):
                        self._add_js("/" + entry["file"])
                    for imp in entry.get("imports", []):
                        self._add_js("/" + imp)
            Log.good(f"Vite manifest: {path}")
        except Exception:
            pass

    def _try_cra_manifest(self, path: str) -> None:
        status, _, body = http_get(self.base_url + path, timeout=8, max_size=128*1024)
        if status != 200 or not body:
            return
        try:
            manifest = json.loads(body)
            files = manifest.get("files", manifest)
            for v in files.values():
                if isinstance(v, str) and ".js" in v:
                    self._add_js(v)
            Log.good(f"CRA asset-manifest: {path}")
        except Exception:
            pass

    def _aggressive_fallback_discovery(self, root_html: str) -> None:
        """
        Triggered when all standard discovery methods yield 0 JS assets.
        Combines four strategies: common-path probing, /index.html re-fetch,
        sitemap sub-page crawl, and robots.txt Disallow path inspection.
        """
        # ── Strategy A: Probe ~60 common SPA/framework JS paths ─────────────
        SPA_PATHS = [
            # Create React App / webpack
            "/static/js/main.js", "/static/js/bundle.js",
            "/static/js/index.js", "/static/js/app.js",
            "/static/js/runtime-main.js", "/static/js/vendors~main.chunk.js",
            "/static/js/main.chunk.js", "/static/js/vendors.js",
            # Next.js chunks
            "/_next/static/chunks/main.js", "/_next/static/chunks/webpack.js",
            "/_next/static/chunks/framework.js", "/_next/static/chunks/polyfills.js",
            "/_next/static/chunks/pages/_app.js", "/_next/static/chunks/pages/index.js",
            "/_next/static/development/pages/_app.js",
            # Vite
            "/assets/index.js", "/assets/vendor.js", "/assets/app.js",
            "/assets/main.js", "/src/main.js",
            # Generic dist/build
            "/js/app.js", "/js/main.js", "/js/bundle.js", "/js/index.js",
            "/js/vendor.js", "/js/chunk-vendors.js",
            "/dist/js/app.js", "/dist/bundle.js", "/dist/app.js",
            "/build/static/js/main.js", "/build/bundle.js",
            "/app.js", "/main.js", "/bundle.js", "/index.js",
            # Angular
            "/main.js", "/polyfills.js", "/runtime.js", "/vendor.js",
            "/scripts.js", "/common.js", "/styles.js",
            # Nuxt
            "/_nuxt/app.js", "/_nuxt/commons/app.js", "/_nuxt/vendor.app.js",
            "/_nuxt/manifest.js",
            # Ember
            "/assets/vendor.js", "/assets/app.js",
            # Remix / SvelteKit
            "/build/index.js", "/build/root.js",
            "/.svelte-kit/output/client/_app/immutable/chunks/index.js",
            # Generic chunk patterns worth trying
            "/js/runtime.js", "/js/app.chunk.js",
        ]

        def probe_path(path: str) -> None:
            status, hdrs, body = http_get(self.base_url + path, timeout=7, max_size=100*1024)
            if status == 200 and body:
                ct = hdrs.get("Content-Type", hdrs.get("content-type", ""))
                if "javascript" in ct or "text/" in ct or not ct:
                    self._add_js(path)
                    # Scan body for more chunk references
                    text = body.decode("utf-8", errors="replace")
                    for m in re.finditer(r'[\'"`](/[^\s\'"`,;>)]+\.(?:js|mjs|cjs))[\'"`]', text):
                        self._add_js(m.group(1))

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as ex:
            list(ex.map(probe_path, SPA_PATHS))

        if self.js_assets:
            Log.good(f"Aggressive probe found {len(self.js_assets)} assets")
            return

        # ── Strategy B: Fetch /index.html explicitly (common for S3/CDN SPAs) ──
        st, _, body = http_get(self.base_url + "/index.html", timeout=10)
        if st == 200 and body:
            Log.info("Fallback: found /index.html — rescanning")
            self._discover_from_html(body.decode("utf-8", errors="replace"))
            if self.js_assets:
                return

        # ── Strategy C: Sitemap sub-page crawl — fetch top 5 pages, scan each ──
        sitemap_body = b""
        for sp in ["/sitemap.xml", "/sitemap_index.xml", "/sitemap"]:
            st2, _, sb = http_get(self.base_url + sp, timeout=8, max_size=256*1024)
            if st2 == 200 and sb:
                sitemap_body = sb
                break

        if sitemap_body:
            page_urls: list[str] = []
            for m in re.finditer(r'<loc>\s*(https?://[^\s<]+)\s*</loc>', sitemap_body.decode("utf-8", errors="replace"), re.I):
                loc = m.group(1)
                if self.hostname in loc and loc != self.base_url + "/":
                    page_urls.append(loc)
                if len(page_urls) >= 5:
                    break

            def crawl_page(page_url: str) -> None:
                st3, _, pb = http_get(page_url, timeout=10, max_size=512*1024)
                if st3 == 200 and pb:
                    self._discover_from_html(pb.decode("utf-8", errors="replace"))

            if page_urls:
                Log.info(f"Sitemap crawl: scanning {len(page_urls)} sub-pages for JS assets")
                with concurrent.futures.ThreadPoolExecutor(max_workers=min(5, self.threads)) as ex:
                    list(ex.map(crawl_page, page_urls))

        if self.js_assets:
            Log.good(f"Sitemap crawl found {len(self.js_assets)} assets")
            return

        # ── Strategy D: robots.txt Disallow paths as JS discovery hints ────────
        st4, _, rb = http_get(self.base_url + "/robots.txt", timeout=6, max_size=32*1024)
        if st4 == 200 and rb:
            rtext = rb.decode("utf-8", errors="replace")
            for m in re.finditer(r'^(?:Allow|Disallow):\s*(/\S+)', rtext, re.M):
                path = m.group(1)
                if any(path.endswith(ext) for ext in (".js", ".mjs", ".cjs")):
                    self._add_js(path)
                # Also try fetching any paths that look like SPA entry points
                elif re.search(r'/(?:static|assets|js|dist|build)/?$', path, re.I):
                    probe_path(path + "/main.js")
                    probe_path(path + "/bundle.js")

        if not self.js_assets:
            Log.warn("Aggressive fallback exhausted — target may require JS execution (SPA with no static entry)")
            Log.warn("Hint: try --url on a sub-page like /app or /dashboard, or use Playwright-based harvesting")

    # ── Stage 2: Streaming JS fetch with SHA-256 dedup ────────────────────────

    def stage2_fetch_js(self) -> None:
        Log.stage(2, "Streaming JS fetch (SHA-256 dedup, OOM-guarded)")
        if self.args.resume and self.checkpoint.exists(2):
            asset_map = {a.url: a for a in self.js_assets}
            for item in (self.checkpoint.load(2) or {}).get("fetched", []):
                if item["url"] in asset_map:
                    a = asset_map[item["url"]]
                    a.sha256 = item["sha256"]
                    a.size   = item["size"]
                    a.text   = item.get("text", "")
                    a.fetched = True
            Log.info(f"[resume] {sum(1 for a in self.js_assets if a.fetched)} assets loaded")
            return

        seen_hashes: set[str] = set()
        hash_lock   = threading.Lock()

        def fetch_one(asset: JSAsset) -> None:
            if self.oom_watchdog.throttled.is_set():
                time.sleep(1.0)
            self.breaker.wait_if_open(self.hostname)

            # JS-specific headers: Cloudflare and other WAFs validate Sec-Fetch-Dest
            # for script resources. Without these, bot protection returns a 403/challenge
            # page instead of the actual JS bundle.
            js_headers = {
                "Referer":          self.base_url + "/",
                "Sec-Fetch-Dest":   "script",
                "Sec-Fetch-Mode":   "no-cors",
                "Sec-Fetch-Site":   "same-origin",
                "Sec-Fetch-User":   "?1",
                "Cache-Control":    "no-cache",
                "Pragma":           "no-cache",
            }

            status, hdrs, body = http_get(asset.url, timeout=15, max_size=8*1024*1024,
                                       headers=js_headers)
            if status == 0 or not body:
                self.breaker.record_error(self.hostname, status)
                return

            # ── Bot-check / HTML-gate detection ──────────────────────────────
            # Check Content-Type header first — authoritative and O(1).
            ct = hdrs.get("Content-Type", hdrs.get("content-type", "")).lower()
            is_html_ct = "text/html" in ct
            # Body sniff as fallback when CT is absent/ambiguous.
            body_sniff   = body[:300].decode("utf-8", errors="replace").lower()
            is_html_body = "<html" in body_sniff or "<!doctype" in body_sniff
            if (is_html_ct or is_html_body) and len(body) < 100_000:
                Log.warn(f"Bot-check / HTML gate: {asset.url.split('/')[-1][:60]} — skipping")
                return

            sha = hashlib.sha256(body).hexdigest()
            with hash_lock:
                if sha in seen_hashes:
                    return
                seen_hashes.add(sha)
            asset.sha256  = sha
            asset.size    = len(body)
            asset.text    = body.decode("utf-8", errors="replace")
            asset.fetched = True
            if len(body) >= 8*1024*1024:
                Log.warn(f"Asset truncated at 8MB: {asset.url}")

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as ex:
            list(ex.map(fetch_one, self.js_assets))

        ok = sum(1 for a in self.js_assets if a.fetched)
        kb = sum(a.size for a in self.js_assets if a.fetched) // 1024
        Log.info(f"Fetched {ok}/{len(self.js_assets)} assets ({kb} KB)")

        self.checkpoint.save(2, {
            "fetched": [
                {"url": a.url, "sha256": a.sha256, "size": a.size, "text": a.text[:500_000]}
                for a in self.js_assets if a.fetched
            ]
        })

    # ── Stage 3: Param + endpoint extraction (22 patterns, chunked) ───────────

    def stage3_extract(self) -> None:
        Log.stage(3, "Param + endpoint extraction (22 patterns, streaming chunks)")
        if self.args.resume and self.checkpoint.exists(3):
            d = self.checkpoint.load(3) or {}
            for item in d.get("params", []):
                ep = ExtractedParam(**item)
                self._seen_params_map[ep.name.lower()] = ep
            for item in d.get("endpoints", []):
                ee = ExtractedEndpoint(**item)
                self._seen_eps_map[ee.url] = ee
            for item in d.get("secrets", []):
                s = Secret(**item)
                self.secrets.append(s)
                self._seen_secret_vals.add(s.value)
            self.extracted_params    = list(self._seen_params_map.values())
            self.extracted_endpoints = list(self._seen_eps_map.values())
            Log.info(f"[resume] {len(self.extracted_params)} params, {len(self.extracted_endpoints)} endpoints")
            return

        for asset in self.js_assets:
            if not asset.fetched:
                continue
            label = asset.url.split("/")[-1][:40]
            for chunk in self._stream_chunks(asset.text, chunk_size=65536, overlap=2048):
                self._extract_from_chunk(chunk, label)
            self._scan_secrets(asset.text, label)

        self._cluster_params()

        self.extracted_params = sorted(
            self._seen_params_map.values(),
            key=lambda p: (-p.confidence, -p.occurrences)
        )
        self.extracted_endpoints = sorted(
            self._seen_eps_map.values(),
            key=lambda e: (-e.occurrences, not e.sensitive, e.category)
        )

        Log.info(f"Extracted {len(self.extracted_params)} unique params from JS")
        Log.info(f"Extracted {len(self.extracted_endpoints)} unique endpoints from JS")
        if self.secrets:
            Log.hit(f"Secrets found: {len(self.secrets)}")
            for s in self.secrets[:5]:
                Log.hit(f"  [{s.type_}/{s.severity}] {s.label}: {s.value[:60]}")

        self.checkpoint.save(3, {
            "params":    [dataclasses.asdict(p) for p in self.extracted_params],
            "endpoints": [dataclasses.asdict(e) for e in self.extracted_endpoints],
            "secrets":   [dataclasses.asdict(s) for s in self.secrets],
        })

    def _stream_chunks(self, text: str, chunk_size: int, overlap: int) -> Iterator[str]:
        """Yield overlapping fixed-size windows so patterns don't split at boundaries."""
        i = 0
        while i < len(text):
            yield text[i:i + chunk_size]
            i += chunk_size - overlap

    def _extract_from_chunk(self, chunk: str, label: str) -> None:
        for pat_name, rx in JS_PATTERNS:
            if rx is None:
                continue
            try:
                for m in rx.finditer(chunk):
                    # Param-name-yielding patterns
                    if pat_name in (
                        "url_param_names", "obj_param_names", "url_search_params",
                        "formdata_append", "template_param", "openapi_param",
                        "template_path_segment"
                    ):
                        pname = (m.group(1) or "").strip()
                        # Filter JS keywords and single-char noise
                        if (pname and len(pname) >= 2 and len(pname) <= 60
                                and pname.lower() not in _JS_KEYWORDS):
                            self._add_param(pname, pat_name, label, m.group(0)[:80])

                    elif pat_name == "route_param":
                        raw_match = m.group(0)
                        # m.group(1) captures {param} form; otherwise strip leading /:" chars
                        pname = (m.group(1) or raw_match.lstrip("/:{'\"`").rstrip(" }'\"`")).strip()
                        # Reject JS keywords, short noise, and anything starting with a digit
                        if (pname and len(pname) >= 2 and len(pname) <= 40
                                and pname.lower() not in _JS_KEYWORDS
                                and not pname[0].isdigit()
                                and re.match(r'^[a-zA-Z_][a-zA-Z0-9_]*$', pname)):
                            self._add_param(pname, pat_name, label, raw_match)

                    # Endpoint-yielding patterns
                    elif pat_name in (
                        "api_call", "xhr_open", "json_kv", "ts_kv",
                        "api_path", "same_origin", "websocket",
                        "sensitive_ext", "url_constructor", "dynamic_import"
                    ):
                        raw = (m.group(1) or m.group(2) or m.group(0) or "").strip()
                        if raw:
                            self._add_endpoint(raw, pat_name, label)

                    # AWS/LLM config: both param and potential secret surface
                    elif pat_name in ("aws_amplify_param", "llm_config"):
                        val      = (m.group(1) or "").strip()
                        full_key = m.group(0).split("=")[0].split(":")[0].strip().strip("'\"` ")
                        if full_key:
                            self._add_param(full_key, pat_name, label, val[:80], confidence=2)

                    # Next.js config: scan inner KV
                    elif pat_name == "nextjs_config":
                        inner = m.group(1)
                        for km in re.finditer(r'[\'"]?([a-zA-Z_][a-zA-Z0-9_]{2,40})[\'"]?\s*:', inner):
                            self._add_param(km.group(1), pat_name, label, inner[:60])

                    # PostMessage sink: surface as endpoint-risk marker
                    elif pat_name == "postmessage_sink":
                        self._add_endpoint(f"postMessage-sink://{label}", pat_name, label)

            except re.error:
                continue

    def _add_param(
        self, name: str, pattern: str, js_file: str,
        context: str = "", confidence: int = 1,
    ) -> None:
        key = name.lower()
        if key in self._seen_params_map:
            ep = self._seen_params_map[key]
            ep.occurrences += 1
            if ep.occurrences >= 3:
                ep.confidence = min(ep.confidence + 1, 2)
        else:
            self._seen_params_map[key] = ExtractedParam(
                name=name, source_pattern=pattern, js_file=js_file,
                context=context[:120], occurrences=1, confidence=confidence
            )

    def _add_endpoint(self, raw: str, pattern: str, js_file: str) -> None:
        raw = raw.strip().strip("'\"` ")
        if not raw or len(raw) < 3 or len(raw) > 400:
            return
        if raw.startswith("/"):
            url = self.base_url + raw
        elif raw.startswith(("http", "wss", "ws", "postMessage")):
            url = raw
        else:
            return
        # Scope enforcement: only same-origin
        parsed_url = urllib.parse.urlparse(url)
        if parsed_url.scheme in ("http", "https") and self.hostname not in parsed_url.netloc:
            return
        if url in self._seen_eps_map:
            self._seen_eps_map[url].occurrences += 1
            return
        cat = "other"
        for cname, crx in self.CATEGORY_RX:
            if crx.search(url.lower()):
                cat = cname
                break
        sensitive = bool(self.HOT_RX.search(url))
        self._seen_eps_map[url] = ExtractedEndpoint(
            url=url, pattern=pattern, js_file=js_file,
            category=cat, sensitive=sensitive, occurrences=1
        )

    def _scan_secrets(self, text: str, label: str) -> None:
        for type_, slabel, severity, rx in SECRET_PATTERNS:
            try:
                for m in rx.finditer(text):
                    val = (m.group(1) if m.lastindex else m.group(0)).strip()
                    if not val or len(val) < 8 or val in self._seen_secret_vals:
                        continue
                    self._seen_secret_vals.add(val)
                    ctx_start = max(0, m.start() - 25)
                    ctx = text[ctx_start: m.start() + len(val) + 25].replace("\n", " ").strip()
                    self.secrets.append(Secret(
                        type_=type_, label=slabel, severity=severity,
                        value=val[:80], js_file=label, context=ctx[:120]
                    ))
            except re.error:
                continue

    def _cluster_params(self) -> None:
        """Boost confidence of param names that appear as camelCase/underscore cluster variants."""
        clusters: dict[str, list[str]] = defaultdict(list)
        for key in list(self._seen_params_map.keys()):
            flat = re.sub(r'[_\-]', '', key.lower())
            flat = re.sub(r'([a-z])([A-Z])', lambda mm: mm.group(1)+mm.group(2).lower(), flat)
            clusters[flat].append(key)
        for flat, variants in clusters.items():
            if len(variants) > 1:
                for v in variants:
                    if v in self._seen_params_map:
                        ep = self._seen_params_map[v]
                        ep.occurrences += len(variants) - 1
                        ep.confidence   = min(ep.confidence + 1, 2)

    # ── Stage 4: Baseline + GraphQL introspection ─────────────────────────────

    def stage4_baseline(self) -> None:
        Log.stage(4, "Endpoint baseline + GraphQL introspection")
        if self.args.resume and self.checkpoint.exists(4):
            Log.info("[resume] Stage 4 skipped")
            return

        probe_paths = [
            "/robots.txt", "/sitemap.xml", "/sitemap_index.xml",
            "/.well-known/openid-configuration", "/.well-known/security.txt",
            "/.well-known/jwks.json",
            "/graphql", "/api/graphql", "/v1/graphql", "/graphql/v1",
            "/api/swagger", "/swagger-ui.html", "/openapi.json", "/openapi.yaml",
            "/api-docs", "/api-docs.json", "/docs/swagger.json",
            "/.git/config", "/.env", "/.env.local", "/.env.production", "/.env.example",
            "/actuator/health", "/actuator/env", "/actuator/mappings", "/actuator/beans",
            "/server-status", "/metrics", "/debug/vars", "/debug/pprof/",
            "/api/v1", "/api/v2", "/api/v3", "/api/v4",
            "/manifest.json", "/asset-manifest.json",
            "/__admin/", "/__debug__/", "/console",
            "/internal/health", "/internal/status",
            "/v1/internal", "/api/internal",
            "/wp-login.php", "/wp-json/wp/v2/users",
        ]
        graphql_eps: list[str] = []

        def probe_one(path: str) -> None:
            url = self.base_url + path
            status, hdrs = http_head(url, timeout=8)
            if status == 405:
                status, hdrs, body = http_get(url, timeout=8)
            else:
                body = b""
                if status in (200, 301, 302, 403):
                    _, _, body = http_get(url, timeout=8)
            if status in (200, 301, 302, 403):
                ct = hdrs.get("Content-Type", hdrs.get("content-type", ""))
                sz = len(body)
                if status == 200:
                    Log.good(f"  {status} {path} ({sz}B) CT={ct[:40]}")
                    self._add_endpoint(path, "probe", "[probe]")
                    if "graphql" in path.lower() and sz > 0:
                        graphql_eps.append(url)
                else:
                    Log.info(f"  {status} {path}")

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as ex:
            list(ex.map(probe_one, probe_paths))

        for gql_url in graphql_eps[:2]:
            self._graphql_introspect(gql_url)
        self.checkpoint.save(4, {"done": True})

    def _graphql_introspect(self, url: str) -> None:
        Log.info(f"GraphQL introspection: {url}")
        query = json.dumps({
            "query": "{ __schema { types { name fields { name args { name } } } } }",
            "operationName": "IntrospectionQuery",
        }).encode()
        status, _, body = http_post(url, query, timeout=12)
        if status != 200 or not body:
            Log.warn(f"Introspection failed ({status})")
            return
        try:
            schema = json.loads(body)
            self.graphql_schema = schema
            count = 0
            for t in schema.get("data", {}).get("__schema", {}).get("types", []):
                for field in (t.get("fields") or []):
                    fname = field.get("name", "")
                    if fname and not fname.startswith("__"):
                        self._add_param(fname, "graphql-introspection", "[graphql]", t.get("name",""), confidence=2)
                        count += 1
                    for arg in (field.get("args") or []):
                        aname = arg.get("name", "")
                        if aname:
                            self._add_param(aname, "graphql-arg", "[graphql]", fname, confidence=2)
                            count += 1
            Log.hit(f"GraphQL introspection: {count} fields/args extracted as param candidates")
        except Exception as e:
            Log.warn(f"GraphQL parse error: {e}")

    # ── Stage 5: Smart param fuzzing ──────────────────────────────────────────

    def stage5_fuzz(self) -> None:
        if not self.args.fuzz_params:
            Log.stage(5, "Hidden param fuzz (skipped — use --fuzz-params)")
            return
        Log.stage(5, "Smart param fuzzing (confidence-ordered, circuit-broken, scope-locked)")
        if self.args.resume and self.checkpoint.exists(5):
            for item in (self.checkpoint.load(5) or {}).get("results", []):
                self.fuzz_results.append(FuzzResult(**item))
            Log.info(f"[resume] {len(self.fuzz_results)} results loaded")
            return

        # Build unified param list ordered by priority
        seen_names: set[str] = set()
        all_params: list[tuple[str, str, bool, str, int]] = []

        for ep in self.extracted_params:
            n = ep.name
            if n not in seen_names and len(n) <= 60:
                seen_names.add(n)
                all_params.append((n, f"js:{ep.source_pattern}", False, "medium", ep.confidence * 10 + ep.occurrences))

        for name, cat, ssrf, sev in self.wordlist_params:
            if name not in seen_names:
                seen_names.add(name)
                all_params.append((name, cat, ssrf, sev, 5 if ssrf else 1))

        all_params.sort(key=lambda x: -x[4])

        # Build scope-locked fuzz targets
        fuzz_targets: list[str] = []
        seen_ft: set[str] = set()
        for ep in self.extracted_endpoints:
            p = urllib.parse.urlparse(ep.url)
            if self.hostname not in p.netloc:
                continue
            if ep.category in ("api", "auth", "admin", "graphql", "debug", "file"):
                if ep.url not in seen_ft:
                    fuzz_targets.append(ep.url)
                    seen_ft.add(ep.url)

        base_root = self.base_url + "/"
        if base_root not in seen_ft:
            fuzz_targets.insert(0, base_root)
        fuzz_targets = fuzz_targets[:self.args.max_fuzz_endpoints]

        Log.info(f"Fuzzing {len(all_params)} params × {len(fuzz_targets)} endpoints")

        SENTINEL    = "PIPELINECANARY" + hashlib.md5(self.hostname.encode()).hexdigest()[:8]
        SSRF_CANARY = f"http://169.254.169.254/latest/meta-data/?{SENTINEL}"

        baselines: dict[str, tuple[int, int]] = {}
        for url in fuzz_targets:
            st, _, bd = http_get(url, timeout=8)
            baselines[url] = (st, len(bd))

        work_q: queue.Queue = queue.Queue()
        for url in fuzz_targets:
            for pname, pcat, ssrf, psev, _ in all_params:
                work_q.put((url, pname, pcat, ssrf, psev))

        result_lock = threading.Lock()

        def fuzz_worker() -> None:
            while True:
                try:
                    url, pname, pcat, ssrf, psev = work_q.get_nowait()
                except queue.Empty:
                    break
                try:
                    self.breaker.wait_if_open(self.hostname)
                    if self.oom_watchdog.throttled.is_set():
                        time.sleep(0.5)
                    self._fuzz_one(url, pname, pcat, ssrf, psev, baselines, SENTINEL, SSRF_CANARY, result_lock)
                finally:
                    work_q.task_done()

        with concurrent.futures.ThreadPoolExecutor(max_workers=self.threads) as ex:
            concurrent.futures.wait([ex.submit(fuzz_worker) for _ in range(self.threads)])

        interesting = sum(1 for r in self.fuzz_results if r.interesting)
        Log.info(f"Fuzz done — {len(self.fuzz_results)} interesting ({interesting} flagged)")
        self.checkpoint.save(5, {"results": [dataclasses.asdict(r) for r in self.fuzz_results]})

    def _fuzz_one(
        self, url: str, pname: str, pcat: str, ssrf: bool, psev: str,
        baselines: dict, sentinel: str, ssrf_canary: str, lock: threading.Lock,
    ) -> None:
        base_status, base_len = baselines.get(url, (0, 0))
        inject_val = ssrf_canary if ssrf else sentinel

        sep      = "&" if "?" in url else "?"
        fuzz_url = f"{url}{sep}{pname}={urllib.parse.quote(inject_val)}"
        status, hdrs, body = http_get(fuzz_url, timeout=9)

        if status in (429, 503, 0):
            self.breaker.record_error(self.hostname, status)
            time.sleep(min(2 ** (self.fuzz_results.__len__() % 4 + 1), 30))
            return

        body_text = body.decode("utf-8", errors="replace")
        new_len   = len(body)

        reflected      = sentinel in body_text
        len_delta      = abs(new_len - base_len)
        status_changed = (status != base_status) and status not in (400, 404, 429)
        interesting    = reflected or status_changed or (len_delta > 300 and base_len > 0)

        # POST JSON probe for API endpoints (only if GET yielded nothing interesting)
        method = "GET"
        if not reflected and "api" in url.lower():
            p_data = json.dumps({pname: inject_val}).encode()
            p_status, _, p_body = http_post(url, p_data, timeout=9)
            if p_status not in (400, 404, 405, 429, 0):
                if sentinel in p_body.decode("utf-8", errors="replace"):
                    reflected   = True
                    interesting = True
                    method      = "POST"
                    status      = p_status
                    new_len     = len(p_body)

        if not interesting:
            return

        note = ""
        sev  = psev
        if reflected:
            note = "REFLECTED"
            sev  = "high"
        if ssrf and interesting:
            note = f"SSRF_CANDIDATE {note}".strip()
            sev  = "critical"
        elif status_changed and not reflected:
            note = f"STATUS {base_status}→{status}"
        elif len_delta > 300 and not reflected:
            note = f"LEN_DELTA +{len_delta}"

        result = FuzzResult(
            endpoint=url, param=pname, category=pcat, method=method,
            status_before=base_status, status_after=status,
            length_before=base_len,   length_after=new_len,
            reflected=reflected, ssrf_flagged=ssrf,
            interesting=interesting, severity=sev, note=note,
        )
        with lock:
            self.fuzz_results.append(result)

        if reflected:
            Log.hit(f"REFLECTED {pname}= on {url} [{method}]")
        elif ssrf and interesting:
            Log.hit(f"SSRF_CANDIDATE {pname}= on {url}")
        elif status_changed:
            Log.warn(f"Status {base_status}→{status} on {url}?{pname}=")
        else:
            Log.info(f"Len delta +{len_delta}B on {url}?{pname}=")

    # ── Stage 6: SSRF candidate analysis + severity ───────────────────────────

    def stage6_ssrf_tag(self) -> None:
        Log.stage(6, "SSRF candidate analysis + severity tagging")

        ssrf_js_params = [p for p in self.extracted_params if p.name in self._ssrf_names]
        ssrf_eps       = []
        for ep in self.extracted_endpoints:
            parsed = urllib.parse.urlparse(ep.url)
            if any(p in self._ssrf_names for p in urllib.parse.parse_qs(parsed.query).keys()):
                ssrf_eps.append(ep)

        Log.info(f"SSRF-prone endpoints:  {len(ssrf_eps)}")
        Log.info(f"SSRF-prone JS params:  {len(ssrf_js_params)}")
        for p in ssrf_js_params[:15]:
            Log.warn(f"  [{p.source_pattern}] '{p.name}' (conf={p.confidence}) in {p.js_file}")

        critical_secs = [s for s in self.secrets if s.severity == "critical"]
        if critical_secs:
            Log.hit(f"Critical secrets: {len(critical_secs)}")
            for s in critical_secs:
                Log.hit(f"  [{s.type_}] {s.label} — {s.js_file}")

    # ── Stage 7: JSON report + Nuclei templates + aux files ───────────────────

    def stage7_report(self) -> pathlib.Path:
        Log.stage(7, "JSON report (schema_version=4) + Nuclei templates + aux files")

        cat_counts: dict[str, int] = defaultdict(int)
        for _, cat, _, _ in self.wordlist_params:
            cat_counts[cat] += 1

        payload = {
            "schema_version":   SCHEMA_VERSION,
            "pipeline_version": PIPELINE_VERSION,
            "meta": {
                "target":              self.base_url,
                "hostname":            self.hostname,
                "scannedAt":           time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "jsAssetsTotal":       len(self.js_assets),
                "jsAssetsFetched":     sum(1 for a in self.js_assets if a.fetched),
                "jsKB":                sum(a.size for a in self.js_assets if a.fetched) // 1024,
                "extractedParams":     len(self.extracted_params),
                "extractedEndpoints":  len(self.extracted_endpoints),
                "secrets":             len(self.secrets),
                "fuzzResults":         len(self.fuzz_results),
                "fuzzInteresting":     sum(1 for r in self.fuzz_results if r.interesting),
                "fuzzReflected":       sum(1 for r in self.fuzz_results if r.reflected),
                "cspOrigins":          self.csp_origins,
                "graphqlIntrospected": bool(self.graphql_schema),
            },
            "js_assets": [
                {"url": a.url, "sha256": a.sha256, "sizeKB": a.size//1024, "occurrences": a.occurrences}
                for a in self.js_assets if a.fetched
            ],
            "params": [
                {
                    "name":       p.name,
                    "pattern":    p.source_pattern,
                    "source":     p.js_file,
                    "context":    p.context,
                    "confidence": p.confidence,
                    "occurrences":p.occurrences,
                    "ssrfRisk":   p.name in self._ssrf_names,
                }
                for p in self.extracted_params
            ],
            "endpoints": [
                {
                    "url":        e.url,
                    "pattern":    e.pattern,
                    "source":     e.js_file,
                    "category":   e.category,
                    "sensitive":  e.sensitive,
                    "occurrences":e.occurrences,
                }
                for e in self.extracted_endpoints
            ],
            "secrets": [
                {"type": s.type_, "label": s.label, "severity": s.severity,
                 "value": s.value, "source": s.js_file, "context": s.context}
                for s in self.secrets
            ],
            "fuzz_results": [
                {
                    "endpoint":     r.endpoint,  "param":        r.param,
                    "category":     r.category,  "method":       r.method,
                    "statusBefore": r.status_before, "statusAfter": r.status_after,
                    "lengthBefore": r.length_before, "lengthAfter": r.length_after,
                    "reflected":    r.reflected,  "ssrfFlagged":  r.ssrf_flagged,
                    "severity":     r.severity,   "note":         r.note,
                }
                for r in self.fuzz_results if r.interesting
            ],
            "wordlist_stats": {
                "total":       len(self.wordlist_params),
                "categories":  dict(cat_counts),
                "ssrf_count":  len(self._ssrf_names),
                "ssrf_params": sorted(self._ssrf_names),
            },
        }

        # ── Main JSON report
        out_file = self.out_dir / f"recon-{self.hostname}-{int(time.time())}.json"
        out_file.write_text(json.dumps(payload, indent=2))
        Log.good(f"Report:    {out_file}")

        # ── extracted-params.txt
        params_file = self.out_dir / "extracted-params.txt"
        params_file.write_text("\n".join(p.name for p in self.extracted_params))
        Log.good(f"Params:    {params_file}")

        # ── endpoints.txt  (path-only, same-origin)
        eps_file = self.out_dir / "endpoints.txt"
        eps_lines = []
        for e in self.extracted_endpoints:
            if e.url.startswith(self.base_url):
                eps_lines.append(urllib.parse.urlparse(e.url).path)
        eps_file.write_text("\n".join(dict.fromkeys(eps_lines)))
        Log.good(f"Endpoints: {eps_file}")

        # ── secrets.json
        if self.secrets:
            sec_file = self.out_dir / "secrets.json"
            sec_file.write_text(json.dumps([dataclasses.asdict(s) for s in self.secrets], indent=2))
            Log.hit(f"Secrets:   {sec_file}")

        # ── Nuclei templates (optional)
        if getattr(self.args, "generate_nuclei", False):
            self._write_nuclei_templates()

        return out_file

    def _write_nuclei_templates(self) -> None:
        """Generate nuclei-go compatible YAML templates from pipeline findings.
        
        nuclei-go requires the 'http:' key (not 'requests:') with:
          - proper id field (lowercase, hyphenated)
          - info block with name, author, severity, tags, description
          - http block with method, path, headers, matchers
          - matchers use proper condition and type specifications
        """
        tpl_dir = self.out_dir / "nuclei-templates"
        tpl_dir.mkdir(exist_ok=True)
        host_slug = self.hostname.replace(".", "-")

        # SSRF template (nuclei-go compatible format)
        ssrf_params = [p for p in self.extracted_params if p.name in self._ssrf_names][:20]
        if ssrf_params:
            paths = "\n".join(
                f'      - "{{{{BaseURL}}}}?{p.name}=http://169.254.169.254/latest/meta-data/"'
                for p in ssrf_params
            )
            tpl = f"""id: bb-ssrf-{host_slug}
info:
  name: SSRF Parameter Discovery - {self.hostname}
  author: recon_pipeline_v4
  severity: high
  description: |
    Discovered SSRF-vulnerable parameters on {self.hostname} via JS analysis
    and parameter fuzzing. These parameters accept URL-type input that can
    reach cloud instance metadata endpoints.
  reference:
    - https://owasp.org/www-community/attacks/Server_Side_Request_Forgery
  tags: ssrf,discovery,bb2026,cloud-metadata
  classification:
    cvss-metrics: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
    cvss-score: 7.5
    cwe-id: CWE-918
http:
  - method: GET
    path:
{paths}
    headers:
      User-Agent: Mozilla/5.0 (compatible; recon_pipeline/4.0)
    matchers-condition: or
    matchers:
      - type: word
        words:
          - "ami-id"
          - "instance-type"
          - "security-credentials"
          - "iam"
          - "accountId"
        part: body
        condition: or
      - type: regex
        regex:
          - "(?:ami-[0-9a-f]{8,}|i-[0-9a-f]{8,}|AKIA[0-9A-Z]{16})"
        part: body
      - type: status
        status:
          - 200
    extractors:
      - type: regex
        name: metadata_leak
        regex:
          - "ami-[0-9a-f]+"
          - "AKIA[0-9A-Z]{16}"
        part: body
"""
            (tpl_dir / "ssrf-params.yaml").write_text(tpl)

        # IDOR template (nuclei-go compatible format)
        idor_params = [p for p in self.extracted_params
                       if any(k in p.name.lower() for k in ("id","user","account","org","tenant"))][:15]
        if idor_params:
            paths = "\n".join(
                f'      - "{{{{BaseURL}}}}?{p.name}=1"\n      - "{{{{BaseURL}}}}?{p.name}=2"'
                for p in idor_params
            )
            tpl = f"""id: bb-idor-{host_slug}
info:
  name: IDOR Parameter Discovery - {self.hostname}
  author: recon_pipeline_v4
  severity: medium
  description: |
    Discovered IDOR-vulnerable parameters on {self.hostname} via JS analysis.
    These parameters accept object identifiers that may allow cross-user access.
  reference:
    - https://owasp.org/www-community/attacks/Insecure_Direct_Object_References
  tags: idor,discovery,bb2026,bola
  classification:
    cvss-metrics: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N
    cvss-score: 7.5
    cwe-id: CWE-639
http:
  - method: GET
    path:
{paths}
    headers:
      User-Agent: Mozilla/5.0 (compatible; recon_pipeline/4.0)
    matchers-condition: or
    matchers:
      - type: status
        status:
          - 200
          - 403
    extractors:
      - type: regex
        name: idor_response
        regex:
          - '"(?:id|user|email|name)".*?:.*?"[^"]+"'
        part: body
"""
            (tpl_dir / "idor-params.yaml").write_text(tpl)

        # Secret disclosure template (nuclei-go compatible format)
        if self.secrets:
            matchers = "\n".join(
                f'      - type: word\n        words:\n          - "{s.value[:20].replace(chr(34),"")}"\n        part: body'
                for s in self.secrets[:10]
            )
            tpl = f"""id: bb-secrets-{host_slug}
info:
  name: Secret Disclosure - {self.hostname}
  author: recon_pipeline_v4
  severity: critical
  description: |
    Discovered hardcoded secrets in JavaScript bundles on {self.hostname}.
    Secrets include API keys, tokens, and connection strings that are
    accessible to any user loading the page.
  reference:
    - https://owasp.org/www-community/vulnerabilities/Use_of_hard-coded_cryptographic_key
  tags: secrets,disclosure,bb2026,exposure
  classification:
    cvss-metrics: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H
    cvss-score: 9.8
    cwe-id: CWE-798
http:
  - method: GET
    path:
      - "{{{{BaseURL}}}}"
    headers:
      User-Agent: Mozilla/5.0 (compatible; recon_pipeline/4.0)
    matchers-condition: or
    matchers:
{matchers}
"""
            (tpl_dir / "secret-disclosure.yaml").write_text(tpl)

        Log.good(f"Nuclei:    {tpl_dir}")

    # ── Summary ───────────────────────────────────────────────────────────────

    def print_summary(self) -> None:
        c = Log.CYAN; b = Log.BOLD; r = Log.RESET
        g = Log.GREEN; y = Log.YELLOW; m = Log.MAGENTA
        print(f"\n{b}{c}{'═'*62}{r}")
        print(f"{b}{c}  RECON PIPELINE {PIPELINE_VERSION} — SUMMARY{r}")
        print(f"{b}{c}{'═'*62}{r}")
        print(f"  Target        : {b}{self.base_url}{r}")
        print(f"  JS assets     : {g}{sum(1 for a in self.js_assets if a.fetched)}/{len(self.js_assets)}{r}  ({sum(a.size for a in self.js_assets if a.fetched)//1024} KB)")
        print(f"  Params (JS)   : {g}{len(self.extracted_params)}{r}")
        print(f"  Endpoints     : {g}{len(self.extracted_endpoints)}{r}")
        print(f"  Secrets       : {(m+b) if self.secrets else g}{len(self.secrets)}{r}")
        if self.csp_origins:
            print(f"  CSP origins   : {g}{len(self.csp_origins)}{r} ({', '.join(self.csp_origins[:3])})")
        if self.fuzz_results:
            interesting = [r2 for r2 in self.fuzz_results if r2.interesting]
            reflected   = [r2 for r2 in interesting if r2.reflected]
            ssrf_hits   = [r2 for r2 in interesting if r2.ssrf_flagged]
            print(f"  Fuzz results  : {g}{len(interesting)}{r} interesting")
            print(f"  Reflected     : {(m+b) if reflected else g}{len(reflected)}{r}")
            print(f"  SSRF hits     : {(m+b) if ssrf_hits else g}{len(ssrf_hits)}{r}")
            if reflected:
                print(f"\n  {b}{m}Reflected params:{r}")
                for fr in reflected[:10]:
                    print(f"    {y}{fr.param}{r} [{fr.method}] → {fr.endpoint}")
        # Endpoint categories
        cats: dict[str, int] = {}
        for ep in self.extracted_endpoints:
            cats[ep.category] = cats.get(ep.category, 0) + 1
        if cats:
            print(f"\n  Endpoint categories:")
            for cat, n in sorted(cats.items(), key=lambda x: -x[1]):
                hot = f" {m}←{r}" if cat in ("auth","admin","graphql","debug") else ""
                print(f"    {c}{cat:22s}{r} {g}{n:4d}{r}{hot}")
        # High-confidence params
        hc = [p for p in self.extracted_params if p.confidence >= 2][:10]
        if hc:
            print(f"\n  High-confidence params (conf=2):")
            for p in hc:
                ssrf_tag = f" {m}[SSRF]{r}" if p.name in self._ssrf_names else ""
                print(f"    {c}{p.name:30s}{r} ×{p.occurrences}{ssrf_tag} [{p.source_pattern}]")
        # Secrets
        if self.secrets:
            print(f"\n  {b}{m}Secrets:{r}")
            for s in self.secrets[:8]:
                print(f"    {m}[{s.severity.upper():8s}]{r} {s.label} — {s.value[:50]}")
        print(f"\n{b}{c}{'═'*62}{r}\n")

    # ── Run ───────────────────────────────────────────────────────────────────

    def run(self) -> int:
        t0 = time.time()
        self.oom_watchdog.start()
        if not self.args.resume:
            self.checkpoint.clear_all()
        try:
            if not self.stage0_check():
                return 1
            self.stage1_discover_js()
            self.stage2_fetch_js()
            self.stage3_extract()
            self.stage4_baseline()
            self.stage5_fuzz()
            self.stage6_ssrf_tag()
            report = self.stage7_report()
            self.print_summary()
        finally:
            self.oom_watchdog.stop()
        Log.good(f"Done in {time.time()-t0:.1f}s — {report}")
        return 0


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────

def dump_wordlist(extra_file: str | None = None) -> None:
    wl = list(PARAM_WORDLIST)
    if extra_file:
        existing = {n for n, _, _, _ in wl}
        try:
            with open(extra_file) as fh:
                for line in fh:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = line.split("\t")
                    if parts[0] not in existing:
                        cat  = parts[1] if len(parts) > 1 else "custom"
                        ssrf = parts[2].lower() == "ssrf" if len(parts) > 2 else False
                        sev  = parts[3] if len(parts) > 3 else "medium"
                        wl.append((parts[0], cat, ssrf, sev))
        except Exception as e:
            print(f"# Warning: {extra_file}: {e}", file=sys.stderr)

    print(f"# recon_pipeline_v4 — 2026 hidden param wordlist")
    print(f"# schema_version={SCHEMA_VERSION}  pipeline={PIPELINE_VERSION}")
    print(f"# total: {len(wl)}")
    print(f"# columns: param_name\\tcategory\\tssrf_risk\\tseverity")
    print()
    cats = sorted({c for _, c, _, _ in wl})
    for cat in cats:
        entries = [(n, c, s, sv) for n, c, s, sv in wl if c == cat]
        print(f"# ── {cat.upper()} ({len(entries)}) ─────────────────────────")
        for name, c, ssrf, sev in entries:
            print(f"{name}\t{c}\t{'ssrf' if ssrf else '-'}\t{sev}")
        print()


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description=f"Bug Bounty Recon Pipeline {PIPELINE_VERSION} — JS param extraction + 2026 wordlist",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 recon_pipeline_v4.py -u https://target.com
  python3 recon_pipeline_v4.py -u https://target.com --fuzz-params --threads 25
  python3 recon_pipeline_v4.py -u https://target.com --resume
  python3 recon_pipeline_v4.py -u https://target.com --generate-nuclei
  python3 recon_pipeline_v4.py -u https://target.com --wordlist-file custom.txt
  python3 recon_pipeline_v4.py --wordlist > params.txt
  python3 recon_pipeline_v4.py --wordlist --wordlist-file custom.txt > full.txt

Chain after passive scan:
  ffuf -u https://t.com/api/FUZZ -w ./recon_out/t.com/endpoints.txt
  ffuf -u https://t.com/app?FUZZ=x -w ./recon_out/t.com/extracted-params.txt
  nuclei -u https://t.com -t ./recon_out/t.com/nuclei-templates/
        """
    )
    p.add_argument("-u", "--url",          help="Target URL (required unless --wordlist)")
    p.add_argument("--wordlist",           action="store_true",
                   help="Dump built-in 2026 param wordlist to stdout and exit")
    p.add_argument("--wordlist-file",      metavar="FILE",
                   help="Merge external wordlist TSV (param\\tcategory\\tssrf\\tseverity)")
    p.add_argument("--fuzz-params",        action="store_true", default=False,
                   help="Enable active hidden-param fuzzing (generates HTTP traffic)")
    p.add_argument("--resume",             action="store_true", default=False,
                   help="Resume from last checkpoint — skip completed stages")
    p.add_argument("--js-findings", default=None,
                   help="Path to jsreaper js-findings.json — enrich param fuzzing with JS-discovered endpoints and secrets")
    p.add_argument("--generate-nuclei",    action="store_true", default=False,
                   help="Write Nuclei YAML templates from scan results")
    p.add_argument("--threads",            type=int, default=15,
                   help="Concurrent worker threads (default: 15; reduce on mobile)")
    p.add_argument("--timeout",            type=int, default=10,
                   help="HTTP timeout per request in seconds (default: 10)")
    p.add_argument("--out",                default="./recon_out",
                   help="Output directory (default: ./recon_out)")
    p.add_argument("--max-fuzz-endpoints", type=int, default=25,
                   help="Max endpoints to fuzz per run (default: 25)")
    p.add_argument("--oom-limit",          type=int, default=400,
                   help="OOM watchdog RSS ceiling in MB (default: 400, Termux-safe)")
    p.add_argument("--quiet",              action="store_true", default=False,
                   help="Suppress progress output (JSON report still written)")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    if args.wordlist:
        dump_wordlist(getattr(args, "wordlist_file", None))
        return 0
    if not args.url:
        print("Error: -u/--url is required (or use --wordlist)", file=sys.stderr)
        return 1
    if args.quiet:
        Log.quiet = True
    return ReconPipeline(args.url, args).run()


if __name__ == "__main__":
    sys.exit(main())
