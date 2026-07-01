#!/usr/bin/env python3
"""
graphql_depth_probe.py — Deep GraphQL Attack Surface Prober
============================================================
Performs targeted security testing of GraphQL endpoints beyond the basic
introspection check in apifuzz.py. Covers seven attack vectors:

  1. Introspection enabled (production misconfiguration)
  2. Field-level authorization gaps — authenticated vs unauthenticated schema diff
  3. Batch/alias query abuse — DoS / rate-limit bypass via query deduplication
  4. Fragment spreading CSRF — dangerous mutations accessible without state tokens
  5. Subscription endpoint exposure — WebSocket upgrade for pub/sub access
  6. Persisted query injection — arbitrary query injection via APQ extensions
  7. Nested query depth DoS — recursive fragment / field depth amplification

Input sources (auto-detected):
  --js  js-findings.json   (jsreaper.py output — extracts /graphql endpoints)
  --url https://t.com/graphql  (explicit endpoint)
  --scan recon-report-v2.json  (reconharvest.py — scans all live hosts)

Usage:
  python3 graphql_depth_probe.py --js js-findings.json --domain target.com
  python3 graphql_depth_probe.py --url https://api.target.com/graphql
  python3 graphql_depth_probe.py --scan recon-report-v2.json --auth "Bearer TOKEN"

For authorized penetration testing and bug bounty research only.
"""

import argparse
import asyncio
import hashlib
import json
import logging
import os
import re
import sys
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse, urljoin

log = logging.getLogger("graphql_probe")

try:
    import httpx
    HAS_HTTPX = True
except ImportError:
    HAS_HTTPX = False

UA = "Mozilla/5.0 (compatible; GraphQLProbe/1.0)"

# ─────────────────────────────────────────────────────────────────────────────
# GraphQL Common Endpoint Paths
# ─────────────────────────────────────────────────────────────────────────────

GRAPHQL_PATHS = [
    "/graphql", "/graphql/v1", "/graphql/v2",
    "/api/graphql", "/api/v1/graphql", "/api/v2/graphql",
    "/v1/graphql", "/v2/graphql", "/query",
    "/gql", "/graph", "/data",
    "/graphiql",       # GraphiQL IDE (almost always allows introspection)
    "/playground",     # Apollo Playground
    "/altair",
]

# ─────────────────────────────────────────────────────────────────────────────
# Introspection Query
# ─────────────────────────────────────────────────────────────────────────────

INTROSPECTION_QUERY = """
query IntrospectionQuery {
  __schema {
    queryType { name }
    mutationType { name }
    subscriptionType { name }
    types {
      name
      kind
      description
      fields(includeDeprecated: true) {
        name
        description
        isDeprecated
        deprecationReason
        args { name type { name kind ofType { name kind } } }
        type { name kind ofType { name kind ofType { name kind } } }
      }
      inputFields { name type { name kind ofType { name kind } } }
      interfaces { name }
      enumValues(includeDeprecated: true) { name isDeprecated }
      possibleTypes { name }
    }
    directives {
      name locations args { name type { name kind } }
    }
  }
}
"""

# Minimal introspection to test if introspection is enabled
INTROSPECTION_PROBE = '{"query":"{__schema{queryType{name}}}"}'

# ─────────────────────────────────────────────────────────────────────────────
# Attack Payloads
# ─────────────────────────────────────────────────────────────────────────────

# Alias-based batch abuse (20 aliased queries in one request)
BATCH_ALIAS_QUERY = json.dumps({
    "query": "\n".join(
        f"alias{i}: __typename" for i in range(20)
    )
})

# Deep nested query (recursive depth amplification)
def _make_depth_query(depth: int = 15) -> str:
    """Build a deeply nested query to test depth limiting."""
    # Generic depth bomb using __type introspection nesting
    inner = "name"
    for _ in range(depth):
        inner = f"ofType {{ name kind {inner} }}"
    return json.dumps({"query": f"{{ __type(name: \"String\") {{ {inner} }} }}"})

# Fragment spreading CSRF test mutations
CSRF_MUTATION_PROBES = [
    '{"query":"mutation { __typename }"}',     # minimal mutation probe
    '{"query":"mutation TestCSRF { createUser(input:{email:\\"x@x.com\\"}) { id } }"}',
    '{"query":"mutation { updateProfile(input:{name:\\"test\\"}) { id } }"}',
    '{"query":"mutation { deleteAccount(id:\\"1\\") { success } }"}',
]

# Persisted query injection
APQ_EXTENSION_PROBE = json.dumps({
    "query": "{ __typename }",
    "extensions": {
        "persistedQuery": {
            "version": 1,
            "sha256Hash": "aabbccdd" * 8   # fake hash — server should reject or reveal
        }
    }
})


# ─────────────────────────────────────────────────────────────────────────────
# Finding Schema
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class GQLFinding:
    host:       str
    url:        str
    check:      str
    severity:   str
    title:      str
    evidence:   str
    poc:        str
    vuln_class: str = "GRAPHQL"
    chain_tags: list[str] = field(default_factory=lambda: ["graphql","api"])

    def to_dict(self) -> dict:
        fid = hashlib.sha256(
            f"{self.host}|{self.vuln_class}|{self.check}|{self.url}".encode()
        ).hexdigest()[:12]
        return {
            "finding_id":  fid,
            "tool":        "graphql_depth_probe",
            "host":        self.host,
            "url":         self.url,
            "vuln_class":  self.vuln_class,
            "severity":    self.severity,
            "title":       self.title,
            "evidence":    self.evidence,
            "poc_curl":    self.poc,
            "chain_tags":  self.chain_tags,
            "check":       self.check,
        }


# ─────────────────────────────────────────────────────────────────────────────
# HTTP helpers
# ─────────────────────────────────────────────────────────────────────────────

def _waf_bypass_headers() -> dict:
    raw = os.environ.get("BB_WAF_BYPASS_HEADERS", "").strip()
    if not raw:
        return {}
    try:
        d = json.loads(raw)
        return {str(k): str(v) for k, v in d.items()} if isinstance(d, dict) else {}
    except Exception:
        return {}


async def _gql_post(
    client:  "httpx.AsyncClient",
    url:     str,
    body:    str,
    headers: Optional[dict] = None,
    timeout: float = 15.0,
) -> tuple[Optional[int], dict, float]:
    """POST a GraphQL query body. Returns (status, parsed_json_or_empty, elapsed_s)."""
    t0   = time.perf_counter()
    hdrs = {
        "Content-Type": "application/json",
        "Accept":       "application/json",
        **_waf_bypass_headers(),
        **(headers or {}),
    }
    try:
        r = await client.post(url, content=body.encode(), headers=hdrs, timeout=timeout)
        elapsed = time.perf_counter() - t0
        try:
            return r.status_code, r.json(), elapsed
        except Exception:
            return r.status_code, {"_raw": r.text[:2000]}, elapsed
    except Exception as e:
        log.debug(f"[gql] POST {url}: {e}")
        return None, {}, time.perf_counter() - t0


async def _gql_get(
    client:  "httpx.AsyncClient",
    url:     str,
    params:  Optional[dict] = None,
    headers: Optional[dict] = None,
) -> tuple[Optional[int], dict]:
    try:
        r = await client.get(url, params=params, headers=headers or {}, timeout=10.0)
        try:
            return r.status_code, r.json()
        except Exception:
            return r.status_code, {"_raw": r.text[:2000]}
    except Exception:
        return None, {}


# ─────────────────────────────────────────────────────────────────────────────
# Endpoint Discovery
# ─────────────────────────────────────────────────────────────────────────────

async def _discover_graphql_endpoints(
    client:   "httpx.AsyncClient",
    base_url: str,
) -> list[str]:
    """Probe common GraphQL paths on base_url."""
    found = []
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    async def _probe(path: str) -> Optional[str]:
        url = origin + path
        status, data, _ = await _gql_post(client, url, INTROSPECTION_PROBE)
        if status in (200, 400) and isinstance(data, dict):
            # 200 = works, 400 with GraphQL error = endpoint exists but rejected query
            if "data" in data or "errors" in data:
                return url
        # Also try GET with query param
        status2, data2 = await _gql_get(client, url,
                                         params={"query": "{__typename}"})
        if status2 == 200 and isinstance(data2, dict) and ("data" in data2 or "errors" in data2):
            return url
        return None

    tasks = [_probe(path) for path in GRAPHQL_PATHS]
    results = await asyncio.gather(*tasks)
    found = [r for r in results if r]
    return list(set(found))


# ─────────────────────────────────────────────────────────────────────────────
# Check 1: Introspection Enabled
# ─────────────────────────────────────────────────────────────────────────────

async def check_introspection(
    client: "httpx.AsyncClient",
    url:    str,
    host:   str,
    auth_headers: dict,
) -> tuple[Optional[GQLFinding], Optional[dict]]:
    """Returns (finding_or_None, schema_dict_or_None)."""
    # Full introspection
    status, data, _ = await _gql_post(
        client, url,
        json.dumps({"query": INTROSPECTION_QUERY}),
        headers=auth_headers,
    )
    schema = None
    if status == 200 and isinstance(data, dict):
        schema_data = data.get("data", {}).get("__schema")
        if schema_data:
            schema = schema_data
            type_count = len(schema_data.get("types", []))
            f = GQLFinding(
                host=host, url=url,
                check="introspection",
                severity="MEDIUM",
                title="GraphQL Introspection Enabled in Production",
                evidence=f"Full schema exposed: {type_count} types, "
                         f"queryType={schema_data.get('queryType',{}).get('name','?')}, "
                         f"mutationType={schema_data.get('mutationType',{}).get('name','?')}",
                poc=f'curl -sk -X POST {url} -H "Content-Type: application/json" '
                    f"-d '{{\"query\":\"{{__schema{{queryType{{name}}}}}}\"}}' | jq .",
                chain_tags=["graphql","introspection","api","disclosure"],
            )
            return f, schema

    return None, schema


# ─────────────────────────────────────────────────────────────────────────────
# Check 2: Field-Level Authorization Gap (Auth vs Unauth diff)
# ─────────────────────────────────────────────────────────────────────────────

async def check_auth_gap(
    client:       "httpx.AsyncClient",
    url:          str,
    host:         str,
    auth_headers: dict,
    schema:       Optional[dict],
) -> list[GQLFinding]:
    """
    Compare authenticated vs unauthenticated introspection schema.
    Fields present when authenticated but missing when unauthenticated
    that are accessible unauthenticated indicate authorization gaps.
    """
    if not schema:
        return []

    findings = []
    # Get unauth schema
    status_unauth, data_unauth, _ = await _gql_post(
        client, url, json.dumps({"query": INTROSPECTION_QUERY})
    )
    if status_unauth != 200 or not isinstance(data_unauth, dict):
        return []

    unauth_schema = data_unauth.get("data", {}).get("__schema", {})
    if not unauth_schema:
        return []

    # Compare type sets
    auth_types   = {t["name"] for t in schema.get("types", [])
                    if not t["name"].startswith("__")}
    unauth_types = {t["name"] for t in unauth_schema.get("types", [])
                    if not t["name"].startswith("__")}

    auth_only = auth_types - unauth_types
    unauth_only = unauth_types  # types visible without auth

    # Sensitive type names that should never be visible without auth
    sensitive_keywords = ["user","admin","payment","billing","token","secret",
                          "password","credential","private","internal","config",
                          "audit","log","session","role","permission"]
    exposed_sensitive = [
        t for t in unauth_only
        if any(kw in t.lower() for kw in sensitive_keywords)
    ]

    if exposed_sensitive:
        findings.append(GQLFinding(
            host=host, url=url,
            check="auth_gap",
            severity="HIGH",
            title="GraphQL Sensitive Types Accessible Without Authentication",
            evidence=f"Types visible unauthenticated containing sensitive keywords: "
                     f"{', '.join(sorted(exposed_sensitive)[:10])}",
            poc=f'curl -sk -X POST {url} -H "Content-Type: application/json" '
                f"-d '{{\"query\":\"{{ {exposed_sensitive[0]} {{ id }} }}\"}}' | jq .",
            chain_tags=["graphql","auth","authorization","idor","disclosure"],
        ))

    if auth_only:
        findings.append(GQLFinding(
            host=host, url=url,
            check="auth_gap_schema_diff",
            severity="LOW",
            title=f"GraphQL Schema Differs by Auth State ({len(auth_only)} auth-only types)",
            evidence=f"Auth-only types: {', '.join(sorted(auth_only)[:15])}",
            poc="Compare introspection results with and without Authorization header",
            chain_tags=["graphql","auth","disclosure"],
        ))

    return findings


# ─────────────────────────────────────────────────────────────────────────────
# Check 3: Alias/Batch Query Abuse
# ─────────────────────────────────────────────────────────────────────────────

async def check_batch_alias(
    client: "httpx.AsyncClient",
    url:    str,
    host:   str,
    auth_headers: dict,
) -> Optional[GQLFinding]:
    """Detect missing alias/batch rate limiting."""
    status, data, elapsed = await _gql_post(
        client, url, BATCH_ALIAS_QUERY, headers=auth_headers
    )
    if status != 200 or not isinstance(data, dict):
        return None

    # Success: server returned 20 aliased results without 429/400
    if "data" in data and not data.get("errors"):
        return GQLFinding(
            host=host, url=url,
            check="batch_alias",
            severity="MEDIUM",
            title="GraphQL Alias Batching — Rate Limit Bypass",
            evidence=f"20 aliased queries executed in single request without restriction "
                     f"(status={status}, elapsed={elapsed:.2f}s). "
                     f"Response keys: {list(data.get('data',{}).keys())[:5]}",
            poc=f'curl -sk -X POST {url} -H "Content-Type: application/json" '
                f"-d '{{\"query\":\"{{a0:__typename a1:__typename a2:__typename}}}}'",
            chain_tags=["graphql","dos","rate-limit","batch"],
        )
    return None


# ─────────────────────────────────────────────────────────────────────────────
# Check 4: Query Depth Limiting
# ─────────────────────────────────────────────────────────────────────────────

async def check_depth_limit(
    client: "httpx.AsyncClient",
    url:    str,
    host:   str,
    auth_headers: dict,
) -> Optional[GQLFinding]:
    """Test for missing query depth limiting (DoS via deeply nested queries)."""
    depth_query = _make_depth_query(depth=15)
    status, data, elapsed = await _gql_post(
        client, url, depth_query, headers=auth_headers, timeout=20.0
    )
    if status == 200 and isinstance(data, dict) and "data" in data:
        return GQLFinding(
            host=host, url=url,
            check="depth_limit",
            severity="LOW",
            title="GraphQL Missing Query Depth Limiting",
            evidence=f"15-level nested query completed in {elapsed:.2f}s without rejection. "
                     f"Deeper nesting may cause DoS.",
            poc=f'curl -sk -X POST {url} -H "Content-Type: application/json" '
                f'-d \'{depth_query}\' | jq .data',
            chain_tags=["graphql","dos","depth","amplification"],
        )
    return None


# ─────────────────────────────────────────────────────────────────────────────
# Check 5: Subscription Endpoint Exposure
# ─────────────────────────────────────────────────────────────────────────────

async def check_subscriptions(
    client: "httpx.AsyncClient",
    url:    str,
    host:   str,
    schema: Optional[dict],
) -> Optional[GQLFinding]:
    """Check if subscriptions are available and enumerate them."""
    if not schema:
        return None
    sub_type = schema.get("subscriptionType")
    if not sub_type:
        return None

    sub_type_name = sub_type.get("name", "Subscription")
    # Find subscription fields
    sub_fields = []
    for t in schema.get("types", []):
        if t["name"] == sub_type_name:
            sub_fields = [f["name"] for f in (t.get("fields") or [])]
            break

    if sub_type:
        # Try WebSocket endpoint
        ws_url = url.replace("https://", "wss://").replace("http://", "ws://")
        return GQLFinding(
            host=host, url=url,
            check="subscriptions",
            severity="MEDIUM",
            title=f"GraphQL Subscriptions Exposed ({len(sub_fields)} subscription fields)",
            evidence=f"Subscription type: {sub_type_name}. "
                     f"Fields: {', '.join(sub_fields[:10])}. "
                     f"WebSocket endpoint: {ws_url}",
            poc=f"wscat -c '{ws_url}' --execute "
                f"'{{\"type\":\"connection_init\",\"payload\":{{}}}}'",
            chain_tags=["graphql","subscriptions","websocket","realtime"],
        )
    return None


# ─────────────────────────────────────────────────────────────────────────────
# Check 6: Persisted Query Injection
# ─────────────────────────────────────────────────────────────────────────────

async def check_persisted_query(
    client: "httpx.AsyncClient",
    url:    str,
    host:   str,
    auth_headers: dict,
) -> Optional[GQLFinding]:
    """Test for Automatic Persisted Query (APQ) injection vulnerabilities."""
    status, data, _ = await _gql_post(
        client, url, APQ_EXTENSION_PROBE, headers=auth_headers
    )
    if not isinstance(data, dict):
        return None

    errors = data.get("errors", [])
    # APQ-specific error codes indicate APQ is enabled
    apq_errors = [e for e in errors
                  if e.get("extensions", {}).get("code") in
                  ("PERSISTED_QUERY_NOT_FOUND", "PERSISTED_QUERY_NOT_SUPPORTED")
                  or "PersistedQueryNotFound" in str(e)]
    # Or: server executed the query despite fake hash (APQ disabled but extensions parsed)
    if "data" in data and data.get("data", {}).get("__typename"):
        return GQLFinding(
            host=host, url=url,
            check="persisted_query",
            severity="LOW",
            title="GraphQL APQ Extension Accepted (Persisted Query Injection Surface)",
            evidence="Server accepted APQ extension payload with fake hash. "
                     "If cache poisoning via persisted queries is possible, "
                     "arbitrary queries may be injected.",
            poc=f'curl -sk -X POST {url} -H "Content-Type: application/json" '
                f"-d '{APQ_EXTENSION_PROBE}' | jq .",
            chain_tags=["graphql","apq","injection","cache"],
        )
    if apq_errors:
        return GQLFinding(
            host=host, url=url,
            check="persisted_query_enabled",
            severity="INFO",
            title="GraphQL Automatic Persisted Queries (APQ) Enabled",
            evidence=f"APQ error code received: {apq_errors[0].get('extensions',{}).get('code','')}. "
                     "APQ is active — test for query smuggling via pre-registered queries.",
            poc="Test with known persisted query hashes from JS bundle analysis",
            chain_tags=["graphql","apq","info"],
        )
    return None


# ─────────────────────────────────────────────────────────────────────────────
# Check 7: Dangerous Mutations Without CSRF Protection
# ─────────────────────────────────────────────────────────────────────────────

async def check_mutation_csrf(
    client: "httpx.AsyncClient",
    url:    str,
    host:   str,
) -> Optional[GQLFinding]:
    """
    Test if mutations can be performed via GET request or without CSRF token.
    GraphQL over GET with mutations = CSRF vulnerability.
    """
    # Test mutation via GET (should be rejected by spec)
    mutation_query = "mutation{__typename}"
    status, data = await _gql_get(
        client, url,
        params={"query": mutation_query},
    )
    if status == 200 and isinstance(data, dict) and "data" in data:
        return GQLFinding(
            host=host, url=url,
            check="mutation_csrf",
            severity="HIGH",
            title="GraphQL Mutations Allowed via GET Request (CSRF Vector)",
            evidence=f"GET request with mutation query returned 200 with data. "
                     f"CSRF attacks via cross-origin GET are possible if cookies are used.",
            poc=f'curl -sk -G "{url}" --data-urlencode "query=mutation{{__typename}}" | jq .',
            chain_tags=["graphql","csrf","mutation","get"],
        )
    return None


# ─────────────────────────────────────────────────────────────────────────────
# Schema Analyzer — extract sensitive fields from schema
# ─────────────────────────────────────────────────────────────────────────────

def _analyze_schema_for_sensitive_fields(schema: dict, url: str, host: str) -> list[GQLFinding]:
    """Identify query/mutation fields that suggest sensitive operations."""
    findings = []
    if not schema:
        return findings

    SENSITIVE_FIELD_PATTERNS = [
        (re.compile(r"(delete|remove|destroy|drop)", re.I), "DESTRUCTIVE_MUTATION", "HIGH"),
        (re.compile(r"(admin|root|superuser|internal)", re.I), "PRIVILEGED_FIELD", "HIGH"),
        (re.compile(r"(password|secret|token|key|credential)", re.I), "CREDENTIAL_FIELD", "CRITICAL"),
        (re.compile(r"(export|dump|backup|archive)", re.I), "DATA_EXPORT_FIELD", "MEDIUM"),
        (re.compile(r"(impersonate|switch_?user|act_?as)", re.I), "IMPERSONATION_FIELD", "CRITICAL"),
        (re.compile(r"(debug|test|dev|staging)", re.I), "DEBUG_FIELD", "LOW"),
    ]

    for type_def in schema.get("types", []):
        if type_def["name"].startswith("__"):
            continue
        for field_def in (type_def.get("fields") or []):
            fname = field_def.get("name", "")
            for pat, label, sev in SENSITIVE_FIELD_PATTERNS:
                if pat.search(fname):
                    findings.append(GQLFinding(
                        host=host, url=url,
                        check=f"schema_{label.lower()}",
                        severity=sev,
                        title=f"GraphQL Sensitive Field: {type_def['name']}.{fname}",
                        evidence=f"Type={type_def['name']}, Field={fname}, "
                                 f"Pattern={label}. "
                                 f"Description: {field_def.get('description','(none)')}",
                        poc=f'curl -sk -X POST {url} -H "Content-Type: application/json" '
                            f"-d '{{\"query\":\"{{ {fname} }}}}'",
                        chain_tags=["graphql","schema","sensitive",label.lower()],
                        vuln_class=f"GRAPHQL_{label}",
                    ))
                    break   # one match per field is enough

    return findings


# ─────────────────────────────────────────────────────────────────────────────
# Input loading helpers
# ─────────────────────────────────────────────────────────────────────────────

def _load_endpoints_from_js(path: str) -> list[str]:
    try:
        data = json.loads(Path(path).read_text())
    except Exception:
        return []
    urls = []
    for ep in data.get("endpoints", []):
        u = ep.get("url", "") if isinstance(ep, dict) else str(ep)
        if "graphql" in u.lower() or "/gql" in u.lower() or "/graph" in u.lower():
            urls.append(u)
    for asset in data.get("js_assets", []):
        for ep in asset.get("endpoints", []):
            if "graphql" in ep.lower():
                urls.append(ep)
    return urls


def _load_endpoints_from_scan(path: str) -> list[str]:
    try:
        data = json.loads(Path(path).read_text())
    except Exception:
        return []
    urls = []
    for result in data.get("probe_results", data.get("findings", [])):
        host_url = result.get("url", result.get("host", ""))
        if host_url and not host_url.startswith("http"):
            host_url = f"https://{host_url}"
        if host_url:
            urls.append(host_url)
    return urls


# ─────────────────────────────────────────────────────────────────────────────
# Main Scanner
# ─────────────────────────────────────────────────────────────────────────────

async def scan_endpoint(
    client:       "httpx.AsyncClient",
    url:          str,
    auth_headers: dict,
    discover:     bool,
) -> list[GQLFinding]:
    """Run all checks against a single base URL or explicit GraphQL endpoint."""
    host = urlparse(url).hostname or url
    all_findings: list[GQLFinding] = []

    # Determine GraphQL endpoint URLs to test
    if discover:
        gql_endpoints = await _discover_graphql_endpoints(client, url)
        if not gql_endpoints:
            log.debug(f"[gql] No GraphQL endpoints found on {url}")
            return []
    else:
        gql_endpoints = [url]

    for endpoint in gql_endpoints:
        log.info(f"[gql] Testing: {endpoint}")

        # Check 1: Introspection
        intr_finding, schema = await check_introspection(client, endpoint, host, auth_headers)
        if intr_finding:
            all_findings.append(intr_finding)

        # Check 2: Auth gap (requires auth headers)
        if auth_headers and schema:
            auth_gap_findings = await check_auth_gap(client, endpoint, host, auth_headers, schema)
            all_findings.extend(auth_gap_findings)

        # Check 3: Batch alias abuse
        batch_f = await check_batch_alias(client, endpoint, host, auth_headers)
        if batch_f:
            all_findings.append(batch_f)

        # Check 4: Depth limiting
        depth_f = await check_depth_limit(client, endpoint, host, auth_headers)
        if depth_f:
            all_findings.append(depth_f)

        # Check 5: Subscriptions
        sub_f = await check_subscriptions(client, endpoint, host, schema)
        if sub_f:
            all_findings.append(sub_f)

        # Check 6: Persisted query
        apq_f = await check_persisted_query(client, endpoint, host, auth_headers)
        if apq_f:
            all_findings.append(apq_f)

        # Check 7: Mutation CSRF via GET
        csrf_f = await check_mutation_csrf(client, endpoint, host)
        if csrf_f:
            all_findings.append(csrf_f)

        # Schema-level sensitive field analysis
        if schema:
            schema_findings = _analyze_schema_for_sensitive_fields(schema, endpoint, host)
            all_findings.extend(schema_findings)

    return all_findings


async def run(
    urls:         list[str],
    auth:         str,
    discover:     bool,
    concurrency:  int,
) -> list[GQLFinding]:
    auth_headers = {}
    if auth:
        if auth.lower().startswith("bearer ") or auth.lower().startswith("basic "):
            auth_headers["Authorization"] = auth
        else:
            auth_headers["Authorization"] = f"Bearer {auth}"

    sem = asyncio.Semaphore(concurrency)
    all_findings: list[GQLFinding] = []

    headers = {"User-Agent": UA, **_waf_bypass_headers()}
    async with httpx.AsyncClient(
        verify=False, follow_redirects=True, timeout=20.0, headers=headers
    ) as client:
        async def _probe(url: str) -> None:
            async with sem:
                findings = await scan_endpoint(client, url, auth_headers, discover)
                all_findings.extend(findings)

        await asyncio.gather(*[_probe(u) for u in urls])

    return all_findings


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────

def main() -> None:
    if not HAS_HTTPX:
        print("[!] httpx required: pip install httpx --break-system-packages")
        sys.exit(1)

    parser = argparse.ArgumentParser(
        prog="graphql_depth_probe.py",
        description="Deep GraphQL Attack Surface Prober",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 graphql_depth_probe.py --url https://api.target.com/graphql
  python3 graphql_depth_probe.py --js js-findings.json --domain target.com
  python3 graphql_depth_probe.py --scan recon-report-v2.json --discover --auth "Bearer TOKEN"
  python3 graphql_depth_probe.py --url https://target.com --discover  # probe common paths
""",
    )
    parser.add_argument("--url",      help="Explicit GraphQL endpoint or base URL")
    parser.add_argument("--js",       help="jsreaper.py output JSON")
    parser.add_argument("--scan",     help="reconharvest.py recon-report-v2.json")
    parser.add_argument("--domain",   default="")
    parser.add_argument("--auth",     default="",
                        help="Authorization header value (e.g. 'Bearer TOKEN' or raw token)")
    parser.add_argument("--discover", action="store_true",
                        help="Probe common GraphQL paths on each host")
    parser.add_argument("--output","-o", default="graphql-findings.json")
    parser.add_argument("--concurrency", type=int, default=3)
    parser.add_argument("--verbose","-v", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(message)s", datefmt="%H:%M:%S",
    )

    urls: list[str] = []
    if args.url:
        urls.append(args.url)
    if args.js:
        urls.extend(_load_endpoints_from_js(args.js))
    if args.scan:
        urls.extend(_load_endpoints_from_scan(args.scan))

    if not urls:
        print("[!] No targets. Use --url, --js, or --scan.")
        sys.exit(1)

    urls = list(dict.fromkeys(urls))  # deduplicate preserving order
    log.info(f"[gql] {len(urls)} target URLs")

    findings = asyncio.run(run(urls, args.auth, args.discover, args.concurrency))

    output = {
        "schema_version": 5,
        "tool":           "graphql_depth_probe",
        "domain":         args.domain,
        "scan_ts":        datetime.now(timezone.utc).isoformat(),
        "endpoints_probed": len(urls),
        "findings":       [f.to_dict() for f in findings],
    }
    Path(args.output).write_text(json.dumps(output, indent=2))
    print(f"\n[gql] {len(findings)} finding(s) → {args.output}")
    for f in findings:
        print(f"  [{f.severity:<8}] {f.title}")


if __name__ == "__main__":
    main()
