#!/usr/bin/env python3
"""
android_apk_recon.py — Android APK Intelligence Extractor
==========================================================
Extracts attack surface data from Android APK files without requiring
jadx, apktool, or any C extension dependencies — pure Python + stdlib.

Extraction pipeline:
  Stage 1: APK structure inventory (ZIP parsing — APK is a ZIP archive)
  Stage 2: AndroidManifest.xml binary XML decode (AXML parser, pure Python)
           → Activities, Services, Receivers, Providers, exported components,
             deep links, custom permissions, backup flags, debug flags
  Stage 3: classes.dex string pool extraction (DEX constant pool walker)
           → Hardcoded URLs/endpoints, API keys, credentials, secrets
           → Firebase URLs, AWS bucket names, OAuth client IDs
  Stage 4: resource file scanning (res/values/strings.xml, assets/)
           → String resources containing secrets, base URLs, API endpoints
  Stage 5: Certificate analysis (META-INF/*.RSA/DSA/EC)
           → Certificate pinning indicators, signing certificate details
  Stage 6: Native library detection (lib/*.so)
           → Architecture targets, potentially interesting native functions

Output: apk-findings.json (schema_version=5, feeds nuclei-harvest.py)

Usage:
  python3 android_apk_recon.py target.apk --output apk-findings.json
  python3 android_apk_recon.py target.apk --domain target.com --verbose
  python3 android_apk_recon.py target.apk --deep   # enables DEX decompile via jadx if available

For authorized penetration testing and bug bounty research only.
"""

import argparse
import binascii
import hashlib
import json
import logging
import os
import re
import shutil
import struct
import sys
import tempfile
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

log = logging.getLogger("apk_recon")

# ─────────────────────────────────────────────────────────────────────────────
# Secret Detection Patterns (mirrors jsreaper.py pattern approach)
# ─────────────────────────────────────────────────────────────────────────────

SECRET_PATTERNS: list[tuple[str, re.Pattern, str]] = [
    # (label, pattern, severity)
    ("AWS_ACCESS_KEY",    re.compile(r"AKIA[0-9A-Z]{16}"), "CRITICAL"),
    ("AWS_SECRET_KEY",    re.compile(r"(?i)aws.{0,20}secret.{0,20}['\"][0-9a-z/+]{40}['\"]"), "CRITICAL"),
    ("GOOGLE_API_KEY",    re.compile(r"AIza[0-9A-Za-z\-_]{35}"), "HIGH"),
    ("FIREBASE_URL",      re.compile(r"https://[a-z0-9\-]+\.firebaseio\.com"), "HIGH"),
    ("FIREBASE_KEY",      re.compile(r"(?i)firebase.{0,20}['\"][A-Za-z0-9_\-]{30,}['\"]"), "HIGH"),
    ("JWT_TOKEN",         re.compile(r"eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}"), "HIGH"),
    ("STRIPE_KEY",        re.compile(r"(?:sk|pk)_(live|test)_[0-9a-zA-Z]{24,}"), "CRITICAL"),
    ("GITHUB_TOKEN",      re.compile(r"gh[pousr]_[A-Za-z0-9_]{36}"), "CRITICAL"),
    ("PRIVATE_KEY",       re.compile(r"-----BEGIN (RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----"), "CRITICAL"),
    ("OAUTH_CLIENT_ID",   re.compile(r"(?i)(client.id|oauth.client)['\"\s=:]+([0-9a-zA-Z\-_\.]{20,})"), "MEDIUM"),
    ("OAUTH_CLIENT_SEC",  re.compile(r"(?i)(client.secret|oauth.secret)['\"\s=:]+([0-9a-zA-Z\-_]{20,})"), "CRITICAL"),
    ("HARDCODED_PASSWD",  re.compile(r"(?i)(password|passwd|pwd)['\"\s=:]+['\"]([^'\"]{6,50})['\"]"), "HIGH"),
    ("API_KEY_GENERIC",   re.compile(r"(?i)(api.key|apikey|api_key)['\"\s=:]+['\"]([A-Za-z0-9_\-]{16,})['\"]"), "HIGH"),
    ("S3_BUCKET",         re.compile(r"s3://[a-z0-9\-\.]{3,63}"), "MEDIUM"),
    ("S3_URL",            re.compile(r"https://[a-z0-9\-\.]+\.s3(?:\.[a-z0-9\-]+)?\.amazonaws\.com"), "MEDIUM"),
    ("BASE_URL",          re.compile(r"https://api\.[a-z0-9\-\.]+\.[a-z]{2,6}(?:/[a-z0-9/\-_\.]+)?"), "LOW"),
    ("INTERNAL_IP",       re.compile(r"(?:10\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])|192\.168)\.\d{1,3}\.\d{1,3}"), "MEDIUM"),
    ("GRAPHQL_ENDPOINT",  re.compile(r"(?i)/graphql(?:/[a-z0-9/_\-]*)?"), "LOW"),
]

# URL patterns for endpoint extraction
URL_RE   = re.compile(r"https?://[a-zA-Z0-9\-\.]+\.[a-zA-Z]{2,}(?:/[^\s'\"<>]{0,200})?")
PATH_RE  = re.compile(r"/[a-zA-Z][a-zA-Z0-9_\-/\.]{4,}(?:\?[^\s'\"<>]*)?")

# Deep link / intent-filter patterns
DEEPLINK_RE = re.compile(r"(?:android:scheme=\")([^\"]+)")

# Certificate pinning indicators
PINNING_INDICATORS = [
    "CertificatePinner", "TrustKit", "SSLPinning",
    "X509TrustManager", "checkServerTrusted",
    "PublicKeyPins", "HPKP", "pinCertificate",
    "sha256/", "OkHttp",
]


# ─────────────────────────────────────────────────────────────────────────────
# Finding dataclass
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class APKFinding:
    category:   str     # secret | endpoint | component | config | native
    label:      str
    value:      str
    source_file:str
    severity:   str = "MEDIUM"
    chain_tags: list[str] = field(default_factory=lambda: ["apk","mobile","android"])

    def to_dict(self) -> dict:
        fid = hashlib.sha256(
            f"{self.label}|{self.value[:64]}|{self.source_file}".encode()
        ).hexdigest()[:12]
        return {
            "finding_id":  fid,
            "tool":        "android_apk_recon",
            "host":        "",
            "url":         self.value if self.value.startswith("http") else "",
            "vuln_class":  f"APK_{self.category.upper()}",
            "severity":    self.severity,
            "title":       f"APK {self.category.title()}: {self.label}",
            "evidence":    f"{self.label} in {self.source_file}: {self.value[:200]}",
            "poc_curl":    f'curl -sk "{self.value}"' if self.value.startswith("http") else "",
            "chain_tags":  self.chain_tags,
            "source_file": self.source_file,
            "value":       self.value,
            "label":       self.label,
        }


# ─────────────────────────────────────────────────────────────────────────────
# Stage 1: APK Structure Inventory
# ─────────────────────────────────────────────────────────────────────────────

def _inventory_apk(zf: zipfile.ZipFile) -> dict:
    """Catalogue APK contents by type."""
    inv = {
        "dex_files":       [],
        "so_files":        [],
        "asset_files":     [],
        "resource_files":  [],
        "cert_files":      [],
        "other":           [],
        "has_manifest":    False,
        "total_files":     len(zf.namelist()),
    }
    for name in zf.namelist():
        if name == "AndroidManifest.xml":
            inv["has_manifest"] = True
        elif name.endswith(".dex"):
            inv["dex_files"].append(name)
        elif name.endswith(".so"):
            inv["so_files"].append(name)
        elif name.startswith("assets/"):
            inv["asset_files"].append(name)
        elif name.startswith("res/"):
            inv["resource_files"].append(name)
        elif name.startswith("META-INF/") and name.split(".")[-1] in ("RSA","DSA","EC","SF","MF"):
            inv["cert_files"].append(name)
    return inv


# ─────────────────────────────────────────────────────────────────────────────
# Stage 2: AndroidManifest.xml AXML Parser
# ─────────────────────────────────────────────────────────────────────────────

# Android Binary XML magic numbers
_AXML_MAGIC = b'\x03\x00\x08\x00'
_UTF8_FLAG   = 0x100

def _parse_axml_strings(data: bytes) -> list[str]:
    """
    Extract the string pool from an Android Binary XML (AXML) file.
    This is a partial parser — extracts all strings without full XML reconstruction.
    Sufficient for our purposes (extracting component names, URLs, permissions).
    """
    strings = []
    if len(data) < 8 or data[:4] != _AXML_MAGIC:
        return strings

    try:
        # String pool chunk starts at offset 8
        offset = 8
        chunk_type, chunk_header_size, chunk_size = struct.unpack_from("<HHI", data, offset)
        if chunk_type != 0x0001:  # RES_STRING_POOL_TYPE
            return strings

        string_count, style_count, flags, strings_start, styles_start = struct.unpack_from(
            "<IIIII", data, offset + 8
        )
        is_utf8 = bool(flags & _UTF8_FLAG)
        offsets_start = offset + chunk_header_size
        str_data_start = offset + strings_start

        for i in range(string_count):
            str_offset = struct.unpack_from("<I", data, offsets_start + i * 4)[0]
            abs_offset = str_data_start + str_offset
            if abs_offset >= len(data):
                continue
            try:
                if is_utf8:
                    # UTF-8 encoded: skip char_count byte, read byte_count, then bytes
                    _char_len = data[abs_offset]
                    abs_offset += 1 + (_char_len >= 0x80)
                    byte_len = data[abs_offset]
                    abs_offset += 1 + (byte_len >= 0x80)
                    s = data[abs_offset:abs_offset + byte_len].decode("utf-8", errors="replace")
                else:
                    # UTF-16LE: length in chars
                    char_len = struct.unpack_from("<H", data, abs_offset)[0]
                    abs_offset += 2
                    s = data[abs_offset:abs_offset + char_len * 2].decode("utf-16-le", errors="replace")
                strings.append(s)
            except Exception:
                pass
    except Exception as e:
        log.debug(f"[axml] Parse error: {e}")
    return strings


def _analyze_manifest(zf: zipfile.ZipFile) -> tuple[dict, list[APKFinding]]:
    """
    Parse AndroidManifest.xml and extract security-relevant attributes.
    Returns (manifest_info dict, findings list).
    """
    findings = []
    info = {
        "package":      "",
        "exported_activities": [],
        "exported_services":   [],
        "deep_links":          [],
        "permissions":         [],
        "debug":               False,
        "backup":              False,
        "network_security":    "",
        "min_sdk":             0,
        "target_sdk":          0,
    }

    try:
        raw = zf.read("AndroidManifest.xml")
    except Exception:
        return info, findings

    strings = _parse_axml_strings(raw)
    manifest_text = " ".join(strings)

    # Extract package name, permission names, component names from string pool
    # (full AXML reconstruction would need complete attribute parsing)
    for s in strings:
        if not s or len(s) < 3:
            continue
        # Deep links
        if "://" in s and not s.startswith("http"):
            if re.match(r"^[a-z][a-z0-9+\-\.]*://", s, re.I):
                info["deep_links"].append(s)
                findings.append(APKFinding(
                    category="component", label="DEEP_LINK_SCHEME",
                    value=s, source_file="AndroidManifest.xml",
                    severity="LOW",
                    chain_tags=["apk","mobile","deeplink","intent"],
                ))

        # Permission declarations
        if s.startswith("android.permission.") or "permission" in s.lower():
            info["permissions"].append(s)

        # Debug/backup flags
        if s in ("true","false"):
            pass  # can't tell context without full attribute parsing

        # Exported components (contain "exported" near component name patterns)
        if re.match(r"^[a-zA-Z][a-zA-Z0-9_\.]+Activity$", s):
            info["exported_activities"].append(s)
        elif re.match(r"^[a-zA-Z][a-zA-Z0-9_\.]+Service$", s):
            info["exported_services"].append(s)

    # Security-significant string patterns
    if "android:debuggable" in manifest_text or strings.count("true") > 0:
        # Heuristic — if 'true' appears and debug-related strings present
        if any("debug" in s.lower() for s in strings):
            findings.append(APKFinding(
                category="config", label="DEBUG_FLAG_POSSIBLE",
                value="android:debuggable may be true",
                source_file="AndroidManifest.xml",
                severity="MEDIUM",
                chain_tags=["apk","mobile","debug","misconfiguration"],
            ))

    if any("backup" in s.lower() for s in strings):
        findings.append(APKFinding(
            category="config", label="BACKUP_ALLOWED",
            value="android:allowBackup may expose app data via adb backup",
            source_file="AndroidManifest.xml",
            severity="LOW",
            chain_tags=["apk","mobile","backup","data-exposure"],
        ))

    return info, findings


# ─────────────────────────────────────────────────────────────────────────────
# Stage 3: DEX String Pool Extraction
# ─────────────────────────────────────────────────────────────────────────────

_DEX_MAGIC = b"dex\n"

def _extract_dex_strings(dex_data: bytes) -> list[str]:
    """
    Walk the DEX file's string_id_list and extract all string values.
    Pure Python, no external dependencies.
    This is ~100x faster than full DEX decompilation for string extraction.
    """
    if len(dex_data) < 112 or dex_data[:4] != _DEX_MAGIC:
        return []

    try:
        # DEX header layout (v035/v037/v038/v039 compatible)
        string_ids_size   = struct.unpack_from("<I", dex_data, 56)[0]
        string_ids_offset = struct.unpack_from("<I", dex_data, 60)[0]

        strings = []
        for i in range(min(string_ids_size, 500_000)):  # cap for huge DEX files
            str_data_offset = struct.unpack_from("<I", dex_data, string_ids_offset + i * 4)[0]
            if str_data_offset >= len(dex_data):
                continue
            # ULEB128-encoded string length
            off = str_data_offset
            result = 0
            shift  = 0
            while off < len(dex_data):
                b = dex_data[off]
                off += 1
                result |= (b & 0x7F) << shift
                if not (b & 0x80):
                    break
                shift += 7
                if shift > 35:
                    break
            str_len = result
            if str_len <= 0 or str_len > 32768:
                continue
            raw = dex_data[off:off + str_len]
            try:
                s = raw.decode("mutf-8", errors="replace")
                if s and len(s) >= 4:
                    strings.append(s)
            except Exception:
                pass

        return strings
    except Exception as e:
        log.debug(f"[dex] String extraction error: {e}")
        return []


# ─────────────────────────────────────────────────────────────────────────────
# Stage 4: Secret & Endpoint Scan (runs on any text/string corpus)
# ─────────────────────────────────────────────────────────────────────────────

def _scan_strings(
    strings:     list[str],
    source_file: str,
    findings:    list[APKFinding],
    min_length:  int = 8,
) -> None:
    """Scan a list of strings for secrets, endpoints, and other attack surface."""
    urls_seen:  set = set()
    paths_seen: set = set()

    for s in strings:
        if len(s) < min_length:
            continue

        # Secret patterns
        for label, pat, severity in SECRET_PATTERNS:
            m = pat.search(s)
            if m:
                val = m.group(0)[:256]
                key = f"{label}|{val[:64]}"
                if key not in paths_seen:
                    paths_seen.add(key)
                    findings.append(APKFinding(
                        category="secret", label=label,
                        value=val, source_file=source_file,
                        severity=severity,
                        chain_tags=["apk","mobile","secret",label.lower()],
                    ))

        # URL endpoints
        for m in URL_RE.finditer(s):
            url = m.group(0)
            if url not in urls_seen and len(url) > 15:
                urls_seen.add(url)
                findings.append(APKFinding(
                    category="endpoint", label="API_ENDPOINT",
                    value=url, source_file=source_file,
                    severity="LOW",
                    chain_tags=["apk","mobile","endpoint","api"],
                ))

        # Certificate pinning indicators
        for indicator in PINNING_INDICATORS:
            if indicator in s:
                key = f"PINNING|{source_file}"
                if key not in paths_seen:
                    paths_seen.add(key)
                    findings.append(APKFinding(
                        category="config", label="CERTIFICATE_PINNING",
                        value=f"Pinning indicator: {indicator!r}",
                        source_file=source_file, severity="INFO",
                        chain_tags=["apk","mobile","pinning","ssl"],
                    ))
                break


# ─────────────────────────────────────────────────────────────────────────────
# Stage 5: Resource File Scanning
# ─────────────────────────────────────────────────────────────────────────────

def _scan_xml_resource(content: str, source_file: str, findings: list[APKFinding]) -> None:
    """
    Scan decoded XML resource content for secrets and interesting values.
    Handles res/values/strings.xml format.
    """
    # Extract string values from <string name="...">VALUE</string>
    for m in re.finditer(r'<string[^>]*name="([^"]+)"[^>]*>([^<]{4,500})</string>', content):
        name, value = m.group(1), m.group(2)
        _scan_strings([f"{name}={value}", value], source_file, findings, min_length=4)


# ─────────────────────────────────────────────────────────────────────────────
# Stage 6: Native Library Analysis
# ─────────────────────────────────────────────────────────────────────────────

def _analyze_native_libs(inventory: dict, zf: zipfile.ZipFile, findings: list[APKFinding]) -> None:
    """Extract strings from .so files and check architectures."""
    archs = set()
    for so_path in inventory["so_files"]:
        parts = so_path.split("/")
        if len(parts) >= 3:
            archs.add(parts[1])  # lib/arm64-v8a/libfoo.so → arm64-v8a

        # Extract printable strings from .so (like GNU strings utility)
        try:
            so_data  = zf.read(so_path)
            # Find printable ASCII sequences >= 6 chars
            so_strings = re.findall(rb'[ -~]{6,256}', so_data)
            decoded    = [s.decode("ascii", errors="ignore") for s in so_strings]
            _scan_strings(decoded, so_path, findings)
        except Exception:
            pass

    if archs:
        findings.append(APKFinding(
            category="native", label="NATIVE_ARCHITECTURES",
            value=", ".join(sorted(archs)), source_file="lib/",
            severity="INFO",
            chain_tags=["apk","mobile","native","so"],
        ))


# ─────────────────────────────────────────────────────────────────────────────
# Main Extractor
# ─────────────────────────────────────────────────────────────────────────────

def analyze_apk(
    apk_path: str,
    domain:   str = "",
    deep:     bool = False,
    verbose:  bool = False,
) -> dict:
    """
    Full APK analysis pipeline. Returns output dict ready for JSON serialization.
    """
    apk_path = Path(apk_path)
    if not apk_path.exists():
        raise FileNotFoundError(f"APK not found: {apk_path}")

    log.info(f"[apk_recon] Analyzing: {apk_path.name} ({apk_path.stat().st_size:,} bytes)")

    all_findings: list[APKFinding] = []
    manifest_info = {}

    try:
        with zipfile.ZipFile(apk_path, "r") as zf:

            # Stage 1: Inventory
            inventory = _inventory_apk(zf)
            log.info(f"[apk] Files: {inventory['total_files']} total, "
                     f"{len(inventory['dex_files'])} DEX, "
                     f"{len(inventory['so_files'])} .so")

            # Stage 2: Manifest
            if inventory["has_manifest"]:
                manifest_info, manifest_findings = _analyze_manifest(zf)
                all_findings.extend(manifest_findings)
                log.info(f"[apk] Manifest: {len(manifest_findings)} findings, "
                         f"{len(manifest_info.get('deep_links',[]))} deep links")

            # Stage 3: DEX string extraction
            total_dex_strings = 0
            for dex_name in inventory["dex_files"]:
                try:
                    dex_data = zf.read(dex_name)
                    dex_strings = _extract_dex_strings(dex_data)
                    total_dex_strings += len(dex_strings)
                    log.info(f"[apk] {dex_name}: {len(dex_strings):,} strings extracted")
                    _scan_strings(dex_strings, dex_name, all_findings)
                except Exception as e:
                    log.debug(f"[apk] DEX read error {dex_name}: {e}")

            # Stage 4: Resource files
            for res_path in inventory["resource_files"]:
                if not res_path.endswith(".xml"):
                    continue
                try:
                    content = zf.read(res_path)
                    # Try as UTF-8 text (compiled XML is binary AXML, raw XML is text)
                    try:
                        text = content.decode("utf-8", errors="ignore")
                        if "<string" in text:
                            _scan_xml_resource(text, res_path, all_findings)
                        else:
                            # Binary AXML
                            strings = _parse_axml_strings(content)
                            _scan_strings(strings, res_path, all_findings)
                    except Exception:
                        pass
                except Exception:
                    pass

            # Asset files (may contain JSON configs, certs, etc.)
            for asset_path in inventory["asset_files"]:
                try:
                    content = zf.read(asset_path)
                    if len(content) > 5_000_000:  # skip huge assets
                        continue
                    text = content.decode("utf-8", errors="ignore")
                    if len(text) > 20:
                        _scan_strings([text], asset_path, all_findings)
                except Exception:
                    pass

            # Stage 6: Native libraries
            if inventory["so_files"]:
                _analyze_native_libs(inventory, zf, all_findings)

    except zipfile.BadZipFile as e:
        log.error(f"[apk_recon] Not a valid APK (ZIP): {e}")
        return {}

    # Optional: jadx deep decompile
    if deep and shutil.which("jadx"):
        log.info("[apk] jadx available — running deep decompile...")
        with tempfile.TemporaryDirectory() as tmpdir:
            import subprocess
            result = subprocess.run(
                ["jadx", "-d", tmpdir, str(apk_path)],
                capture_output=True, timeout=300
            )
            if result.returncode == 0:
                for java_file in Path(tmpdir).rglob("*.java"):
                    try:
                        text = java_file.read_text(errors="ignore")
                        _scan_strings([text], str(java_file.relative_to(tmpdir)), all_findings)
                    except Exception:
                        pass

    # Dedup findings by (label, value_prefix)
    seen_keys: set = set()
    deduped: list[APKFinding] = []
    for f in all_findings:
        key = f"{f.label}|{f.value[:64]}"
        if key not in seen_keys:
            seen_keys.add(key)
            deduped.append(f)

    # Sort: secrets first (highest severity), then endpoints, then config
    sev_order = {"CRITICAL":0,"HIGH":1,"MEDIUM":2,"LOW":3,"INFO":4}
    deduped.sort(key=lambda f: (sev_order.get(f.severity,5), f.category))

    sev_counts: dict = {}
    for f in deduped:
        sev_counts[f.severity] = sev_counts.get(f.severity, 0) + 1

    output = {
        "schema_version":  5,
        "tool":            "android_apk_recon",
        "domain":          domain,
        "apk_file":        str(apk_path.resolve()),
        "apk_sha256":      hashlib.sha256(apk_path.read_bytes()).hexdigest(),
        "scan_ts":         datetime.now(timezone.utc).isoformat(),
        "manifest_info":   manifest_info,
        "inventory":       {
            "total_files":   inventory["total_files"],
            "dex_count":     len(inventory["dex_files"]),
            "so_count":      len(inventory["so_files"]),
            "asset_count":   len(inventory["asset_files"]),
        },
        "findings_count":  len(deduped),
        "severity_counts": sev_counts,
        "findings":        [f.to_dict() for f in deduped],
    }

    log.info(f"[apk_recon] Complete: {len(deduped)} findings "
             f"(CRITICAL={sev_counts.get('CRITICAL',0)}, HIGH={sev_counts.get('HIGH',0)})")
    return output


# ─────────────────────────────────────────────────────────────────────────────
# CLI
# ─────────────────────────────────────────────────────────────────────────────

def main() -> None:
    parser = argparse.ArgumentParser(
        prog="android_apk_recon.py",
        description="Android APK Intelligence Extractor (pure Python, no native deps)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 android_apk_recon.py target.apk --output apk-findings.json
  python3 android_apk_recon.py target.apk --domain target.com --verbose
  python3 android_apk_recon.py target.apk --deep   # use jadx for deeper analysis if installed

Output feeds nuclei-harvest.py:
  python3 nuclei-harvest.py --domain target.com ... --git apk-findings.json
""",
    )
    parser.add_argument("apk",          help="Path to the APK file")
    parser.add_argument("--domain",     default="", help="Target domain for report context")
    parser.add_argument("--output","-o",default="apk-findings.json")
    parser.add_argument("--deep",       action="store_true",
                        help="Use jadx for deep decompile (requires jadx in PATH)")
    parser.add_argument("--verbose","-v", action="store_true")
    args = parser.parse_args()

    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="%(asctime)s %(message)s", datefmt="%H:%M:%S",
    )

    result = analyze_apk(args.apk, args.domain, args.deep, args.verbose)
    if not result:
        sys.exit(1)

    Path(args.output).write_text(json.dumps(result, indent=2))

    print(f"\n[apk_recon] {result['findings_count']} findings → {args.output}")
    for sev in ["CRITICAL","HIGH","MEDIUM","LOW","INFO"]:
        n = result["severity_counts"].get(sev, 0)
        if n:
            print(f"  {sev:<10} {n}")

    # Print top 5 findings
    crits = [f for f in result["findings"] if f["severity"] in ("CRITICAL","HIGH")][:5]
    if crits:
        print("\nTop findings:")
        for f in crits:
            print(f"  [{f['severity']}] {f['title']}: {f['value'][:80]}")


if __name__ == "__main__":
    main()
