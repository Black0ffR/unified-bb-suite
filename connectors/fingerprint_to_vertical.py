#!/usr/bin/env python3
"""
fingerprint_to_vertical.py — Tech Stack → BB-Scan Vertical Selector
=====================================================================
Reads fingerprint.json from recon-scan.sh and maps detected technologies
to the correct bb_scan.py --only <vertical> flag values.

This bridges the gap identified in §6 of the deep research document:
  recon-scan.sh detects tech stack (Shopify, Firebase, Solidity, etc.)
  bb_scan.py has vertical-specific rulesets (crypto, ecommerce, healthcare...)
  But nothing automatically maps the fingerprint to the --only flag.

Used by:
  chain_orchestrator.py (reads fingerprint.json, selects verticals before Stage 3c)
  js_to_omega.py (reads fingerprint.json, passes --vertical to bb_omega_scan.py)

Usage:
  python3 fingerprint_to_vertical.py fingerprint.json
    → prints comma-separated vertical tags to stdout (for shell capture)

  python3 fingerprint_to_vertical.py fingerprint.json --json
    → prints JSON array to stdout

  # In shell:
  VERTICAL=$(python3 fingerprint_to_vertical.py fingerprint.json)
  python3 bb_scan.py --rules ./rules/ --target ./src/ --only $VERTICAL

For authorized penetration testing and bug bounty research only.
"""

import argparse
import json
import re
import sys
from pathlib import Path

# ─────────────────────────────────────────────────────────────────────────────
# Fingerprint → Vertical Mapping
# ─────────────────────────────────────────────────────────────────────────────

# Each entry: (keyword_group_pipe_separated, vertical_tag)
# Keywords are matched case-insensitively against:
#   - response header values
#   - detected technology names
#   - body preview text
#   - URL/domain substrings

FINGERPRINT_MAP: list[tuple[str, str]] = [
    # Crypto / Web3
    ("solidity|web3.js|ethers.js|metamask|wagmi|uniswap|defi|erc20|erc721|"
     "hardhat|truffle|openzeppelin|polygon|arbitrum|optimism|avalanche|"
     "nft|blockchain|crypto|coinbase|binance|chainlink|aave|compound",
     "crypto"),

    # E-commerce
    ("shopify|woocommerce|magento|bigcommerce|stripe|checkout|cart|"
     "commerce|wix ecommerce|payment gateway|square|paypal|klarna|"
     "afterpay|affirm|sezzle|merchants|storefront|product catalog",
     "ecommerce"),

    # Healthcare / HIPAA
    ("epic|cerner|hl7|fhir|hipaa|dicom|patient|ehr|emr|"
     "meditech|athena|allscripts|veradigm|health|clinical|pharmacy|"
     "radiology|lab results|prescription|medical record",
     "healthcare"),

    # Cloud / SaaS infrastructure
    ("aws|amazon web services|gcp|google cloud|azure|lambda|kubernetes|"
     "istio|cloudfront|cloud run|cloud functions|app engine|"
     "terraform|pulumi|ansible|helm|k8s|eks|aks|gke|"
     "microservices|service mesh|api gateway|serverless",
     "cloud"),

    # Gaming
    ("unity|unreal engine|steam|playfab|epic games|gamekit|"
     "gamelift|gaming|leaderboard|matchmaking|player stats|"
     "game server|anti-cheat|loot box|battle pass|inventory",
     "gaming"),

    # Social media / community
    ("facebook|instagram|twitter|tiktok|discord|slack|"
     "reddit|social network|feed|followers|following|"
     "dm|direct message|story|reel|community|forum|"
     "activitypub|mastodon|fediverse",
     "social"),

    # Media streaming
    ("hls|dash|drm|widevine|brightcove|mux|jwplayer|"
     "vimeo|wowza|bitmovin|video streaming|live stream|"
     "content delivery|cdn|akamai media|fastly|"
     "podcast|audio player|media player",
     "media"),

    # Telecom / VoIP
    ("twilio|vonage|nexmo|asterisk|sipjs|webrtc|jitsi|"
     "voip|sip protocol|pbx|ivr|call center|sms gateway|"
     "bandwidth api|sinch|telnyx|plivo",
     "telecom"),

    # Automotive / IoT
    ("can bus|obd|obd-ii|telematics|vehicle|automotive|"
     "connected car|fleet management|adas|v2x|"
     "mqtt|zigbee|z-wave|embedded|firmware|ota update",
     "automotive"),

    # Education / LMS
    ("moodle|blackboard|canvas|edx|coursera|udemy|"
     "learning management|lms|elearning|mooc|"
     "quiz|assignment|gradebook|course|student|instructor",
     "edtech"),

    # Government / Public sector
    (".gov|government|federal|agency|civic|municipality|"
     "public sector|gdpr|ccpa|fisma|fedramp|"
     "treasury|defense|state department",
     "government"),
]

# Available bb_scan.py verticals (from bb-framework/rules/)
AVAILABLE_VERTICALS = {
    "crypto", "ecommerce", "healthcare", "cloud",
    "gaming", "social", "media", "telecom",
    "automotive", "edtech", "government",
}


def detect_verticals(fingerprint_data: dict) -> list[str]:
    """
    Detect applicable verticals from a fingerprint.json structure.
    Returns a list of vertical tags sorted by match confidence (most confident first).
    """
    # Build corpus of text to search
    tech_list = fingerprint_data.get("technologies", [])
    if isinstance(tech_list, list):
        tech_str = " ".join(str(t) for t in tech_list).lower()
    else:
        tech_str = str(tech_list).lower()

    headers_dict = fingerprint_data.get("response_headers",
                   fingerprint_data.get("headers", {}))
    headers_str  = " ".join(str(v) for v in headers_dict.values()).lower()

    body_str = (fingerprint_data.get("body_preview", "") or "").lower()[:5000]
    url_str  = (fingerprint_data.get("target", fingerprint_data.get("url", "")) or "").lower()
    server   = (fingerprint_data.get("server", "") or "").lower()

    combined = f"{tech_str} {headers_str} {body_str} {url_str} {server}"

    vertical_scores: dict[str, int] = {}

    for pattern_group, vertical in FINGERPRINT_MAP:
        keywords = pattern_group.split("|")
        matches  = sum(1 for kw in keywords if kw in combined)
        if matches > 0:
            vertical_scores[vertical] = vertical_scores.get(vertical, 0) + matches

    # Sort by match count descending, filter to available verticals
    detected = [
        v for v, _ in sorted(vertical_scores.items(), key=lambda x: x[1], reverse=True)
        if v in AVAILABLE_VERTICALS
    ]

    return detected


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="fingerprint_to_vertical.py",
        description="Map recon-scan.sh fingerprint.json to bb_scan.py --only vertical tags",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Capture vertical for use in pipeline
  VERTICAL=$(python3 fingerprint_to_vertical.py fingerprint.json)
  python3 bb_scan.py --rules ./rules/ --target ./src/ --only "$VERTICAL"

  # JSON output
  python3 fingerprint_to_vertical.py fingerprint.json --json

  # With fallback default
  python3 fingerprint_to_vertical.py fingerprint.json --default cloud,ecommerce

Available verticals:
  crypto, ecommerce, healthcare, cloud, gaming, social,
  media, telecom, automotive, edtech, government
""",
    )
    parser.add_argument("fingerprint",        help="Path to fingerprint.json from recon-scan.sh")
    parser.add_argument("--json",       action="store_true",
                        help="Output as JSON array instead of comma-separated string")
    parser.add_argument("--default",    default="",
                        help="Fallback verticals if none detected (comma-separated)")
    parser.add_argument("--all-matches", action="store_true",
                        help="Include all matched verticals (default: top 3 only)")
    parser.add_argument("--verbose","-v", action="store_true")

    args = parser.parse_args()

    try:
        data = json.loads(Path(args.fingerprint).read_text())
    except FileNotFoundError:
        if args.default:
            print(args.default if not args.json else json.dumps(args.default.split(",")))
        else:
            print("" if not args.json else "[]")
        sys.exit(0)
    except json.JSONDecodeError as e:
        print(f"[!] Cannot parse {args.fingerprint}: {e}", file=sys.stderr)
        sys.exit(1)

    detected = detect_verticals(data)

    if not detected and args.default:
        detected = [v.strip() for v in args.default.split(",") if v.strip()]

    # Cap to top 3 unless --all-matches
    if not args.all_matches:
        detected = detected[:3]

    if args.verbose:
        print(f"[fingerprint_to_vertical] Detected: {detected}", file=sys.stderr)
        tech = data.get("technologies", [])
        print(f"[fingerprint_to_vertical] Technologies: {tech[:10]}", file=sys.stderr)

    if args.json:
        print(json.dumps(detected))
    else:
        print(",".join(detected))


if __name__ == "__main__":
    main()
