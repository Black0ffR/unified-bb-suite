#!/data/data/com.termux/files/usr/bin/bash
# =============================================================================
# deep_recon.sh — Automated Skipped-Layer Recon for Bug Bounty (Termux ARM64)
# =============================================================================
# Covers: ASN/CIDR, Reverse DNS, CT logs, GitHub OSINT hints, Wayback mining,
#         Cloud buckets, Email security, Favicon hashing, Non-standard ports,
#         Virtual host discovery, Parameter extraction, JS endpoint mining
#
# Usage:
#   ./deep_recon.sh -d target.com [OPTIONS]
#
# Options:
#   -d  DOMAIN       Target domain (required)
#   -o  OUTPUT_DIR   Output directory (default: ./recon_TARGET_DATE)
#   -w  WORDLIST     Custom subdomain wordlist
#   -t  THREADS      Threads for ffuf/httpx (default: 50)
#   -s  SCOPE_FILE   File containing in-scope CIDR ranges (optional)
#   -m  MODULES      Comma-separated modules to run (default: all)
#                    Options: asn,rdns,ct,wayback,cloud,email,favicon,
#                             ports,vhost,params,js,correlation
#   --skip-ports     Skip port scanning (faster, less noise)
#   --passive-only   Run only zero-noise passive modules
#   --resume         Resume previous run (reads existing output files)
#   -v               Verbose output
#
# Dependencies (install via pkg/go install):
#   Required:  curl, dig, whois, jq, python, git
#   Go tools:  subfinder, httpx, waybackurls, gau, dnsx, alterx, naabu
#   Optional:  ffuf, nmap, masscan, arjun
#
# Author: Built for your Termux ARM64 recon workflow
# =============================================================================

set -uo pipefail
# Note: -e (errexit) intentionally omitted — this script uses explicit || true
# guards on all critical pipelines. errexit causes silent death when jq/grep
# receive unexpected input (e.g. HTML error pages from rate-limited APIs).

# ─── Color palette ────────────────────────────────────────────────────────────
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
CYAN='\033[0;36m'
MAGENTA='\033[0;35m'
BOLD='\033[1m'
DIM='\033[2m'
NC='\033[0m'

# ─── Defaults ─────────────────────────────────────────────────────────────────
DOMAIN=""
OUTPUT_DIR=""
WORDLIST="${HOME}/.wordlists/subdomains-top1million-5000.txt"
THREADS=50
SCOPE_FILE=""
MODULES="asn,rdns,ct,wayback,cloud,email,favicon,ports,vhost,params,js,correlation"
SKIP_PORTS=false
PASSIVE_ONLY=false
RESUME=false
VERBOSE=false
START_TIME=$(date +%s)

# ─── Logging ──────────────────────────────────────────────────────────────────
LOG_FILE=""

log()      { echo -e "${DIM}[$(date '+%H:%M:%S')]${NC} $*" | tee -a "$LOG_FILE"; }
success()  { echo -e "${GREEN}[✔]${NC} $*" | tee -a "$LOG_FILE"; }
warn()     { echo -e "${YELLOW}[!]${NC} $*" | tee -a "$LOG_FILE"; }
error()    { echo -e "${RED}[✘]${NC} $*" | tee -a "$LOG_FILE"; }
section()  { echo -e "\n${BOLD}${CYAN}══════════════════════════════════════${NC}"; \
             echo -e "${BOLD}${CYAN}  $*${NC}"; \
             echo -e "${BOLD}${CYAN}══════════════════════════════════════${NC}\n" | tee -a "$LOG_FILE"; }
info()     { echo -e "${BLUE}[i]${NC} $*" | tee -a "$LOG_FILE"; }
finding()  { echo -e "${MAGENTA}[★ FINDING]${NC} $*" | tee -a "$LOG_FILE"; \
             echo "$*" >> "${OUTPUT_DIR}/findings_summary.txt"; }
verbose()  { [[ "$VERBOSE" == true ]] && echo -e "${DIM}[v]${NC} $*" | tee -a "$LOG_FILE" || true; }

# ─── Arg parsing ──────────────────────────────────────────────────────────────
usage() {
  grep '^#' "$0" | grep -v '#!/' | sed 's/^# \?//' | head -40
  exit 0
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -d) DOMAIN="$2"; shift 2 ;;
    -o) OUTPUT_DIR="$2"; shift 2 ;;
    -w) WORDLIST="$2"; shift 2 ;;
    -t) THREADS="$2"; shift 2 ;;
    -s) SCOPE_FILE="$2"; shift 2 ;;
    -m) MODULES="$2"; shift 2 ;;
    --skip-ports) SKIP_PORTS=true; shift ;;
    --passive-only) PASSIVE_ONLY=true; MODULES="asn,rdns,ct,wayback,cloud,email,favicon,js"; shift ;;
    --resume) RESUME=true; shift ;;
    -v) VERBOSE=true; shift ;;
    -h|--help) usage ;;
    *) error "Unknown option: $1"; exit 1 ;;
  esac
done

[[ -z "$DOMAIN" ]] && { error "Domain required. Use: $0 -d target.com"; exit 1; }

# ─── Setup output directory ───────────────────────────────────────────────────
DATE=$(date '+%Y%m%d_%H%M')
[[ -z "$OUTPUT_DIR" ]] && OUTPUT_DIR="./recon_${DOMAIN}_${DATE}"
mkdir -p "$OUTPUT_DIR"/{asn,dns,ct,wayback,cloud,email,ports,vhost,content,js,params,correlation,reports}
LOG_FILE="${OUTPUT_DIR}/deep_recon.log"
touch "${OUTPUT_DIR}/findings_summary.txt"

# ─── Banner ───────────────────────────────────────────────────────────────────
banner() {
  echo -e "${BOLD}${CYAN}"
  cat << 'EOF'
  ██████╗ ███████╗███████╗██████╗     ██████╗ ███████╗ ██████╗ ██████╗ ███╗
  ██╔══██╗██╔════╝██╔════╝██╔══██╗    ██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗
  ██║  ██║█████╗  █████╗  ██████╔╝    ██████╔╝█████╗  ██║     ██║   ██║██╔██╗
  ██║  ██║██╔══╝  ██╔══╝  ██╔═══╝     ██╔══██╗██╔══╝  ██║     ██║   ██║██║╚██╗
  ██████╔╝███████╗███████╗██║         ██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚██╗
  ╚═════╝ ╚══════╝╚══════╝╚═╝         ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚═╝
EOF
  echo -e "${NC}${DIM}  Skipped-Layer Bug Bounty Recon Automation | Termux ARM64 Edition${NC}\n"
  echo -e "  ${BOLD}Target:${NC}  ${GREEN}${DOMAIN}${NC}"
  echo -e "  ${BOLD}Output:${NC}  ${OUTPUT_DIR}"
  echo -e "  ${BOLD}Modules:${NC} ${MODULES}"
  echo -e "  ${BOLD}Mode:${NC}    $([ "$PASSIVE_ONLY" == true ] && echo 'Passive Only' || echo 'Full')"
  echo ""
}

# ─── Tool check helpers ───────────────────────────────────────────────────────
has_tool() { command -v "$1" &>/dev/null; }

require_tool() {
  if ! has_tool "$1"; then
    warn "Optional tool '$1' not found — skipping related checks."
    return 1
  fi
  return 0
}

check_core_deps() {
  local missing=()
  for t in curl dig jq python3; do
    has_tool "$t" || missing+=("$t")
  done
  if [[ ${#missing[@]} -gt 0 ]]; then
    error "Missing required tools: ${missing[*]}"
    error "Install with: pkg install ${missing[*]}"
    exit 1
  fi
}

module_enabled() {
  [[ ",$MODULES," == *",$1,"* ]]
}

# ─── Utility functions ────────────────────────────────────────────────────────
count_lines() { [[ -f "$1" ]] && wc -l < "$1" || echo 0; }

dedupe_file() {
  [[ -f "$1" ]] && sort -u "$1" -o "$1"
}

rate_limited_curl() {
  # Polite curl with retry and backoff
  local url="$1"; shift
  local max_retries=3
  local delay=2
  for i in $(seq 1 $max_retries); do
    if curl -sL --max-time 15 --retry 2 "$@" "$url" 2>/dev/null; then
      return 0
    fi
    verbose "Retry $i/$max_retries for $url"
    sleep $((delay * i))
  done
  verbose "Failed after $max_retries attempts: $url"
  return 1
}

# ─────────────────────────────────────────────────────────────────────────────
# MODULE 1: ASN & IP SPACE ENUMERATION
# Skipped by: ~95% of hunters who only look at *.target.com
# ─────────────────────────────────────────────────────────────────────────────
module_asn() {
  section "MODULE 1: ASN & IP Space Enumeration"
  local asn_dir="${OUTPUT_DIR}/asn"

  # 1a. Resolve the domain to IPs
  info "Resolving domain to IPs..."
  dig +short "$DOMAIN" A 2>/dev/null | grep -E '^[0-9]+\.' > "${asn_dir}/domain_ips.txt" || true
  dig +short "$DOMAIN" AAAA 2>/dev/null >> "${asn_dir}/domain_ips.txt" || true
  dedupe_file "${asn_dir}/domain_ips.txt"

  if [[ ! -s "${asn_dir}/domain_ips.txt" ]]; then
    warn "Could not resolve $DOMAIN to any IPs"
    return
  fi

  local first_ip
  first_ip=$(head -1 "${asn_dir}/domain_ips.txt")
  info "Primary IP: $first_ip"

  # ── CDN detection ─────────────────────────────────────────────────────────
  # If the resolved IP belongs to a CDN (Cloudflare/Akamai/Fastly/etc),
  # looking up ASN by IP returns the CDN's ASN, not the target's.
  # Detect this and switch to org-name based lookup instead.
  local CDN_ASNS="AS13335 AS20940 AS16625 AS54113 AS209242 AS394536 AS200814"  # CF, Akamai, Fastly
  local CDN_RANGES="104.16. 104.17. 104.18. 104.19. 104.20. 104.21. 172.64. 172.65. 172.66. 162.158. 198.41."
  local is_cdn=false

  for cdn_prefix in $CDN_RANGES; do
    if [[ "$first_ip" == ${cdn_prefix}* ]]; then
      is_cdn=true
      warn "Primary IP ${first_ip} is a CDN/Cloudflare address — switching to org-name ASN lookup"
      echo "CDN_MASKED: $first_ip" > "${asn_dir}/cdn_detected.txt"
      break
    fi
  done

  # 1b. ASN lookup — IP-based or org-name fallback for CDN targets
  local asn_number="" asn_name=""

  if [[ "$is_cdn" == false ]]; then
    info "Looking up ASN via BGPView (IP-based)..."
    local asn_data
    asn_data=$(rate_limited_curl "https://api.bgpview.io/ip/${first_ip}" \
      -H "Accept: application/json") || true

    if [[ -n "$asn_data" ]]; then
      echo "$asn_data" | jq '.' > "${asn_dir}/bgpview_ip_response.json" 2>/dev/null || true
      # BGPView returns prefixes array — take the most specific (last) not the CDN catch-all (first)
      asn_number=$(echo "$asn_data" | jq -r '
        .data.prefixes
        | sort_by(.prefix | split("/")[1] | tonumber)
        | reverse
        | .[0].asn.asn // empty' 2>/dev/null || echo "")
      asn_name=$(echo "$asn_data" | jq -r '
        .data.prefixes
        | sort_by(.prefix | split("/")[1] | tonumber)
        | reverse
        | .[0].asn.name // empty' 2>/dev/null || echo "")
    fi
  fi

  # ── CDN bypass 1: MX record IP — mail servers almost never sit behind CDN ──
  if [[ -z "$asn_number" ]]; then
    info "Trying MX record IP (mail servers bypass CDN)..."
    local mx_host
    mx_host=$(dig +short MX "$DOMAIN" 2>/dev/null \
      | sort -n | head -1 | awk '{print $2}' | sed 's/\.$//')
    if [[ -n "$mx_host" ]]; then
      local mx_ip
      mx_ip=$(dig +short A "$mx_host" 2>/dev/null | grep -v '^\s*$' | head -1)
      verbose "MX: $mx_host → $mx_ip"
      if [[ -n "$mx_ip" ]]; then
        local mx_asn_data
        mx_asn_data=$(rate_limited_curl "https://api.bgpview.io/ip/${mx_ip}") || true
        asn_number=$(echo "$mx_asn_data" | jq -r \
          '.data.prefixes | sort_by(.prefix | split("/")[1] | tonumber) | reverse | .[0].asn.asn // empty' \
          2>/dev/null || echo "")
        asn_name=$(echo "$mx_asn_data" | jq -r \
          '.data.prefixes | sort_by(.prefix | split("/")[1] | tonumber) | reverse | .[0].asn.name // empty' \
          2>/dev/null || echo "")
        [[ -n "$asn_number" ]] && verbose "ASN via MX IP: AS${asn_number} — ${asn_name}"
      fi
    fi
  fi

  # ── CDN bypass 2: BGPView org name search ─────────────────────────────────
  if [[ -z "$asn_number" ]]; then
    local company_name
    company_name=$(echo "$DOMAIN" | rev | cut -d. -f2 | rev)
    info "Searching BGPView by org name: '${company_name}'..."
    local search_data
    search_data=$(rate_limited_curl "https://api.bgpview.io/search?query=${company_name}") || true
    if [[ -n "$search_data" ]]; then
      echo "$search_data" > "${asn_dir}/bgpview_search.json" 2>/dev/null || true
      asn_number=$(echo "$search_data" | jq -r --arg q "$company_name" \
        '.data.asns[] | select(.name | ascii_downcase | contains($q | ascii_downcase)) | .asn' \
        2>/dev/null | head -1 || echo "")
      asn_name=$(echo "$search_data" | jq -r --arg q "$company_name" \
        '.data.asns[] | select(.name | ascii_downcase | contains($q | ascii_downcase)) | .name' \
        2>/dev/null | head -1 || echo "")
      if [[ -z "$asn_number" ]]; then
        asn_number=$(echo "$search_data" | jq -r '.data.asns[0].asn // empty' 2>/dev/null || echo "")
        asn_name=$(echo "$search_data" | jq -r '.data.asns[0].name // empty' 2>/dev/null || echo "")
      fi
    fi
  fi

  # ── CDN bypass 3: HackerTarget findasn (domain-based query) ───────────────
  if [[ -z "$asn_number" ]]; then
    info "Trying HackerTarget findasn..."
    local ht_data
    ht_data=$(rate_limited_curl "https://api.hackertarget.com/findasn/?q=${DOMAIN}") || true
    if [[ -n "$ht_data" ]] && ! echo "$ht_data" | grep -qi "error\|API count\|<html"; then
      echo "$ht_data" > "${asn_dir}/hackertarget_findasn.txt" 2>/dev/null || true
      asn_number=$(echo "$ht_data" | grep -oP 'AS\K[0-9]+' | head -1 || echo "")
      asn_name=$(echo "$ht_data" | awk -F',' 'NR==1{gsub(/"/,"",$3); print $3}' || echo "")
      verbose "HackerTarget raw: $ht_data"
    fi
  fi

  # ── CDN bypass 4: Team Cymru whois (domain → ASN direct mapping) ──────────
  local cdn_asns="13335 20940 16625 54113 209242"
  local is_cdn_asn=false
  echo "$cdn_asns" | grep -qw "${asn_number:-0}" && is_cdn_asn=true

  if [[ -z "$asn_number" ]] || [[ "$is_cdn_asn" == true ]]; then
    info "Trying Team Cymru whois (domain-based ASN lookup)..."
    local cymru_result
    cymru_result=$(whois -h whois.cymru.com " -v ${DOMAIN}" 2>/dev/null \
      | grep -v "^AS\|^Bulk\|^Error\|^$" | tail -1)
    verbose "Cymru raw: $cymru_result"
    if [[ -n "$cymru_result" ]]; then
      local cymru_asn
      cymru_asn=$(echo "$cymru_result" | awk '{print $1}' | grep -oP '^[0-9]+$')
      local cymru_name
      cymru_name=$(echo "$cymru_result" | cut -d'|' -f3- | sed 's/^[[:space:]]*//' | cut -d'|' -f1)
      if [[ -n "$cymru_asn" ]] && ! echo "$cdn_asns" | grep -qw "$cymru_asn"; then
        asn_number="$cymru_asn"
        asn_name="$cymru_name"
        is_cdn_asn=false
      fi
    fi
  fi

  # ── CDN bypass 5: ARIN RDAP org name search ───────────────────────────────
  if [[ -z "$asn_number" ]] || [[ "$is_cdn_asn" == true ]]; then
    local company_name2
    company_name2=$(echo "$DOMAIN" | rev | cut -d. -f2 | rev)
    info "Trying ARIN RDAP org search: '${company_name2}'..."
    local arin_data
    arin_data=$(rate_limited_curl \
      "https://rdap.arin.net/registry/entities?fn=${company_name2}*&role=registrant") || true
    if [[ -n "$arin_data" ]]; then
      local arin_asn
      arin_asn=$(echo "$arin_data" | jq -r \
        '.entitySearchResults[]? | select(.handle | test("^AS[0-9]")) | .handle' \
        2>/dev/null | grep -oP 'AS\K[0-9]+' | head -1 || echo "")
      if [[ -n "$arin_asn" ]] && ! echo "$cdn_asns" | grep -qw "$arin_asn"; then
        asn_number="$arin_asn"
        asn_name="${company_name2}"
        is_cdn_asn=false
        info "ARIN RDAP result: AS${asn_number}"
      fi
    fi
  fi

  # ── Last resort: ipinfo.io by IP ──────────────────────────────────────────
  if [[ -z "$asn_number" ]]; then
    info "Last resort: ipinfo.io by IP..."
    local ipinfo
    ipinfo=$(rate_limited_curl "https://ipinfo.io/${first_ip}/json") || true
    if [[ -n "$ipinfo" ]]; then
      local raw_asn
      raw_asn=$(echo "$ipinfo" | jq -r '.org // empty' 2>/dev/null | grep -oP 'AS\K[0-9]+')
      if ! echo "$cdn_asns" | grep -qw "${raw_asn:-0}"; then
        asn_number="$raw_asn"
        asn_name=$(echo "$ipinfo" | jq -r '.org // empty' 2>/dev/null | sed 's/^AS[0-9]* //')
      fi
    fi
  fi

  # ── Surface CDN masking clearly ───────────────────────────────────────────
  if [[ -z "$asn_number" ]] || [[ "$is_cdn_asn" == true ]]; then
    warn "Target is fully CDN-masked — could not resolve org ASN"
    warn "All lookups returned a CDN network. Options:"
    warn "  1. Provide known CIDRs: dr -d ${DOMAIN} -s scope.txt"
    warn "  2. Check program scope for declared IP ranges"
    warn "  3. Look for origin IP leaks in MX/TXT/historical DNS"
    asn_number=""
    asn_name=""
  fi

  if [[ -n "$asn_number" ]]; then
    finding "ASN: AS${asn_number} — ${asn_name}"
    echo "AS${asn_number}" > "${asn_dir}/asn_number.txt"

    # Fetch all CIDR prefixes for this ASN
    info "Fetching all prefixes for AS${asn_number}..."
    local prefix_data
    prefix_data=$(rate_limited_curl "https://api.bgpview.io/asn/${asn_number}/prefixes") || true

    if [[ -n "$prefix_data" ]]; then
      echo "$prefix_data" | jq -r '.data.ipv4_prefixes[].prefix // empty' 2>/dev/null \
        > "${asn_dir}/ipv4_cidrs.txt" || true
      echo "$prefix_data" | jq -r '.data.ipv6_prefixes[].prefix // empty' 2>/dev/null \
        > "${asn_dir}/ipv6_cidrs.txt" || true

      local cidr_count
      cidr_count=$(count_lines "${asn_dir}/ipv4_cidrs.txt")
      finding "Found ${cidr_count} IPv4 CIDR blocks for AS${asn_number}"
      [[ "$VERBOSE" == true ]] && cat "${asn_dir}/ipv4_cidrs.txt"
    fi
  fi

  # If scope file provided, use those CIDRs directly (always honoured)
  if [[ -n "$SCOPE_FILE" && -f "$SCOPE_FILE" ]]; then
    cp "$SCOPE_FILE" "${asn_dir}/scope_cidrs.txt"
    finding "Loaded $(count_lines "${asn_dir}/scope_cidrs.txt") CIDRs from scope file"
  fi

  success "ASN module complete — CIDRs saved to ${asn_dir}/"
}

# ─────────────────────────────────────────────────────────────────────────────
# MODULE 2: REVERSE DNS SWEEP
# Skipped by: ~90% of hunters
# ─────────────────────────────────────────────────────────────────────────────
module_rdns() {
  section "MODULE 2: Reverse DNS Sweep"
  local rdns_dir="${OUTPUT_DIR}/dns"
  local cidr_file="${OUTPUT_DIR}/asn/ipv4_cidrs.txt"

  [[ ! -s "$cidr_file" ]] && cidr_file="${OUTPUT_DIR}/asn/scope_cidrs.txt"
  if [[ ! -s "$cidr_file" ]]; then
    warn "No CIDRs found — skipping reverse DNS. Run ASN module first."
    return
  fi

  # Try dnsx first (fastest), fall back to host command
  if require_tool dnsx; then
    info "Running reverse DNS via dnsx..."
    # Generate IP list from CIDRs
    # dnsx supports CIDR input directly with -ptr flag
    dnsx -ptr -l "$cidr_file" -silent -o "${rdns_dir}/rdns_results.txt" \
      -t "$THREADS" 2>/dev/null || true
  else
    info "dnsx not found — using dig PTR (slower)..."
    # Fallback: only scan /24 of primary IP
    local primary_ip
    primary_ip=$(head -1 "${OUTPUT_DIR}/asn/domain_ips.txt" 2>/dev/null || echo "")
    if [[ -n "$primary_ip" ]]; then
      local base_ip
      base_ip=$(echo "$primary_ip" | cut -d. -f1-3)
      for i in $(seq 1 254); do
        local ptr
        ptr=$(dig +short -x "${base_ip}.${i}" 2>/dev/null | tr -d '\n')
        [[ -n "$ptr" ]] && echo "${base_ip}.${i} → $ptr" >> "${rdns_dir}/rdns_results.txt"
      done
    fi
  fi

  if [[ -s "${rdns_dir}/rdns_results.txt" ]]; then
    local rdns_count
    rdns_count=$(count_lines "${rdns_dir}/rdns_results.txt")
    finding "Reverse DNS: ${rdns_count} PTR records discovered"

    # Extract hostnames and add to subdomain pool
    grep -oP '[a-zA-Z0-9._-]+\.'$(echo "$DOMAIN" | sed 's/\./\\./g') \
      "${rdns_dir}/rdns_results.txt" 2>/dev/null \
      >> "${rdns_dir}/rdns_subdomains.txt" || true
    dedupe_file "${rdns_dir}/rdns_subdomains.txt"

    # Flag internal-looking hostnames
    grep -iE "(internal|staging|dev|test|admin|backup|vpn|mail|infra|mgmt)" \
      "${rdns_dir}/rdns_results.txt" 2>/dev/null \
      > "${rdns_dir}/rdns_interesting.txt" || true

    local interesting_count
    interesting_count=$(count_lines "${rdns_dir}/rdns_interesting.txt")
    [[ $interesting_count -gt 0 ]] && \
      finding "Reverse DNS: ${interesting_count} INTERESTING hostnames (dev/staging/admin/etc)"
  fi

  success "Reverse DNS module complete"
}

# ─────────────────────────────────────────────────────────────────────────────
# MODULE 3: CERTIFICATE TRANSPARENCY DEEP MINING
# Most hunters just do basic crt.sh — this goes much deeper
# ─────────────────────────────────────────────────────────────────────────────
module_ct() {
  section "MODULE 3: Certificate Transparency Deep Mining"
  local ct_dir="${OUTPUT_DIR}/ct"

  # 3a. Standard wildcard query — with retry and certspotter fallback
  info "Querying crt.sh for *.${DOMAIN}..."
  local ct_attempts=0
  until [[ $ct_attempts -ge 3 ]]; do
    rate_limited_curl "https://crt.sh/?q=%.${DOMAIN}&output=json" \
      | jq -r '.[].name_value // empty' 2>/dev/null \
      | tr ',' '\n' \
      | sed 's/\*\.//g' \
      | grep -v '^$' \
      | sort -u > "${ct_dir}/ct_subdomains_raw.txt" || true
    [[ -s "${ct_dir}/ct_subdomains_raw.txt" ]] && break
    (( ct_attempts++ ))
    warn "crt.sh returned empty (attempt ${ct_attempts}/3) — retrying in 5s..."
    sleep 5
  done

  # Certspotter fallback if crt.sh still empty after retries
  if [[ ! -s "${ct_dir}/ct_subdomains_raw.txt" ]]; then
    info "crt.sh rate-limited — trying Certspotter API..."
    rate_limited_curl \
      "https://api.certspotter.com/v1/issuances?domain=${DOMAIN}&include_subdomains=true&expand=dns_names" \
      | jq -r '.[].dns_names[]' 2>/dev/null \
      | grep -v '^\*\.' \
      | sort -u > "${ct_dir}/ct_subdomains_raw.txt" || true
  fi

  # BufferOver.run as second fallback
  if [[ ! -s "${ct_dir}/ct_subdomains_raw.txt" ]]; then
    info "Trying BufferOver DNS dataset..."
    rate_limited_curl "https://tls.bufferover.run/dns?q=.${DOMAIN}" \
      | jq -r '.Results[]' 2>/dev/null \
      | cut -d',' -f5 \
      | grep -i "\.${DOMAIN}\$" \
      | sort -u > "${ct_dir}/ct_subdomains_raw.txt" || true
  fi

  local raw_count
  raw_count=$(count_lines "${ct_dir}/ct_subdomains_raw.txt")
  info "CT raw results: ${raw_count} entries"

  # 3b. Organization name query (catches acquired companies' certs)
  local org_name=""
  if [[ -f "${OUTPUT_DIR}/asn/cdn_detected.txt" ]]; then
    info "CDN detected — mining org name from crt.sh issuer fields..."
    org_name=$(rate_limited_curl "https://crt.sh/?q=${DOMAIN}&output=json" 2>/dev/null \
      | jq -r '.[].issuer_name // empty' 2>/dev/null \
      | grep -oP '(?<=O=)[^,/]+' \
      | grep -iv "cloudflare\|let.s encrypt\|digicert\|sectigo\|amazon\|comodo\|google\|globalsign\|entrust\|geotrust\|rapidssl\|thawte\|trustwave\|godaddy\|network solutions" \
      | sed 's/^[[:space:]]*//;s/[[:space:]]*$//' \
      | sort | uniq -c | sort -rn \
      | head -1 | awk '{$1=""; print $0}' \
      | sed 's/^ //;s/ /%20/g' \
      || echo "")
    org_name="${org_name:-}"
    [[ -n "$org_name" ]] && \
      info "Org name from CT issuer: $(echo "$org_name" | sed 's/%20/ /g')"
  else
    info "Extracting org name from TLS certificate..."
    org_name=$(
      timeout 8 bash -c \
        "echo | openssl s_client -connect '${DOMAIN}:443' \
         -servername '${DOMAIN}' 2>/dev/null \
         | openssl x509 -noout -subject 2>/dev/null" \
        2>/dev/null \
      | grep -oP '(?<=O = )[^,]+' \
      | head -1 \
      | sed 's/ /%20/g' \
      || echo "")
    org_name="${org_name:-}"
  fi
  if [[ -n "$org_name" ]]; then
    info "Found org name: $(echo $org_name | sed 's/%20/ /g')"
    rate_limited_curl "https://crt.sh/?q=${org_name}&output=json" \
      | jq -r '.[].name_value // empty' 2>/dev/null \
      | tr ',' '\n' \
      | sed 's/\*\.//g' \
      | grep -v '^$' \
      | sort -u > "${ct_dir}/ct_org_certs.txt" || true

    local org_ct_count
    org_ct_count=$(count_lines "${ct_dir}/ct_org_certs.txt")
    [[ $org_ct_count -gt 0 ]] && \
      finding "CT org search: ${org_ct_count} entries (may include acquisitions)"
  fi

  # 3c. Merge and deduplicate all CT results
  cat "${ct_dir}/ct_subdomains_raw.txt" \
      "${ct_dir}/ct_org_certs.txt" 2>/dev/null \
    | grep -v '^\*\.' \
    | sort -u > "${ct_dir}/ct_all_domains.txt"

  local total_ct
  total_ct=$(count_lines "${ct_dir}/ct_all_domains.txt")
  finding "CT logs: ${total_ct} unique domains/subdomains"

  # 3d. Extract naming convention patterns
  info "Analyzing naming conventions..."
  {
    echo "# Environment prefixes found:"
    grep -oiP '^(dev|staging|stage|test|qa|uat|sandbox|preprod|beta|demo|old|legacy|v[0-9]+|api-v[0-9]+)\.' \
      "${ct_dir}/ct_all_domains.txt" 2>/dev/null | sort | uniq -c | sort -rn

    echo -e "\n# Service names found (potential forgotten infra):"
    grep -oiP '^(jenkins|grafana|kibana|jira|confluence|vault|consul|prometheus|gitlab|bitbucket|sonar|nexus|artifactory|jupyter|airflow|rancher|portainer)\.' \
      "${ct_dir}/ct_all_domains.txt" 2>/dev/null | sort | uniq -c | sort -rn

    echo -e "\n# Domains NOT matching *.${DOMAIN} (possible acquisitions):"
    grep -v "\.${DOMAIN}\$" "${ct_dir}/ct_all_domains.txt" 2>/dev/null \
      | grep -v "^${DOMAIN}\$" | sort -u
  } > "${ct_dir}/ct_analysis.txt"

  # Flag interesting service names
  # Use grep -iP | wc -l instead of grep -c — wc -l always exits 0, grep -c
  # exits 1 on zero matches which triggers || echo 0, producing "0\n0"
  local interesting_services
  interesting_services=$(grep -iP \
    '^(jenkins|grafana|kibana|vault|jupyter|portainer|airflow)' \
    "${ct_dir}/ct_all_domains.txt" 2>/dev/null | wc -l)
  interesting_services="${interesting_services//[^0-9]/}"
  interesting_services="${interesting_services:-0}"
  [[ $interesting_services -gt 0 ]] && \
    finding "CT: ${interesting_services} high-value service subdomains (jenkins/grafana/kibana etc)"

  success "CT module complete — ${total_ct} domains, analysis at ${ct_dir}/ct_analysis.txt"
}

# ─────────────────────────────────────────────────────────────────────────────
# MODULE 4: WAYBACK MACHINE DEEP MINING
# Most hunters just collect URLs — this extracts intelligence from them
# ─────────────────────────────────────────────────────────────────────────────
module_wayback() {
  section "MODULE 4: Wayback Machine Deep Mining"
  local wb_dir="${OUTPUT_DIR}/wayback"

  # 4a. Collect historical URLs — parallel fetch (waybackurls + gau simultaneously)
  info "Collecting historical URLs in parallel (waybackurls + gau)..."
  local wb_tmp_1="${wb_dir}/.wayback_tmp.txt"
  local wb_tmp_2="${wb_dir}/.gau_tmp.txt"
  local pids=()

  if require_tool waybackurls; then
    waybackurls "$DOMAIN" > "$wb_tmp_1" 2>/dev/null &
    pids+=($!)
    verbose "waybackurls PID: ${pids[-1]}"
  fi

  if require_tool gau; then
    gau --threads 5 --timeout 30 "$DOMAIN" > "$wb_tmp_2" 2>/dev/null &
    pids+=($!)
    verbose "gau PID: ${pids[-1]}"
  fi

  # Progress dots while waiting (phone-friendly — shows it's alive)
  if [[ ${#pids[@]} -gt 0 ]]; then
    local waited=0
    while kill -0 "${pids[@]}" 2>/dev/null; do
      printf "." >&2
      sleep 5
      (( waited += 5 ))
      # Safety cap: kill if takes more than 5 minutes
      if [[ $waited -ge 300 ]]; then
        warn "\nWayback fetch timeout (5m) — killing background jobs"
        kill "${pids[@]}" 2>/dev/null || true
        break
      fi
    done
    printf "\n" >&2
    wait "${pids[@]}" 2>/dev/null || true
  fi

  # Merge parallel results
  cat "$wb_tmp_1" "$wb_tmp_2" 2>/dev/null > "${wb_dir}/wayback_raw.txt" || true
  rm -f "$wb_tmp_1" "$wb_tmp_2"

  # Fallback: CDX API directly if both tools failed or not installed
  if [[ ! -s "${wb_dir}/wayback_raw.txt" ]]; then
    info "Falling back to CDX API (limit 5000 URLs)..."
    rate_limited_curl \
      "http://web.archive.org/cdx/search/cdx?url=*.${DOMAIN}&output=text&fl=original&collapse=urlkey&limit=5000" \
      > "${wb_dir}/wayback_raw.txt" || true
  fi

  dedupe_file "${wb_dir}/wayback_raw.txt"
  local url_count
  url_count=$(count_lines "${wb_dir}/wayback_raw.txt")
  info "Collected ${url_count} historical URLs"

  if [[ ! -s "${wb_dir}/wayback_raw.txt" ]]; then
    warn "No historical URLs collected"
    return
  fi

  # 4b. Extract unique parameters (often still valid server-side)
  info "Extracting unique parameter names..."
  grep "?" "${wb_dir}/wayback_raw.txt" 2>/dev/null \
    | cut -d '?' -f2 \
    | tr '&' '\n' \
    | cut -d '=' -f1 \
    | grep -v '^$' \
    | sort -u > "${wb_dir}/unique_params.txt" || true

  local param_count
  param_count=$(count_lines "${wb_dir}/unique_params.txt")
  finding "Wayback: ${param_count} unique parameter names extracted (for use with arjun/x8)"

  # 4c. Find backup/config/sensitive file patterns
  info "Mining for sensitive file patterns..."
  grep -iE '\.(bak|backup|old|orig|copy|sql|dump|tar|gz|zip|7z|rar|env|config|cfg|conf|ini|yml|yaml|json|xml|log|txt|swp|~)(\?.*)?$' \
    "${wb_dir}/wayback_raw.txt" 2>/dev/null \
    | sort -u > "${wb_dir}/sensitive_files.txt" || true

  local sensitive_count
  sensitive_count=$(count_lines "${wb_dir}/sensitive_files.txt")
  [[ $sensitive_count -gt 0 ]] && \
    finding "Wayback: ${sensitive_count} potential sensitive file URLs (backups/configs/dumps)"

  # 4d. Find old API version patterns
  info "Extracting API version patterns..."
  grep -oiP 'https?://[^/]+/api/v[0-9]+' "${wb_dir}/wayback_raw.txt" 2>/dev/null \
    | sort -u > "${wb_dir}/api_versions.txt" || true

  local api_ver_count
  api_ver_count=$(count_lines "${wb_dir}/api_versions.txt")
  [[ $api_ver_count -gt 0 ]] && \
    finding "Wayback: ${api_ver_count} distinct API version paths (check for older, less-secured versions)"

  # 4e. Find admin/debug paths
  grep -iE '/(admin|administrator|dashboard|panel|control|manage|backend|debug|test|dev|internal|staff|superuser)' \
    "${wb_dir}/wayback_raw.txt" 2>/dev/null \
    | grep -v '\.js\|\.css\|\.png\|\.jpg\|\.gif' \
    | sort -u > "${wb_dir}/admin_paths.txt" || true

  local admin_count
  admin_count=$(count_lines "${wb_dir}/admin_paths.txt")
  [[ $admin_count -gt 0 ]] && \
    finding "Wayback: ${admin_count} historical admin/debug path URLs"

  # 4f. Extract subdomains from historical URLs
  grep -oP 'https?://\K[a-zA-Z0-9._-]+(?=/)' "${wb_dir}/wayback_raw.txt" 2>/dev/null \
    | grep -i "${DOMAIN}\$" \
    | sort -u > "${wb_dir}/wayback_subdomains.txt" || true

  success "Wayback module complete — check ${wb_dir}/ for extracted intelligence"
}

# ─────────────────────────────────────────────────────────────────────────────
# MODULE 5: CLOUD ASSET ENUMERATION
# Skipped by: ~85% of hunters
# ─────────────────────────────────────────────────────────────────────────────
module_cloud() {
  section "MODULE 5: Cloud Asset Enumeration"
  local cloud_dir="${OUTPUT_DIR}/cloud"

  # Extract company name variations from domain
  local base_name
  base_name=$(echo "$DOMAIN" | cut -d. -f1)

  # Build bucket name permutation list
  info "Generating bucket name permutations for: $base_name"
  cat > "${cloud_dir}/bucket_names.txt" << EOF
${base_name}
${base_name}-backup
${base_name}-backups
${base_name}-assets
${base_name}-static
${base_name}-media
${base_name}-files
${base_name}-uploads
${base_name}-images
${base_name}-data
${base_name}-dev
${base_name}-staging
${base_name}-prod
${base_name}-production
${base_name}-logs
${base_name}-log
${base_name}-archive
${base_name}-archives
${base_name}-public
${base_name}-private
${base_name}-api
${base_name}-app
${base_name}-web
${base_name}-cdn
${base_name}-content
${base_name}-config
${base_name}-configs
${base_name}-secret
${base_name}-secrets
${base_name}-tmp
${base_name}-temp
${base_name}-test
${base_name}-testing
${base_name}-qa
${base_name}-uat
${base_name}-release
${base_name}-builds
${base_name}-artifacts
${base_name}com
${DOMAIN}
${DOMAIN}-backup
${DOMAIN}-assets
EOF
  # Deduplicate in-place (e.g. when base_name.com == DOMAIN)
  dedupe_file "${cloud_dir}/bucket_names.txt"

  local checked=0
  local found_buckets=()

  # 5a. AWS S3 bucket enumeration
  info "Checking AWS S3 buckets..."
  while IFS= read -r bucket; do
    [[ -z "$bucket" ]] && continue

    # Check if bucket exists (no-sign-request = anonymous access check)
    local s3_url="https://${bucket}.s3.amazonaws.com"
    local http_code
    http_code=$(curl -sk -o /dev/null -w "%{http_code}" \
      --max-time 5 "$s3_url" 2>/dev/null || echo "000")

    case "$http_code" in
      200)
        finding "S3 BUCKET PUBLICLY READABLE: s3://${bucket} — ${s3_url}"
        found_buckets+=("s3_public: $bucket")
        ;;
      403)
        # Bucket exists but access denied — still useful (confirms existence)
        echo "EXISTS_FORBIDDEN: s3://${bucket}" >> "${cloud_dir}/s3_exists.txt"
        verbose "S3 exists (403): $bucket"
        ;;
      301|302)
        echo "EXISTS_REDIRECT: s3://${bucket}" >> "${cloud_dir}/s3_exists.txt"
        ;;
    esac

    ((checked++))
    [[ $((checked % 10)) -eq 0 ]] && verbose "Checked ${checked} bucket names..."
    sleep 0.2  # Polite delay

  done < "${cloud_dir}/bucket_names.txt"

  local s3_exists_count
  s3_exists_count=$(count_lines "${cloud_dir}/s3_exists.txt" 2>/dev/null || echo 0)
  [[ $s3_exists_count -gt 0 ]] && \
    finding "S3: ${s3_exists_count} buckets confirmed to EXIST (even if access-denied — useful for naming patterns)"

  # 5b. GCP Storage buckets
  info "Checking GCP Storage buckets..."
  while IFS= read -r bucket; do
    [[ -z "$bucket" ]] && continue
    local gcp_url="https://storage.googleapis.com/${bucket}"
    local http_code
    http_code=$(curl -sk -o /dev/null -w "%{http_code}" \
      --max-time 5 "$gcp_url" 2>/dev/null || echo "000")

    case "$http_code" in
      200) finding "GCP BUCKET PUBLICLY READABLE: gs://${bucket} — ${gcp_url}" ;;
      403) echo "EXISTS_FORBIDDEN: gs://${bucket}" >> "${cloud_dir}/gcp_exists.txt" ;;
    esac
    sleep 0.2
  done < "${cloud_dir}/bucket_names.txt"

  # 5c. Azure Blob Storage
  info "Checking Azure Blob Storage..."
  while IFS= read -r bucket; do
    [[ -z "$bucket" ]] && continue
    local azure_url="https://${bucket}.blob.core.windows.net"
    local http_code
    http_code=$(curl -sk -o /dev/null -w "%{http_code}" \
      --max-time 5 "$azure_url" 2>/dev/null || echo "000")

    case "$http_code" in
      200|400) # 400 = account exists but request malformed
        echo "EXISTS: azure://${bucket}" >> "${cloud_dir}/azure_exists.txt"
        verbose "Azure storage account exists: $bucket"
        ;;
    esac
    sleep 0.2
  done < "${cloud_dir}/bucket_names.txt"

  success "Cloud module complete — check ${cloud_dir}/ for results"
}

# ─────────────────────────────────────────────────────────────────────────────
# MODULE 6: EMAIL SECURITY ANALYSIS
# Skipped by: ~80% of hunters (easy wins)
# ─────────────────────────────────────────────────────────────────────────────
module_email() {
  section "MODULE 6: Email Security Analysis"
  local email_dir="${OUTPUT_DIR}/email"

  # 6a. SPF record analysis
  info "Checking SPF record..."
  local spf_record
  spf_record=$(dig +short TXT "$DOMAIN" 2>/dev/null | grep -i "v=spf" || echo "NONE")

  echo "SPF: $spf_record" > "${email_dir}/email_security.txt"

  if [[ "$spf_record" == "NONE" ]]; then
    finding "EMAIL: No SPF record found — email spoofing likely possible"
  elif echo "$spf_record" | grep -qiE '~all|\\?all'; then
    finding "EMAIL: SPF uses soft-fail (~all) or neutral (?all) — email spoofing MAY be possible"
  elif echo "$spf_record" | grep -qi '\-all'; then
    info "SPF: Strict (-all) — properly configured"
  fi

  # Extract third-party services from SPF includes
  info "Extracting third-party vendors from SPF..."
  echo "$spf_record" | grep -oP 'include:[^\s]+' 2>/dev/null \
    | cut -d: -f2 >> "${email_dir}/spf_includes.txt" || true
  local vendor_count
  vendor_count=$(count_lines "${email_dir}/spf_includes.txt")
  [[ $vendor_count -gt 0 ]] && {
    finding "EMAIL: SPF reveals ${vendor_count} third-party vendors (attack surface expansion)"
    cat "${email_dir}/spf_includes.txt"
  }

  # 6b. DMARC analysis
  info "Checking DMARC record..."
  local dmarc_record
  dmarc_record=$(dig +short TXT "_dmarc.${DOMAIN}" 2>/dev/null | grep -i "v=DMARC" || echo "NONE")

  echo "DMARC: $dmarc_record" >> "${email_dir}/email_security.txt"

  if [[ "$dmarc_record" == "NONE" ]]; then
    finding "EMAIL: No DMARC record found — email spoofing reportable finding on most programs"
  elif echo "$dmarc_record" | grep -qi 'p=none'; then
    finding "EMAIL: DMARC policy=none — monitoring only, spoofed emails delivered"
  elif echo "$dmarc_record" | grep -qi 'p=quarantine'; then
    info "DMARC: Quarantine policy — partial protection"
  elif echo "$dmarc_record" | grep -qi 'p=reject'; then
    info "DMARC: Reject policy — properly configured"
  fi

  # 6c. DKIM selectors (common ones)
  info "Checking common DKIM selectors..."
  local selectors=("default" "google" "k1" "k2" "mail" "email" "dkim" "selector1" "selector2" "s1" "s2" "key1" "key2" "mimecast" "proofpoint" "mandrill" "mailchimp" "sendgrid" "amazonses")
  for selector in "${selectors[@]}"; do
    local dkim_result
    dkim_result=$(dig +short TXT "${selector}._domainkey.${DOMAIN}" 2>/dev/null | head -1)
    if [[ -n "$dkim_result" ]]; then
      echo "DKIM_SELECTOR: ${selector} — ${dkim_result:0:80}..." >> "${email_dir}/dkim_selectors.txt"
      verbose "DKIM selector found: $selector"
    fi
  done

  local dkim_count
  dkim_count=$(count_lines "${email_dir}/dkim_selectors.txt")
  [[ $dkim_count -gt 0 ]] && \
    info "Found ${dkim_count} DKIM selectors — reveals mail providers"

  # 6d. MX record analysis
  info "Analyzing MX records..."
  dig +short MX "$DOMAIN" 2>/dev/null > "${email_dir}/mx_records.txt" || true
  local mx_count
  mx_count=$(count_lines "${email_dir}/mx_records.txt")
  [[ $mx_count -gt 0 ]] && \
    info "Found ${mx_count} MX records — mail infrastructure identified"

  # Check for mail subdomain
  local mail_ip
  mail_ip=$(dig +short A "mail.${DOMAIN}" 2>/dev/null | head -1 || echo "")
  [[ -n "$mail_ip" ]] && \
    finding "EMAIL: mail.${DOMAIN} resolves to ${mail_ip} — dedicated mail server (often less patched)"

  success "Email security module complete"
}

# ─────────────────────────────────────────────────────────────────────────────
# MODULE 7: FAVICON HASH FINGERPRINTING
# Used to find hidden/related assets on Shodan — skipped by 95% of hunters
# ─────────────────────────────────────────────────────────────────────────────
module_favicon() {
  section "MODULE 7: Favicon Hash Fingerprinting"
  local fav_dir="${OUTPUT_DIR}/reports"

  # Common favicon locations
  local favicon_paths=("/favicon.ico" "/favicon.png" "/images/favicon.ico" "/assets/favicon.ico" "/static/favicon.ico")

  for fav_path in "${favicon_paths[@]}"; do
    local fav_url="https://${DOMAIN}${fav_path}"
    local http_code
    http_code=$(curl -sk -o "${fav_dir}/favicon_tmp" -w "%{http_code}" \
      --max-time 10 "$fav_url" 2>/dev/null || echo "000")

    if [[ "$http_code" == "200" && -s "${fav_dir}/favicon_tmp" ]]; then
      info "Favicon found at: $fav_path"

      # Calculate MurmurHash3 (Shodan's favicon hash algorithm)
      # Pass file path as argv[1] — heredoc owns stdin so < redirect never lands
      local favicon_hash
      favicon_hash=$(python3 - "${fav_dir}/favicon_tmp" << 'PYEOF'
import sys, base64

def mmh3_hash(data):
    seed = 0
    c1 = 0xcc9e2d51
    c2 = 0x1b873593
    length = len(data)
    h1 = seed
    roundedEnd = (length & 0xFFFFFFFC)
    for i in range(0, roundedEnd, 4):
        k1 = (data[i] & 0xFF) | ((data[i+1] & 0xFF) << 8) | \
             ((data[i+2] & 0xFF) << 16) | (data[i+3] << 24)
        k1 &= 0xFFFFFFFF
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
        h1 = ((h1 << 13) | (h1 >> 19)) & 0xFFFFFFFF
        h1 = (h1 * 5 + 0xe6546b64) & 0xFFFFFFFF
    k1 = 0
    val = length & 0x03
    if val == 3: k1 ^= (data[roundedEnd+2] & 0xFF) << 16
    if val >= 2: k1 ^= (data[roundedEnd+1] & 0xFF) << 8
    if val >= 1:
        k1 ^= data[roundedEnd] & 0xFF
        k1 = (k1 * c1) & 0xFFFFFFFF
        k1 = ((k1 << 15) | (k1 >> 17)) & 0xFFFFFFFF
        k1 = (k1 * c2) & 0xFFFFFFFF
        h1 ^= k1
    h1 ^= length
    h1 ^= h1 >> 16
    h1 = (h1 * 0x85ebca6b) & 0xFFFFFFFF
    h1 ^= h1 >> 13
    h1 = (h1 * 0xc2b2ae35) & 0xFFFFFFFF
    h1 ^= h1 >> 16
    if h1 >= 0x80000000:
        h1 -= 0x100000000
    return h1

# Read from argv[1] (file path) — not stdin which is consumed by heredoc
with open(sys.argv[1], 'rb') as f:
    raw = f.read()

if not raw:
    print("ERROR_EMPTY")
    sys.exit(1)

# Shodan base64 method: encodebytes adds newlines every 76 chars
b64 = base64.encodebytes(raw).decode()
encoded = b64.encode()
print(mmh3_hash(encoded))
PYEOF
      ) 2>/dev/null || favicon_hash="ERROR"

      rm -f "${fav_dir}/favicon_tmp"

      if [[ "$favicon_hash" != "ERROR" && -n "$favicon_hash" ]]; then
        finding "FAVICON HASH: ${favicon_hash}"
        echo "Favicon hash: ${favicon_hash}" > "${fav_dir}/favicon_hash.txt"
        echo "Shodan query: http.favicon.hash:${favicon_hash}" >> "${fav_dir}/favicon_hash.txt"
        echo "Censys query: services.http.response.favicons.md5_hash" >> "${fav_dir}/favicon_hash.txt"
        echo "" >> "${fav_dir}/favicon_hash.txt"
        echo "Use this hash to find ALL servers running the same application on Shodan." >> "${fav_dir}/favicon_hash.txt"
        echo "This includes dev/staging servers, partner deployments, and forgotten instances." >> "${fav_dir}/favicon_hash.txt"
      fi
      break
    fi
  done

  success "Favicon module complete"
}

# ─────────────────────────────────────────────────────────────────────────────
# MODULE 8: NON-STANDARD PORT SCANNING
# Skipped by: ~70% of hunters who only check 80/443
# ─────────────────────────────────────────────────────────────────────────────
module_ports() {
  section "MODULE 8: Non-Standard Port Scanning"
  local port_dir="${OUTPUT_DIR}/ports"

  [[ "$SKIP_PORTS" == true ]] && { warn "Port scanning skipped (--skip-ports)"; return; }

  # Target IPs: primary domain IPs + any interesting IPs from earlier modules
  cat "${OUTPUT_DIR}/asn/domain_ips.txt" 2>/dev/null > "${port_dir}/scan_targets.txt" || true

  # Also resolve interesting subdomains found so far
  if [[ -s "${OUTPUT_DIR}/ct/ct_all_domains.txt" ]]; then
    # Only scan the interesting service subdomains
    grep -iP '^(jenkins|grafana|kibana|vault|consul|prometheus|gitlab|jira|confluence|jupyter|airflow|portainer|sonarqube|nexus|artifactory|rancher)\.' \
      "${OUTPUT_DIR}/ct/ct_all_domains.txt" 2>/dev/null \
      | head -20 \
      | while read -r subdomain; do
          local ip
          ip=$(dig +short A "$subdomain" 2>/dev/null | head -1)
          [[ -n "$ip" ]] && echo "$ip" >> "${port_dir}/scan_targets.txt"
        done
  fi

  dedupe_file "${port_dir}/scan_targets.txt"
  local target_count
  target_count=$(count_lines "${port_dir}/scan_targets.txt")

  [[ $target_count -eq 0 ]] && { warn "No scan targets found"; return; }
  info "Scanning ${target_count} targets for non-standard ports..."

  # The forgotten sysadmin port list — services that should never be internet-facing
  local HIGH_VALUE_PORTS="22,80,443,2375,2376,3000,4848,5000,5601,5900,6379,7474,8000,8080,8081,8443,8888,9000,9090,9092,9200,9300,10250,27017,28017,50070,61616"

  if require_tool naabu; then
    # naabu is much faster and Termux-compatible
    naabu -list "${port_dir}/scan_targets.txt" \
      -p "$HIGH_VALUE_PORTS" \
      -silent \
      -o "${port_dir}/naabu_results.txt" \
      2>/dev/null || true

  elif require_tool nmap; then
    while IFS= read -r target; do
      [[ -z "$target" ]] && continue
      info "Scanning: $target"
      nmap -sV -Pn --open \
        -p "$HIGH_VALUE_PORTS" \
        --max-retries 1 \
        --host-timeout 30s \
        -oG - "$target" 2>/dev/null \
        | grep "Ports:" >> "${port_dir}/nmap_results.txt" || true
      sleep 1
    done < "${port_dir}/scan_targets.txt"
  else
    # Pure bash TCP check (slow but no dependencies)
    info "Using bash TCP fallback (slow)..."
    local interesting_ports=(2375 3000 4848 5601 6379 8080 8443 8888 9090 9200 27017)
    while IFS= read -r target; do
      [[ -z "$target" ]] && continue
      for port in "${interesting_ports[@]}"; do
        if timeout 3 bash -c "echo >/dev/tcp/${target}/${port}" 2>/dev/null; then
          echo "${target}:${port} OPEN" | tee -a "${port_dir}/bash_tcp_results.txt"
        fi
      done
    done < "${port_dir}/scan_targets.txt"
  fi

  # Analyze results and flag high-value open ports
  local results_file=""
  [[ -f "${port_dir}/naabu_results.txt" ]] && results_file="${port_dir}/naabu_results.txt"
  [[ -f "${port_dir}/nmap_results.txt" ]] && results_file="${port_dir}/nmap_results.txt"
  [[ -f "${port_dir}/bash_tcp_results.txt" ]] && results_file="${port_dir}/bash_tcp_results.txt"

  if [[ -n "$results_file" && -s "$results_file" ]]; then
    # Flag critical services
    local critical_ports=(2375 6379 9200 27017 5601 8080)
    for cport in "${critical_ports[@]}"; do
      if grep -q ":${cport}" "$results_file" 2>/dev/null; then
        case $cport in
          2375) finding "CRITICAL PORT: Docker API (2375) — potentially unauthenticated RCE" ;;
          6379) finding "HIGH PORT: Redis (6379) — often auth-free, check for data exposure" ;;
          9200) finding "HIGH PORT: Elasticsearch (9200) — often auth-free, check for data exposure" ;;
          27017) finding "HIGH PORT: MongoDB (27017) — often auth-free, check for data exposure" ;;
          5601) finding "HIGH PORT: Kibana (5601) — check for unauthenticated access" ;;
          8080) finding "PORT: 8080 open — check for admin panels, Jenkins, Tomcat" ;;
        esac
      fi
    done
  fi

  success "Port scanning module complete"
}

# ─────────────────────────────────────────────────────────────────────────────
# MODULE 9: VIRTUAL HOST DISCOVERY
# Skipped by: ~85% of hunters
# ─────────────────────────────────────────────────────────────────────────────
module_vhost() {
  section "MODULE 9: Virtual Host Discovery"
  local vhost_dir="${OUTPUT_DIR}/vhost"

  # Get IPs to probe
  local primary_ip
  primary_ip=$(head -1 "${OUTPUT_DIR}/asn/domain_ips.txt" 2>/dev/null || \
    dig +short A "$DOMAIN" 2>/dev/null | head -1 || echo "")

  [[ -z "$primary_ip" ]] && { warn "No IP to probe for vhosts"; return; }

  if ! require_tool ffuf; then
    warn "ffuf not found — skipping vhost discovery (install: go install github.com/ffuf/ffuf/v2@latest)"
    return
  fi

  # Build vhost wordlist from CT results + environment patterns
  {
    # From CT results
    cat "${OUTPUT_DIR}/ct/ct_all_domains.txt" 2>/dev/null | \
      grep "\.${DOMAIN}\$" | sed "s/\.${DOMAIN}\$//"

    # Standard environment prefixes
    for prefix in dev staging stage test qa uat sandbox beta alpha preview demo old legacy backup internal intranet; do
      echo "$prefix"
      echo "${prefix}-api"
      echo "api-${prefix}"
      echo "${prefix}.api"
    done

    # Service names
    for svc in jenkins grafana kibana jira confluence gitlab vault consul prometheus admin portal dashboard manage control panel; do
      echo "$svc"
    done
  } | sort -u > "${vhost_dir}/vhost_candidates.txt"

  local candidate_count
  candidate_count=$(count_lines "${vhost_dir}/vhost_candidates.txt")
  info "Testing ${candidate_count} virtual host candidates against ${primary_ip}..."

  # Get baseline response size for filtering
  local baseline_size
  baseline_size=$(curl -sk -o /dev/null -w "%{size_download}" \
    -H "Host: nonexistent-vhost-xyz.${DOMAIN}" \
    "https://${primary_ip}/" 2>/dev/null || echo "0")

  verbose "Baseline response size: ${baseline_size} bytes"

  ffuf -w "${vhost_dir}/vhost_candidates.txt" \
    -u "https://${primary_ip}/" \
    -H "Host: FUZZ.${DOMAIN}" \
    -H "User-Agent: Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36" \
    -fs "$baseline_size" \
    -mc "200,201,301,302,401,403" \
    -t "$THREADS" \
    -o "${vhost_dir}/vhost_results.json" \
    -of json \
    -silent \
    2>/dev/null || true

  if [[ -s "${vhost_dir}/vhost_results.json" ]]; then
    local vhost_count
    vhost_count=$(jq '.results | length' "${vhost_dir}/vhost_results.json" 2>/dev/null || echo 0)
    [[ $vhost_count -gt 0 ]] && \
      finding "VHOST: ${vhost_count} virtual hosts discovered on ${primary_ip} — potentially hidden apps"
  fi

  success "Virtual host module complete"
}

# ─────────────────────────────────────────────────────────────────────────────
# MODULE 10: PARAMETER DISCOVERY
# Most hunters never enumerate hidden parameters
# ─────────────────────────────────────────────────────────────────────────────
module_params() {
  section "MODULE 10: Parameter Discovery"
  local param_dir="${OUTPUT_DIR}/params"

  # Merge parameter names from all sources
  {
    cat "${OUTPUT_DIR}/wayback/unique_params.txt" 2>/dev/null
    # Common security-sensitive params
    cat << 'PARAMS'
id
user
username
email
token
key
api_key
secret
password
redirect
url
next
return
callback
file
path
page
action
type
format
debug
test
admin
role
access
auth
session
csrf
nonce
PARAMS
  } | sort -u > "${param_dir}/param_wordlist.txt"

  local param_count
  param_count=$(count_lines "${param_dir}/param_wordlist.txt")
  info "Built parameter wordlist with ${param_count} entries"

  if require_tool arjun; then
    info "Running arjun parameter discovery on main domain..."
    arjun -u "https://${DOMAIN}/" \
      -w "${param_dir}/param_wordlist.txt" \
      -oJ "${param_dir}/arjun_results.json" \
      --stable \
      2>/dev/null || true

    [[ -s "${param_dir}/arjun_results.json" ]] && \
      finding "PARAMS: arjun found hidden parameters on https://${DOMAIN}/ — check results"
  else
    info "arjun not found — parameter wordlist saved for manual use"
    info "Install: pip install arjun --break-system-packages"
  fi

  success "Parameter module complete"
}

# ─────────────────────────────────────────────────────────────────────────────
# MODULE 11: JAVASCRIPT DEEP ANALYSIS
# Your OMEGA pipeline integration point
# ─────────────────────────────────────────────────────────────────────────────
module_js() {
  section "MODULE 11: JavaScript Analysis & OMEGA Integration"
  local js_dir="${OUTPUT_DIR}/js"

  # Collect all live hosts for JS analysis
  # Always seed with apex domain — httpx results are additive
  echo "https://${DOMAIN}" > "${js_dir}/live_hosts.txt"

  # From CT subdomains (resolve and check live)
  if [[ -s "${OUTPUT_DIR}/ct/ct_all_domains.txt" ]]; then
    info "Resolving CT subdomains for JS analysis targets..."
    if require_tool httpx; then
      httpx -l "${OUTPUT_DIR}/ct/ct_all_domains.txt" \
        -silent \
        -timeout 10 \
        -threads "$THREADS" \
        2>/dev/null >> "${js_dir}/live_hosts.txt" || true
    fi
  fi

  # Deduplicate and ensure file always exists with at least the apex
  sort -u "${js_dir}/live_hosts.txt" -o "${js_dir}/live_hosts.txt" 2>/dev/null || true
  local live_count
  live_count=$(count_lines "${js_dir}/live_hosts.txt")
  info "JS analysis targets: ${live_count} live hosts"

  # Extract JS URLs from each live host
  info "Extracting JavaScript URLs from live hosts..."
  while IFS= read -r host; do
    [[ -z "$host" ]] && continue
    verbose "Extracting JS from: $host"

    # Get main page and extract JS src attributes
    curl -skL --max-time 15 "$host" 2>/dev/null \
      | grep -oP '(?<=src=")[^"]+\.js[^"]*' \
      | while read -r js_path; do
          if [[ "$js_path" =~ ^https?:// ]]; then
            echo "$js_path"
          elif [[ "$js_path" =~ ^/ ]]; then
            echo "${host}${js_path}"
          else
            echo "${host}/${js_path}"
          fi
        done >> "${js_dir}/all_js_urls.txt"
  done < "${js_dir}/live_hosts.txt"

  dedupe_file "${js_dir}/all_js_urls.txt"
  touch "${js_dir}/all_js_urls.txt"  # guarantee file exists even if curl found nothing
  local js_url_count
  js_url_count=$(count_lines "${js_dir}/all_js_urls.txt")
  info "Found ${js_url_count} JavaScript file URLs"

  # Download JS files for analysis
  mkdir -p "${js_dir}/bundles"
  info "Downloading JS bundles (max 50 files)..."
  if [[ -s "${js_dir}/all_js_urls.txt" ]]; then
    head -50 "${js_dir}/all_js_urls.txt" | while IFS= read -r js_url; do
      local filename
      filename=$(basename "$js_url" | cut -c1-60 | tr '?' '_' | tr '&' '_')
      [[ -z "$filename" ]] && continue
      curl -skL --max-time 20 "$js_url" 2>/dev/null \
        > "${js_dir}/bundles/${filename}" || true
    done
  else
    warn "No JS URLs collected — bundles dir will be empty"
  fi

  # Basic endpoint extraction (your OMEGA does this better — this is the quick pass)
  info "Quick endpoint extraction from JS bundles..."
  grep -rhoP '(?:"|'"'"')(/(?:api|v[0-9]+|rest|graphql|admin|internal|auth|user|account)[^"'"'"'<>\s]{0,100})(?:"|'"'"')' \
    "${js_dir}/bundles/" 2>/dev/null \
    | tr -d '"'"'" \
    | sort -u > "${js_dir}/extracted_endpoints.txt" || true

  local endpoint_count
  endpoint_count=$(count_lines "${js_dir}/extracted_endpoints.txt")
  [[ $endpoint_count -gt 0 ]] && \
    finding "JS: ${endpoint_count} API endpoint paths extracted from JavaScript bundles"

  # Look for hardcoded secrets (quick regex pass)
  info "Scanning for hardcoded secrets in JS bundles..."
  grep -rnoiP '(?:api[_-]?key|apikey|secret[_-]?key|access[_-]?token|auth[_-]?token|bearer|password|passwd|private[_-]?key)\s*[:=]\s*["\047][a-zA-Z0-9+/=_\-]{16,}["\047]' \
    "${js_dir}/bundles/" 2>/dev/null \
    | grep -v "example\|placeholder\|your_\|INSERT\|REPLACE\|xxxxxxx" \
    > "${js_dir}/potential_secrets.txt" || true

  local secret_count
  secret_count=$(count_lines "${js_dir}/potential_secrets.txt")
  [[ $secret_count -gt 0 ]] && \
    finding "JS: ${secret_count} potential hardcoded secrets found — MANUAL REVIEW REQUIRED"

  # GraphQL detection
  grep -rl "graphql\|__schema\|introspection" "${js_dir}/bundles/" 2>/dev/null \
    | head -5 > "${js_dir}/graphql_likely.txt" || true
  [[ -s "${js_dir}/graphql_likely.txt" ]] && \
    finding "JS: GraphQL references detected — try /graphql?query={__schema{types{name}}} for introspection"

  # OMEGA integration point
  echo ""
  info "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
  info "OMEGA INTEGRATION: Run JS Decoder OMEGA against:"
  info "  Input dir:  ${js_dir}/bundles/"
  info "  URL list:   ${js_dir}/all_js_urls.txt"
  info "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

  # If OMEGA is in PATH or known location, invoke it
  for omega_path in \
    "${HOME}/omega-pipeline/omega_scan.py" \
    "${HOME}/bb-omega-suite/omega_pipeline/omega_scan.py" \
    "${HOME}/js-decoder-omega/omega.py"; do
    if [[ -f "$omega_path" ]]; then
      info "Found OMEGA at: $omega_path"
      info "Queuing OMEGA analysis..."
      echo "python3 ${omega_path} --input-dir ${js_dir}/bundles/ --output ${js_dir}/omega_report/" \
        > "${js_dir}/omega_run_command.sh"
      chmod +x "${js_dir}/omega_run_command.sh"
      finding "JS OMEGA: Run ${js_dir}/omega_run_command.sh to trigger full OMEGA analysis"
      break
    fi
  done

  success "JS module complete — bundles at ${js_dir}/bundles/, endpoints at ${js_dir}/extracted_endpoints.txt"
}

# ─────────────────────────────────────────────────────────────────────────────
# MODULE 12: CORRELATION & CHAIN ANALYSIS
# The most skipped thing of all — connecting findings across layers
# ─────────────────────────────────────────────────────────────────────────────
module_correlation() {
  section "MODULE 12: Cross-Layer Correlation Analysis"
  local corr_dir="${OUTPUT_DIR}/correlation"

  info "Correlating findings across all modules..."

  # Build master subdomain list from all sources
  {
    cat "${OUTPUT_DIR}/ct/ct_all_domains.txt" 2>/dev/null
    cat "${OUTPUT_DIR}/dns/rdns_subdomains.txt" 2>/dev/null
    cat "${OUTPUT_DIR}/wayback/wayback_subdomains.txt" 2>/dev/null
  } | grep -i "${DOMAIN}" | sort -u > "${corr_dir}/master_subdomains.txt"

  local total_subs
  total_subs=$(count_lines "${corr_dir}/master_subdomains.txt")
  info "Master subdomain list: ${total_subs} unique entries"

  # Identify acquisition candidates (domains in CT logs that don't match primary domain)
  if [[ -s "${OUTPUT_DIR}/ct/ct_all_domains.txt" ]]; then
    grep -v "\.${DOMAIN}\$\|^${DOMAIN}\$" \
      "${OUTPUT_DIR}/ct/ct_all_domains.txt" 2>/dev/null \
      > "${corr_dir}/acquisition_candidates.txt" || true
    local acq_count
    acq_count=$(count_lines "${corr_dir}/acquisition_candidates.txt")
    [[ $acq_count -gt 0 ]] && \
      finding "CORRELATION: ${acq_count} external domains in CT logs — possible acquisitions/subsidiaries"
  fi

  # Subdomain takeover candidates (CNAME chains to external services)
  info "Checking CNAME chains for takeover candidates..."
  local takeover_services="github.io|amazonaws.com|cloudfront.net|azurewebsites.net|s3.amazonaws.com|herokuapp.com|ghost.io|pages.io|helpscoutdocs.com|freshdesk.com|statuspage.io|cargocollective.com|tumblr.com|surge.sh|bitbucket.io|strikingly.com|uberflip.com|desk.com|tictail.com|campaignmonitor.com|cname.hubspot.com|zendesk.com|uservoice.com"

  while IFS= read -r subdomain; do
    local cname_chain
    cname_chain=$(dig +short CNAME "$subdomain" 2>/dev/null | tail -1)
    if [[ -n "$cname_chain" ]]; then
      if echo "$cname_chain" | grep -qiP "($takeover_services)"; then
        # Check if the target service is actually claimed
        local http_code
        http_code=$(curl -sk -o /dev/null -w "%{http_code}" \
          --max-time 10 "https://${subdomain}" 2>/dev/null || echo "000")
        if echo "$http_code" | grep -qE "^(404|410)"; then
          finding "TAKEOVER CANDIDATE: ${subdomain} → ${cname_chain} (HTTP ${http_code})"
          echo "${subdomain} CNAME ${cname_chain} HTTP:${http_code}" \
            >> "${corr_dir}/takeover_candidates.txt"
        fi
      fi
    fi
  done < "${corr_dir}/master_subdomains.txt" 2>/dev/null

  local takeover_count
  takeover_count=$(count_lines "${corr_dir}/takeover_candidates.txt" 2>/dev/null || echo 0)
  [[ $takeover_count -gt 0 ]] && \
    finding "CORRELATION: ${takeover_count} subdomain takeover candidates identified"

  # Chain analysis: correlate JS endpoints with discovered subdomains
  if [[ -s "${OUTPUT_DIR}/js/extracted_endpoints.txt" && \
        -s "${corr_dir}/master_subdomains.txt" ]]; then
    info "Cross-referencing JS endpoints with discovered infrastructure..."
    # Look for internal hostnames referenced in JS that match discovered subdomains
    grep -f "${corr_dir}/master_subdomains.txt" \
      "${OUTPUT_DIR}/js/extracted_endpoints.txt" 2>/dev/null \
      > "${corr_dir}/js_infra_correlation.txt" || true
    local corr_count
    corr_count=$(count_lines "${corr_dir}/js_infra_correlation.txt")
    [[ $corr_count -gt 0 ]] && \
      finding "CORRELATION: ${corr_count} JS endpoints reference discovered infrastructure"
  fi

  success "Correlation module complete"
}

# ─────────────────────────────────────────────────────────────────────────────
# FINAL REPORT GENERATION
# ─────────────────────────────────────────────────────────────────────────────
generate_report() {
  section "Generating Final Report"
  local report_file="${OUTPUT_DIR}/reports/RECON_REPORT_${DOMAIN}_${DATE}.md"
  local end_time
  end_time=$(date +%s)
  local duration=$(( end_time - START_TIME ))
  local duration_min=$(( duration / 60 ))
  local duration_sec=$(( duration % 60 ))

  cat > "$report_file" << REPORT_EOF
# Deep Recon Report: ${DOMAIN}
**Generated:** $(date '+%Y-%m-%d %H:%M:%S')
**Duration:** ${duration_min}m ${duration_sec}s
**Modules:** ${MODULES}

---

## Executive Summary

$(cat "${OUTPUT_DIR}/findings_summary.txt" 2>/dev/null || echo "No findings recorded.")

---

## Module Results

### ASN & Infrastructure
- CIDRs discovered: $(count_lines "${OUTPUT_DIR}/asn/ipv4_cidrs.txt" 2>/dev/null || echo 0)
- ASN: $(cat "${OUTPUT_DIR}/asn/asn_number.txt" 2>/dev/null || echo "Not found")

### Certificate Transparency
- Total domains in CT logs: $(count_lines "${OUTPUT_DIR}/ct/ct_all_domains.txt" 2>/dev/null || echo 0)
- Naming analysis: see ${OUTPUT_DIR}/ct/ct_analysis.txt

### Historical Data (Wayback)
- Historical URLs collected: $(count_lines "${OUTPUT_DIR}/wayback/wayback_raw.txt" 2>/dev/null || echo 0)
- Unique parameters extracted: $(count_lines "${OUTPUT_DIR}/wayback/unique_params.txt" 2>/dev/null || echo 0)
- Sensitive file patterns: $(count_lines "${OUTPUT_DIR}/wayback/sensitive_files.txt" 2>/dev/null || echo 0)
- Old API versions found: $(count_lines "${OUTPUT_DIR}/wayback/api_versions.txt" 2>/dev/null || echo 0)

### Cloud Assets
- S3 buckets (exist/public): $(count_lines "${OUTPUT_DIR}/cloud/s3_exists.txt" 2>/dev/null || echo 0) exist
- GCP buckets: $(count_lines "${OUTPUT_DIR}/cloud/gcp_exists.txt" 2>/dev/null || echo 0) exist

### Email Security
$(cat "${OUTPUT_DIR}/email/email_security.txt" 2>/dev/null || echo "Not run")

### JavaScript Analysis
- JS URLs discovered: $(count_lines "${OUTPUT_DIR}/js/all_js_urls.txt" 2>/dev/null || echo 0)
- Endpoints extracted: $(count_lines "${OUTPUT_DIR}/js/extracted_endpoints.txt" 2>/dev/null || echo 0)
- Potential secrets: $(count_lines "${OUTPUT_DIR}/js/potential_secrets.txt" 2>/dev/null || echo 0)

### Port Scanning
See: ${OUTPUT_DIR}/ports/

### Correlation
- Master subdomain list: $(count_lines "${OUTPUT_DIR}/correlation/master_subdomains.txt" 2>/dev/null || echo 0)
- Takeover candidates: $(count_lines "${OUTPUT_DIR}/correlation/takeover_candidates.txt" 2>/dev/null || echo 0)

---

## Next Steps

1. **Run OMEGA** on JS bundles: \`${OUTPUT_DIR}/js/omega_run_command.sh\`
2. **Verify takeover candidates** in: \`${OUTPUT_DIR}/correlation/takeover_candidates.txt\`
3. **Check sensitive files** from Wayback: \`${OUTPUT_DIR}/wayback/sensitive_files.txt\`
4. **Review potential secrets** in JS: \`${OUTPUT_DIR}/js/potential_secrets.txt\`
5. **Manually probe** interesting services from CT analysis: \`${OUTPUT_DIR}/ct/ct_analysis.txt\`
6. **Run arjun** with: \`${OUTPUT_DIR}/params/param_wordlist.txt\` ($(count_lines "${OUTPUT_DIR}/params/param_wordlist.txt" 2>/dev/null || echo 0) params)

---

## Output Directory Structure
\`\`\`
${OUTPUT_DIR}/
├── asn/           — ASN, CIDR blocks, IP list
├── dns/           — Reverse DNS results
├── ct/            — Certificate transparency mining
├── wayback/       — Historical URL intelligence
├── cloud/         — S3/GCS/Azure bucket enumeration
├── email/         — SPF/DMARC/DKIM analysis
├── ports/         — Non-standard port scan results
├── vhost/         — Virtual host discovery
├── js/            — JavaScript analysis + OMEGA input
├── params/        — Parameter wordlist
├── correlation/   — Cross-layer correlation
└── reports/       — This report + favicon hash
\`\`\`
REPORT_EOF

  success "Report written to: $report_file"
  echo ""
  echo -e "${BOLD}${GREEN}════════════════════════════════════════${NC}"
  echo -e "${BOLD}${GREEN}  RECON COMPLETE${NC}"
  echo -e "${BOLD}${GREEN}  Target:   ${DOMAIN}${NC}"
  echo -e "${BOLD}${GREEN}  Duration: ${duration_min}m ${duration_sec}s${NC}"
  echo -e "${BOLD}${GREEN}  Output:   ${OUTPUT_DIR}${NC}"
  echo -e "${BOLD}${GREEN}  Report:   ${report_file}${NC}"
  echo -e "${BOLD}${GREEN}════════════════════════════════════════${NC}"
  echo ""
  echo -e "${BOLD}Key Findings:${NC}"
  cat "${OUTPUT_DIR}/findings_summary.txt" 2>/dev/null | head -20 || echo "  (none)"
}

# ─────────────────────────────────────────────────────────────────────────────
# MODULE 13: CONTINUOUS ASSET MONITOR
# Merged from monitor.sh — detects new subdomains/certs/ports between runs
# Usage: deep_recon.sh -d target.com -m monitor
#        LOOP=true deep_recon.sh -d target.com -m monitor   (infinite loop)
# ─────────────────────────────────────────────────────────────────────────────
module_monitor() {
  section "MODULE 13: Continuous Asset Monitor"
  local mon_dir="${HOME}/bounty/monitor/${DOMAIN}"
  local state_dir="${mon_dir}/state"
  local alert_dir="${mon_dir}/alerts"
  mkdir -p "$state_dir" "$alert_dir"

  local interval="${MONITOR_INTERVAL:-21600}"  # Default 6h

  monitor_alert() {
    local type="$1" content="$2"
    local ts; ts=$(date '+%Y%m%d_%H%M%S')
    echo "$content" > "${alert_dir}/${ts}_${type}.txt"
    finding "MONITOR ALERT [${type}]: $(echo "$content" | wc -l) new items"
    echo "$content"
    # Termux push notification (requires termux-api pkg)
    command -v termux-notification &>/dev/null && \
      termux-notification \
        --title "DeepRecon: ${DOMAIN}" \
        --content "${type}: $(echo "$content" | wc -l) new" \
        --priority high 2>/dev/null || true
  }

  monitor_cycle() {
    local ts; ts=$(date '+%Y-%m-%d %H:%M:%S')
    info "Monitor cycle: $ts"

    # ── New subdomains ──────────────────────────────────────────────
    local curr="${state_dir}/current_subs.txt"
    local prev="${state_dir}/previous_subs.txt"
    if require_tool subfinder; then
      subfinder -d "$DOMAIN" -all -silent 2>/dev/null | sort -u > "$curr"
      if [[ -f "$prev" ]]; then
        local new_subs; new_subs=$(comm -23 "$curr" "$prev")
        if [[ -n "$new_subs" ]]; then
          monitor_alert "NEW_SUBDOMAINS" "$new_subs"
          # Auto-probe new subdomains and feed into VanguardScanner if available
          echo "$new_subs" | httpx -silent -status-code -title -threads 5 \
            >> "${alert_dir}/new_subs_probed.txt" 2>/dev/null || true
          # Feed to VanguardScanner if present
          for vanguard_path in \
            "${HOME}/vanguard/vanguard.py" \
            "${HOME}/VanguardScanner/vanguard.py"; do
            if [[ -f "$vanguard_path" ]]; then
              echo "$new_subs" | while read -r sub; do
                echo "https://${sub}" >> "${alert_dir}/vanguard_queue.txt"
              done
              info "New subdomains queued for VanguardScanner: ${alert_dir}/vanguard_queue.txt"
              break
            fi
          done
        else
          info "Subdomains: no change ($(wc -l < "$curr") total)"
        fi
      fi
      cp "$curr" "$prev"
    fi

    # ── New open ports on apex IP ───────────────────────────────────
    local apex_ip; apex_ip=$(dig +short A "$DOMAIN" 2>/dev/null | head -1 || true)
    if [[ -n "$apex_ip" ]] && require_tool naabu; then
      local curr_ports="${state_dir}/current_ports.txt"
      local prev_ports="${state_dir}/previous_ports.txt"
      naabu -host "$apex_ip" \
        -p "80,443,2375,3000,5601,6379,8080,8443,9090,9200,27017" \
        -silent 2>/dev/null > "$curr_ports"
      if [[ -f "$prev_ports" ]]; then
        local new_ports; new_ports=$(comm -23 <(sort "$curr_ports") <(sort "$prev_ports"))
        [[ -n "$new_ports" ]] && monitor_alert "NEW_OPEN_PORTS" "$new_ports"
      fi
      cp "$curr_ports" "$prev_ports"
    fi

    # ── New CT certificates ─────────────────────────────────────────
    local curr_certs="${state_dir}/current_certs.txt"
    local prev_certs="${state_dir}/previous_certs.txt"
    curl -s --max-time 20 "https://crt.sh/?q=%.${DOMAIN}&output=json" \
      | jq -r '.[].name_value // empty' 2>/dev/null \
      | sed 's/\*\.//g' | sort -u > "$curr_certs"
    if [[ -f "$prev_certs" ]]; then
      local new_certs; new_certs=$(comm -23 "$curr_certs" "$prev_certs")
      [[ -n "$new_certs" ]] && monitor_alert "NEW_CERTIFICATES" "$new_certs"
    fi
    cp "$curr_certs" "$prev_certs"

    info "Cycle complete. Alerts: ${alert_dir}/"
  }

  # Setup cron if requested
  if [[ "${MONITOR_CRON:-false}" == "true" ]]; then
    local script_path; script_path=$(realpath "$0")
    local cron_line="0 */6 * * * DOMAIN=${DOMAIN} ${script_path} -d ${DOMAIN} -m monitor >> ${mon_dir}/cron.log 2>&1"
    (crontab -l 2>/dev/null | grep -v "DOMAIN=${DOMAIN}"; echo "$cron_line") | crontab - 2>/dev/null && \
      success "Cron job installed (every 6h)" || \
      warn "crontab not available. Run manually: LOOP=true deep_recon.sh -d ${DOMAIN} -m monitor"
    return
  fi

  # Run cycle(s)
  if [[ "${LOOP:-false}" == "true" ]]; then
    info "Monitor loop started (interval: $((interval/3600))h). Ctrl+C to stop."
    while true; do
      monitor_cycle
      sleep "$interval"
    done
  else
    monitor_cycle
  fi
}

# ─────────────────────────────────────────────────────────────────────────────
# TOOLCHAIN INTEGRATION HOOKS
# Connects deep_recon output to VanguardScanner, nuclei-go, OMEGA
# ─────────────────────────────────────────────────────────────────────────────
run_integrations() {
  [[ "${RUN_INTEGRATIONS:-false}" != "true" ]] && return
  section "Toolchain Integration"

  local live_hosts="${OUTPUT_DIR}/js/live_hosts.txt"
  local js_files="${OUTPUT_DIR}/js/all_js_urls.txt"
  local endpoints="${OUTPUT_DIR}/js/extracted_endpoints.txt"

  # ── VanguardScanner v11 ─────────────────────────────────────────
  for vanguard in \
    "${HOME}/vanguard/vanguard.py" \
    "${HOME}/VanguardScanner/vanguard.py" \
    "${HOME}/tools/vanguard.py"; do
    if [[ -f "$vanguard" && -s "$live_hosts" ]]; then
      info "Feeding live hosts into VanguardScanner..."
      grep -oP 'https?://[^\s]+' "$live_hosts" \
        > "${OUTPUT_DIR}/reports/vanguard_targets.txt" 2>/dev/null || true
      info "VanguardScanner input: ${OUTPUT_DIR}/reports/vanguard_targets.txt"
      info "Run: python3 ${vanguard} --targets ${OUTPUT_DIR}/reports/vanguard_targets.txt --mode full"
      echo "python3 ${vanguard} --targets ${OUTPUT_DIR}/reports/vanguard_targets.txt --mode full" \
        > "${OUTPUT_DIR}/reports/run_vanguard.sh"
      chmod +x "${OUTPUT_DIR}/reports/run_vanguard.sh"
      break
    fi
  done

  # ── nuclei-go ───────────────────────────────────────────────────
  for nuclei_go in \
    "${HOME}/nuclei-go/nuclei-go" \
    "${HOME}/tools/nuclei-go"; do
    if [[ -f "$nuclei_go" && -s "$live_hosts" ]]; then
      info "Preparing nuclei-go command..."
      cat > "${OUTPUT_DIR}/reports/run_nuclei_go.sh" << EOF
#!/data/data/com.termux/files/usr/bin/bash
${nuclei_go} \\
  -l ${live_hosts} \\
  -t ~/nuclei-templates/ \\
  -severity medium,high,critical \\
  -o ${OUTPUT_DIR}/reports/nuclei_go_results.txt
EOF
      chmod +x "${OUTPUT_DIR}/reports/run_nuclei_go.sh"
      info "nuclei-go command: ${OUTPUT_DIR}/reports/run_nuclei_go.sh"
      break
    fi
  done

  # ── JS Decoder OMEGA / omega_lite ──────────────────────────────
  for omega in \
    "${HOME}/omega-pipeline/omega_scan.py" \
    "${HOME}/bb-omega-suite/omega_pipeline/omega_scan.py" \
    "${HOME}/omega_pipeline/omega_lite.py" \
    "${HOME}/js-decoder-omega/omega.py"; do
    if [[ -f "$omega" && -s "$js_files" ]]; then
      cat > "${OUTPUT_DIR}/js/omega_run_command.sh" << EOF
#!/data/data/com.termux/files/usr/bin/bash
python3 ${omega} \\
  --input ${OUTPUT_DIR}/js/bundles/ \\
  --output ${OUTPUT_DIR}/js/omega_report/
EOF
      chmod +x "${OUTPUT_DIR}/js/omega_run_command.sh"
      finding "OMEGA ready: ${OUTPUT_DIR}/js/omega_run_command.sh"
      break
    fi
  done

  success "Integration scripts written to ${OUTPUT_DIR}/reports/"
}

# ─────────────────────────────────────────────────────────────────────────────
# MAIN EXECUTION
# ─────────────────────────────────────────────────────────────────────────────
main() {
  banner
  check_core_deps

  log "Starting deep_recon.sh for target: $DOMAIN"
  log "Modules: $MODULES"
  log "Output:  $OUTPUT_DIR"

  # Run enabled modules
  module_enabled "asn"         && module_asn
  module_enabled "rdns"        && module_rdns
  module_enabled "ct"          && module_ct
  module_enabled "wayback"     && module_wayback
  module_enabled "cloud"       && module_cloud
  module_enabled "email"       && module_email
  module_enabled "favicon"     && module_favicon
  module_enabled "ports"       && module_ports
  module_enabled "vhost"       && module_vhost
  module_enabled "params"      && module_params
  module_enabled "js"          && module_js
  module_enabled "correlation" && module_correlation
  module_enabled "monitor"     && module_monitor

  run_integrations
  generate_report
}

main "$@"
