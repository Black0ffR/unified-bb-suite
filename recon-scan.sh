#!/usr/bin/env bash
# ============================================================================
# recon-scan.sh v2.1 — Comprehensive Pre-Scan Fingerprinting Tool
# For nuclei-go bug bounty workflow on Termux/Android
# Usage:
#   recon <url>              # Fingerprint only
#   recon <url> --scan       # Fingerprint + auto nuclei scan
#   recon <url> --output f   # Save report to file
# ============================================================================

set -uo pipefail

# ─── Config ───────────────────────────────────────────────────────────────────
TMPDIR="${TMPDIR:-$PREFIX/tmp}"
NUCLEI="$HOME/tools/nuclei-go/nuclei-go"
TEMPLATES="$HOME/tools/nuclei-go/templates/http"
USER_AGENT="Mozilla/5.0 (Linux; Android 14) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Mobile Safari/537.36"

# ─── Colors ───────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GRN='\033[0;32m'; YEL='\033[1;33m'
BLU='\033[0;34m'; MAG='\033[0;35m'; CYN='\033[0;36m'
WHT='\033[1;37m'; DIM='\033[2m'; RST='\033[0m'

info()  { echo -e "${BLU}[*]${RST} $1"; }
ok()    { echo -e "${GRN}[+]${RST} $1"; }
warn()  { echo -e "${YEL}[!]${RST} $1"; }
fail()  { echo -e "${RED}[-]${RST} $1"; }
sep()   { echo -e "${DIM}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${RST}"; }
header(){ echo -e "\n${MAG}${WHT} $1 ${RST}"; sep; }

# ─── Args ─────────────────────────────────────────────────────────────────────
TARGET=""
DO_SCAN=false
OUTFILE=""
REPORT=""

if [[ $# -lt 1 ]]; then
  echo "Usage: recon <url> [--scan] [--output file]"
  exit 1
fi

TARGET="$1"
shift
while [[ $# -gt 0 ]]; do
  case "$1" in
    --scan)  DO_SCAN=true ;;
    -o|--output) shift; OUTFILE="$1" ;;
  esac; shift
done

# Normalize URL
TARGET="${TARGET#*://}"
TARGET="${TARGET%/}"
BASE_URL="https://$TARGET"
HOST="${TARGET%%/*}"
DOMAIN=$(echo "$HOST" | rev | cut -d. -f1,2 | rev)

info "Target: $BASE_URL"
info "Domain: $DOMAIN"

# ─── Temp files ───────────────────────────────────────────────────────────────
TMP=$(mktemp "$TMPDIR/recon-XXXXXX")
HEADER_TMP=$(mktemp "$TMPDIR/recon-hdr-XXXXXX")
BODY_TMP=$(mktemp "$TMPDIR/recon-body-XXXXXX")
trap 'rm -f "$TMP" "$HEADER_TMP" "$BODY_TMP"' EXIT

# ─── Helper: HTTP request ────────────────────────────────────────────────────
http_get() {
  local url="$1"
  local extra_headers="${2:-}"
  curl -sk -m 15 -A "$USER_AGENT" -D "$HEADER_TMP" -o "$BODY_TMP" \
    ${extra_headers:+-H "$extra_headers"} "$url" 2>/dev/null
}

# ─── Helper: extract from body ───────────────────────────────────────────────
grep_body() { rg -o "$1" "$BODY_TMP" 2>/dev/null; }
grep_headers() { rg -i "$1" "$HEADER_TMP" 2>/dev/null; }

# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 1: DNS & NETWORK
# ═══════════════════════════════════════════════════════════════════════════════
header "PHASE 1: DNS & NETWORK INTELLIGENCE"
REPORT+="━━━ DNS & NETWORK ━━━\n"

info "Resolving DNS for $HOST..."
DNS_IP=$(dig +short "$HOST" A 2>/dev/null | head -1)
if [[ -n "$DNS_IP" ]]; then
  ok "IPv4: $DNS_IP"
  REPORT+="IPv4: $DNS_IP\n"
else
  warn "No A record found"
fi

DNS_AAAA=$(dig +short "$HOST" AAAA 2>/dev/null | head -1)
if [[ -n "$DNS_AAAA" ]]; then
  ok "IPv6: $DNS_AAAA"
  REPORT+="IPv6: $DNS_AAAA\n"
fi

MX=$(dig +short "$DOMAIN" MX 2>/dev/null | head -3)
if [[ -n "$MX" ]]; then
  ok "MX Records:"
  echo "$MX" | while read -r line; do echo "    $line"; done
  REPORT+="MX: $MX\n"
fi

TXT=$(dig +short "$DOMAIN" TXT 2>/dev/null | head -5)
if [[ -n "$TXT" ]]; then
  ok "TXT Records:"
  echo "$TXT" | while read -r line; do echo "    $line"; done
  REPORT+="TXT: $TXT\n"
  if echo "$TXT" | grep -qi "v=spf1"; then ok "  → SPF detected"; fi
  if echo "$TXT" | grep -qi "google-site-verification"; then ok "  → Google Search Console verified"; fi
fi

NS=$(dig +short "$DOMAIN" NS 2>/dev/null | head -4)
if [[ -n "$NS" ]]; then
  ok "Nameservers: $(echo $NS | tr '\n' ' ')"
  REPORT+="NS: $(echo $NS | tr '\n' ' ')\n"
fi

CNAME=$(dig +short "$HOST" CNAME 2>/dev/null | head -1)
if [[ -n "$CNAME" ]]; then
  ok "CNAME: $CNAME"
  REPORT+="CNAME: $CNAME\n"
  CNAME_LC=$(echo "$CNAME" | tr '[:upper:]' '[:lower:]')
  case "$CNAME_LC" in
    *.cloudfront.net*)   ok "  → AWS CloudFront CDN" ;;
    *.cloudwaysapps.com*) ok "  → Cloudways hosting" ;;
    *.herokuapp.com*)    ok "  → Heroku hosting" ;;
    *.github.io*)        ok "  → GitHub Pages" ;;
    *.netlify.com*)      ok "  → Netlify hosting" ;;
    *.pantheon.io*)      ok "  → Pantheon hosting" ;;
    *.wpengine.com*)     ok "  → WP Engine hosting" ;;
    *.kinsta.com*)       ok "  → Kinsta hosting" ;;
    *.fly.dev*)          ok "  → Fly.io hosting" ;;
    *.onrender.com*)     ok "  → Render hosting" ;;
    *.azurewebsites.net*) ok "  → Azure App Service" ;;
    *.azureedge.net*)    ok "  → Azure CDN" ;;
    *.s3-website*.amazonaws.com*) ok "  → AWS S3 Static Website" ;;
  esac
fi

info "WHOIS lookup for $DOMAIN..."
WHOIS=$(whois "$DOMAIN" 2>/dev/null)
if [[ -n "$WHOIS" ]]; then
  REGISTRAR=$(echo "$WHOIS" | rg -i "registrar" 2>/dev/null | head -1 | sed 's/.*:[[:space:]]*//')
  # Try multiple WHOIS date formats
  CREATED=$(echo "$WHOIS" | rg -i "creation.date|created.on|registered.on|Creation Date" 2>/dev/null | head -1 | sed 's/.*:[[:space:]]*//')
  EXPIRES=$(echo "$WHOIS" | rg -i "expiry|expires.on|registry.expiry|Expiry Date" 2>/dev/null | head -1 | sed 's/.*:[[:space:]]*//')
  [[ -n "$REGISTRAR" ]] && ok "Registrar: $REGISTRAR"
  [[ -n "$CREATED" ]]   && ok "Created: $CREATED"
  [[ -n "$EXPIRES" ]]   && ok "Expires: $EXPIRES"
  REPORT+="Registrar: ${REGISTRAR:-N/A}\n"
  REPORT+="Created: ${CREATED:-N/A}\n"
  REPORT+="Expires: ${EXPIRES:-N/A}\n"
fi

if [[ -n "$DNS_IP" ]]; then
  RDNS=$(dig +short -x "$DNS_IP" 2>/dev/null | head -1)
  if [[ -n "$RDNS" ]]; then
    ok "Reverse DNS: $RDNS"
    REPORT+="RDNS: $RDNS\n"
  fi
fi

# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 2: HTTP HEADERS & SECURITY
# ═══════════════════════════════════════════════════════════════════════════════
header "PHASE 2: HTTP HEADERS & SECURITY"
REPORT+="━━━ HTTP SECURITY ━━━\n"

info "Fetching headers from $BASE_URL..."
http_get "$BASE_URL"
HTTP_CODE=$(head -1 "$HEADER_TMP" 2>/dev/null | rg -o '\d{3}' | head -1)
[[ -z "$HTTP_CODE" ]] && HTTP_CODE="000"
ok "Status: $HTTP_CODE"
REPORT+="HTTP Status: $HTTP_CODE\n"

# Record baseline body size for SPA/CDN detection
BASELINE_SIZE=$(wc -c < "$BODY_TMP" 2>/dev/null)
[[ -z "$BASELINE_SIZE" ]] && BASELINE_SIZE=0

SERVER=$(grep_headers '^server:' | head -1 | sed 's/^server:[[:space:]]*//' | tr -d '\r')
[[ -n "$SERVER" ]] && { ok "Server: $SERVER"; REPORT+="Server: $SERVER\n"; }

# Detect hosting / CDN / WAF — use associative array to deduplicate
declare -A SEEN_SERVICES
DETECTED_SERVICES=()

add_service() {
  if [[ -z "${SEEN_SERVICES[$1]:-}" ]]; then
    SEEN_SERVICES["$1"]=1
    DETECTED_SERVICES+=("$1")
  fi
}

check_header() {
  local pattern="$1" label="$2"
  if grep_headers '' | grep -qi "$pattern"; then
    if [[ -z "${SEEN_SERVICES[$label]:-}" ]]; then
      ok "$label detected"
    fi
    REPORT+="$label detected\n"
    add_service "$label"
  fi
}

check_header 'cloudflare'  'Cloudflare'
check_header '^server:.*nginx'  'Nginx'
check_header '^server:.*apache' 'Apache'
check_header '^server:.*openresty' 'OpenResty'
check_header '^server:.*caddy'   'Caddy'
check_header '^server:.*litespeed' 'LiteSpeed'
check_header '^server:.*microsoft-iis' 'IIS'
check_header '^server:.*gws'   'Google Web Server'
check_header '^server:.*Amazon' 'AWS'
check_header 'x-powered-by:.*express'  'Express.js'
check_header 'x-powered-by:.*php'      'PHP'
check_header 'x-powered-by:.*asp'      'ASP.NET'
check_header 'x-powered-by:.*next'     'Next.js'
check_header 'x-powered-by:.*strapi'   'Strapi CMS'
check_header 'x-powered-by:.*remix'    'Remix'
check_header 'x-drupal'                'Drupal'
check_header 'x-hugo'                  'Hugo'
check_header 'x-vercel-id'             'Vercel'
check_header 'x-netlify'               'Netlify'
check_header 'x-amz-cf-id'             'AWS CloudFront'
check_header 'x-served-by:.*cache-'    'Fastly CDN'
check_header 'cf-ray'                  'Cloudflare'
check_header 'x-cdn'                   'CDN'

# WAF detection
DETECTED_WAF=""
for waf in 'cloudflare' 'akamai' 'aws-waf' 'imperva' 'incapsula' 'sucuri' 'fortinet' 'f5' 'barracuda' 'modsecurity' 'wordfence'; do
  if grep_headers '' | grep -qi "$waf"; then
    DETECTED_WAF="$waf"
    ok "WAF detected: $waf"
    REPORT+="WAF: $waf\n"
    break
  fi
done

# Security headers
info "Security headers audit..."
MISSING_SEC=()
for sh in "strict-transport-security" "content-security-policy" "x-content-type-options" "x-frame-options" "x-xss-protection" "referrer-policy" "permissions-policy" "cross-origin-opener-policy" "cross-origin-resource-policy"; do
  if grep_headers "$sh" >/dev/null 2>&1; then
    ok "  ✅ $sh"
  else
    warn "  ❌ Missing: $sh"
    MISSING_SEC+=("$sh")
  fi
done
if [[ ${#MISSING_SEC[@]} -gt 0 ]]; then
  REPORT+="Missing Security Headers: ${MISSING_SEC[*]}\n"
fi

# Cookies
info "Cookie analysis..."
COOKIES=$(grep_headers '^set-cookie:')
if [[ -n "$COOKIES" ]]; then
  echo "$COOKIES" | while IFS= read -r line; do
    CNAME=$(echo "$line" | cut -d= -f1 | tr -d '[:space:]')
    ok "  Cookie: $CNAME"
    FLAGS=""
    echo "$line" | grep -qi "httponly" || FLAGS+="HttpOnly-missing "
    echo "$line" | grep -qi "secure"    || FLAGS+="Secure-missing "
    echo "$line" | grep -qi "samesite"  || FLAGS+="SameSite-missing "
    [[ -n "$FLAGS" ]] && warn "    $FLAGS"
  done
  REPORT+="Cookies set: $(echo "$COOKIES" | wc -l)\n"
else
  info "  No cookies set"
fi

# CORS
CORS=$(grep_headers 'access-control-allow-origin')
if [[ -n "$CORS" ]]; then
  CORS_VAL=$(echo "$CORS" | head -1 | sed 's/.*:[[:space:]]*//' | tr -d '\r')
  ok "CORS: $CORS_VAL"
  if [[ "$CORS_VAL" == '*' ]]; then
    warn "CORS allows all origins — potential security issue"
    REPORT+="CORS: Wildcard (*) — INSECURE\n"
  else
    REPORT+="CORS: $CORS_VAL\n"
  fi
fi

# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 3: HTML & TECHNOLOGY DETECTION
# ═══════════════════════════════════════════════════════════════════════════════
header "PHASE 3: HTML & TECHNOLOGY DETECTION"
REPORT+="━━━ TECHNOLOGY STACK ━━━\n"

DETECTED_TECH=()
DETECTED_FRAMEWORK=""
DETECTED_CMS=""
DETECTED_LANG=""
IS_SPA=false

# ─── CMS Detection ───────────────────────────────────────────────────────────
info "CMS Detection..."

if grep_body 'wp-content|wp-includes|wp-json' >/dev/null 2>&1; then
  ok "WordPress detected"
  DETECTED_CMS="wordpress"
  REPORT+="CMS: WordPress\n"
  THEME=$(grep_body 'wp-content/themes/[^/]+/' | sed 's|.*themes/\([^/]*\)/.*|\1|' | sort -u | head -5)
  [[ -n "$THEME" ]] && { ok "  Theme(s): $(echo $THEME | tr '\n' ' ')"; REPORT+="WP Theme: $THEME\n"; }
  PLUGINS=$(grep_body 'wp-content/plugins/[^/]+/' | sed 's|.*plugins/\([^/]*\)/.*|\1|' | sort -u | head -20)
  if [[ -n "$PLUGINS" ]]; then
    ok "  Plugins ($(echo "$PLUGINS" | wc -l)): $(echo $PLUGINS | tr '\n' ' ')"
    REPORT+="WP Plugins: $PLUGINS\n"
  fi
  WP_VER=$(grep_body 'ver=[0-9]+\.[0-9]+(\.[0-9]+)?' | head -1)
  [[ -n "$WP_VER" ]] && { ok "  Version: $WP_VER"; REPORT+="WP Version: $WP_VER\n"; }
fi

if grep_body 'Drupal|drupal\.js|sites/default/files|sites/all/' >/dev/null 2>&1; then
  ok "Drupal detected"
  DETECTED_CMS="drupal"
  REPORT+="CMS: Drupal\n"
fi

if grep_body '/media/jui/|com_content|Joomla!' >/dev/null 2>&1; then
  ok "Joomla detected"
  DETECTED_CMS="joomla"
  REPORT+="CMS: Joomla\n"
fi

if grep_body 'cdn\.shopify\.com|Shopify\.theme' >/dev/null 2>&1; then
  ok "Shopify detected"
  DETECTED_CMS="shopify"
  REPORT+="CMS: Shopify\n"
fi

if grep_body 'ghost\.org|content="Ghost' >/dev/null 2>&1; then
  ok "Ghost detected"
  DETECTED_CMS="ghost"
  REPORT+="CMS: Ghost\n"
fi

if grep_body 'wix\.com|static\.wixstatic\.com' >/dev/null 2>&1; then
  ok "Wix detected"
  DETECTED_CMS="wix"
  REPORT+="CMS: Wix\n"
fi

if grep_body 'squarespace|sqsp\.net' >/dev/null 2>&1; then
  ok "Squarespace detected"
  DETECTED_CMS="squarespace"
  REPORT+="CMS: Squarespace\n"
fi

# ─── Frontend Framework ─────────────────────────────────────────────────────
info "Frontend Framework Detection..."

if grep_body 'react|React|__REACT|data-reactroot|ReactDOM' >/dev/null 2>&1; then
  ok "React detected"
  DETECTED_FRAMEWORK="react"
  DETECTED_TECH+=("React")
  REPORT+="Framework: React\n"
fi

if grep_body '<div id="root"|<div id="app"|<div id="__next"|<div id="__nuxt"' >/dev/null 2>&1; then
  ok "SPA detected (root mount point)"
  IS_SPA=true
  REPORT+="SPA: Yes\n"
fi

if grep_body '__NEXT_DATA__|_next/static|next-route-announcer' >/dev/null 2>&1; then
  ok "Next.js detected"
  DETECTED_FRAMEWORK="next.js"
  DETECTED_TECH+=("Next.js")
  REPORT+="Framework: Next.js\n"
fi

if grep_body '__NUXT__|_nuxt/' >/dev/null 2>&1; then
  ok "Nuxt.js detected"
  DETECTED_TECH+=("Nuxt.js")
fi

if grep_body 'vue\.js|Vue\.config|v-cloak|data-v-' >/dev/null 2>&1; then
  ok "Vue.js detected"
  DETECTED_TECH+=("Vue.js")
fi

if grep_body 'ng-version|ng-app|\[ngClass\]|ngcontent' >/dev/null 2>&1; then
  ok "Angular detected"
  DETECTED_TECH+=("Angular")
fi

if grep_body 'svelte' >/dev/null 2>&1; then
  ok "Svelte detected"
  DETECTED_TECH+=("Svelte")
fi

if grep_body 'jquery\.js|jQuery\.fn|jquery\.min\.js' >/dev/null 2>&1; then
  DETECTED_TECH+=("jQuery")
fi

if grep_body 'bootstrap\.min\.css|data-bs-' >/dev/null 2>&1; then
  DETECTED_TECH+=("Bootstrap")
fi

if grep_body 'tailwind\.css|tailwindcss' >/dev/null 2>&1; then
  DETECTED_TECH+=("Tailwind CSS")
fi

# ─── Build Tools ────────────────────────────────────────────────────────────
info "Build Tool Detection..."

if grep_body 'vite|@vitejs|vite/modulepreload' >/dev/null 2>&1; then
  ok "Vite detected"
  DETECTED_TECH+=("Vite")
fi

if grep_body 'webpack|__webpack_|webpackJsonp' >/dev/null 2>&1; then
  ok "Webpack detected"
  DETECTED_TECH+=("Webpack")
fi

# ─── Backend Language (from HEADERS only — body detection is unreliable) ─────
info "Backend Language Detection..."

if grep_headers 'x-powered-by' | grep -qi 'php'; then
  ok "PHP confirmed (X-Powered-By)"
  DETECTED_LANG="php"
  DETECTED_TECH+=("PHP")
  REPORT+="Backend: PHP\n"
elif grep_headers 'x-powered-by' | grep -qi 'express'; then
  ok "Express.js confirmed (X-Powered-By)"
  DETECTED_LANG="nodejs"
  DETECTED_TECH+=("Express.js")
  REPORT+="Backend: Express.js (Node.js)\n"
elif grep_headers 'x-powered-by' | grep -qi 'next'; then
  ok "Next.js confirmed (X-Powered-By)"
  REPORT+="Backend: Next.js\n"
elif grep_headers 'x-powered-by' | grep -qi 'asp'; then
  ok "ASP.NET confirmed (X-Powered-By)"
  DETECTED_LANG="csharp"
  REPORT+="Backend: ASP.NET\n"
else
  # Body-based detection — only check if headers didn't match
  if grep_body '\.php\b|PHPSESSID' >/dev/null 2>&1; then
    ok "PHP backend likely (from body)"
    DETECTED_LANG="php"
    DETECTED_TECH+=("PHP")
  fi
  if grep_body 'laravel|artisan' >/dev/null 2>&1; then
    ok "Laravel detected"
    DETECTED_TECH+=("Laravel")
  fi
  if grep_body 'csrfmiddleware|Django' >/dev/null 2>&1; then
    ok "Django detected"
    DETECTED_LANG="python"
    DETECTED_TECH+=("Django")
  fi
  if grep_body 'csrf-param.*authenticity|Rails' >/dev/null 2>&1; then
    ok "Ruby on Rails detected"
    DETECTED_TECH+=("Rails")
  fi
  if grep_body '__VIEWSTATE|__EVENTVALIDATION|\.aspx' >/dev/null 2>&1; then
    ok "ASP.NET detected"
    DETECTED_LANG="csharp"
    DETECTED_TECH+=("ASP.NET")
  fi
fi

# Go backend — ONLY from server header, not body (too many false positives)
if grep_headers '^server:' | grep -qi 'go\|golang'; then
  ok "Go backend (Server header)"
  DETECTED_LANG="go"
  DETECTED_TECH+=("Go")
fi

# ─── Analytics ───────────────────────────────────────────────────────────────
info "Analytics & Tracking..."
TRACKING=()
for t in 'google-analytics|gtag|googletagmanager|GA_MEASUREMENT_ID' 'facebook.*pixel|fbevents|fbq' 'hotjar' 'clarity\.ms' 'segment\.io|segment\.com' 'mixpanel|intercom|hubspot|sentry\.io|posthog|plausible|umami'; do
  if grep_body "$t" >/dev/null 2>&1; then
    T_NAME=$(echo "$t" | cut -d'|' -f1)
    TRACKING+=("$T_NAME")
  fi
done
if [[ ${#TRACKING[@]} -gt 0 ]]; then
  ok "Tracking found: ${TRACKING[*]}"
  REPORT+="Tracking: ${TRACKING[*]}\n"
else
  info "  No major tracking scripts detected"
fi

# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 4: JS BUNDLE ANALYSIS
# ═══════════════════════════════════════════════════════════════════════════════
header "PHASE 4: JS BUNDLE ANALYSIS"
REPORT+="━━━ JS BUNDLE ANALYSIS ━━━\n"

JS_FILES=$(grep_body 'src="[^"]*\.js[^"]*"' | sed 's/.*src="//;s/".*//' | sort -u)
JS_HREF=$(grep_body 'href="[^"]*\.js[^"]*"' | sed 's/.*href="//;s/".*//' | sort -u)
ALL_JS=$(echo -e "${JS_FILES}\n${JS_HREF}" | sort -u | grep -v '^$' | head -15)

API_ENDPOINTS=()
SECRETS_FOUND=()
EXT_SERVICES=()
JS_COMBINED=""

if [[ -n "$ALL_JS" ]]; then
  JS_COUNT=$(echo "$ALL_JS" | wc -l)
  info "Found $JS_COUNT JS files, analyzing..."
  REPORT+="JS files found: $JS_COUNT\n"

  while IFS= read -r js_url; do
    [[ -z "$js_url" ]] && continue
    if [[ "$js_url" != http* ]]; then
      js_url="$BASE_URL/$js_url"
    fi
    JS_SHORT=$(echo "$js_url" | sed "s|$BASE_URL/||" | cut -c1-80)
    info "  Downloading: $JS_SHORT ..."

    JS_BODY=$(curl -sk -m 10 -A "$USER_AGENT" "$js_url" 2>/dev/null)
    [[ -z "$JS_BODY" ]] && continue

    JS_COMBINED+="$JS_BODY"$'\n'

    # Extract URLs from JS
    ENDPOINTS=$(echo "$JS_BODY" | rg -oE 'https?://[^"'\''`<>\s,);]+' 2>/dev/null | sort -u | head -50)
    while IFS= read -r ep; do
      [[ -z "$ep" ]] && continue
      # Filter common CDN/analytics noise
      case "$ep" in
        *googleapis.com/gstatic*|*google-analytics.com/*|*googletagmanager.com/*) continue ;;
        *facebook.net/*|*doubleclick.net/*|*fontawesome.com/*) continue ;;
        *fonts.googleapis.com/*|*fonts.gstatic.com/*|*cdn.jsdelivr.net/*) continue ;;
        *unpkg.com/*|*cdnjs.cloudflare.com/*|*cdn.tailwindcss.com/*) continue ;;
      esac
      API_ENDPOINTS+=("$ep")
    done <<< "$ENDPOINTS"

    # Extract secrets
    SECRET_PATTERNS=(
      'AKIA[0-9A-Z]{16}'
      'ya29\.[0-9A-Za-z_-]+'
      'AIza[0-9A-Za-z_-]{35}'
      'ghp_[0-9A-Za-z]{36}'
      'gho_[0-9A-Za-z]{36}'
      'ghu_[0-9A-Za-z]{36}'
      'ghs_[0-9A-Za-z]{36}'
      'glpat-[0-9A-Za-z_-]{20}'
      'xox[bpras]-[0-9]{10,13}-[0-9a-zA-Z]{24,}'
      'hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[0-9a-zA-Z]+'
      'sk_live_[0-9a-zA-Z]{24,}'
      'sk_test_[0-9a-zA-Z]{24,}'
      'firebase:.+"apiKey"[[:space:]]*:[[:space:]]*"[^"]+"'
      'mongodb(\+srv)?://[^\s"'\''`]+'
      'postgres(ql)?://[^\s"'\''`]+'
      'mysql://[^\s"'\''`]+'
      'redis://[^\s"'\''`]+'
      'amqp://[^\s"'\''`]+'
      's3\.amazonaws\.com/[^\s"'\''`]+'
      '"secret[_-]?key"[[:space:]]*:[[:space:]]*"[^"]{8,}"'
      '"password"[[:space:]]*:[[:space:]]*"[^"]{8,}"'
      '"token"[[:space:]]*:[[:space:]]*"[^"]{20,}"'
    )
    for pat in "${SECRET_PATTERNS[@]}"; do
      MATCHES=$(echo "$JS_BODY" | rg -o "$pat" 2>/dev/null | head -3)
      if [[ -n "$MATCHES" ]]; then
        while IFS= read -r m; do
          [[ -z "$m" ]] && continue
          SECRETS_FOUND+=("$(echo "$m" | cut -c1-60)")
        done <<< "$MATCHES"
      fi
    done

  done <<< "$ALL_JS"
else
  info "No JS files found in HTML"
fi

# Report API endpoints
if [[ ${#API_ENDPOINTS[@]} -gt 0 ]]; then
  info "API Endpoints found: ${#API_ENDPOINTS[@]}"
  REPORT+="API Endpoints:\n"
  for ep in "${API_ENDPOINTS[@]}"; do
    EP_HOST=$(echo "$ep" | sed 's|https\?://||' | cut -d/ -f1 | cut -d: -f1)
    case "$EP_HOST" in
      localhost|127.*|0.0.0.0|10.*|172.1[6-9].*|172.2[0-9].*|172.3[01].*|192.168.*)
        warn "  [INTERNAL] $ep"
        REPORT+="  [INTERNAL] $ep\n"
        ;;
      *)
        ok "  $ep"
        REPORT+="  $ep\n"
        ;;
    esac
  done

  # Detect external services
  info "External services detected..."
  for svc_match in 'onrender.com|Render' 'herokuapp.com|Heroku' 'supabase.co|Supabase' 'firebaseapp.com|Firebase' 'azurewebsites.net|Azure' 'cloudfunctions.net|Google Cloud Functions' 'netlify.app|Netlify' 'workers.dev|Cloudflare Workers' 'stripe.com|Stripe' 'amazonaws.com|AWS' 'railway.app|Railway' 'fly.dev|Fly.io' 'digitaloceanspaces.com|DigitalOcean' 'backend-firebase|Firebase Backend'; do
    SVC_NAME=$(echo "$svc_match" | cut -d'|' -f2)
    SVC_PAT=$(echo "$svc_match" | cut -d'|' -f1)
    for ep in "${API_ENDPOINTS[@]}"; do
      if echo "$ep" | grep -qi "$SVC_PAT"; then
        ok "  $SVC_NAME"
        EXT_SERVICES+=("$SVC_NAME")
        REPORT+="External Service: $SVC_NAME\n"
        break
      fi
    done
  done
else
  info "No API endpoints extracted"
fi

# Report secrets
if [[ ${#SECRETS_FOUND[@]} -gt 0 ]]; then
  fail "⚠  SECRETS FOUND: ${#SECRETS_FOUND[@]}"
  REPORT+="\n⚠  SECRETS FOUND: ${#SECRETS_FOUND[@]}\n"
  for s in "${SECRETS_FOUND[@]}"; do
    fail "  $s"
    REPORT+="  $s\n"
  done
else
  ok "No secrets/keys found in JS bundles"
fi

# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 5: PATH PROBING (size-aware — filters CDN/SPA catch-all responses)
# ═══════════════════════════════════════════════════════════════════════════════
header "PHASE 5: PATH PROBING"
REPORT+="━━━ PATH PROBING ━━━\n"

PROBE_PATHS=(
  "/robots.txt" "/sitemap.xml" "/.well-known/security.txt"
  "/.env" "/admin" "/login" "/api" "/graphql"
  "/wp-admin" "/wp-login.php" "/phpmyadmin" "/phpinfo.php"
  "/server-status" "/.git/HEAD" "/.git/config"
  "/.svn/entries" "/.hg/store" "/.DS_Store"
  "/package.json" "/composer.json" "/web.config" "/crossdomain.xml"
  "/manifest.json" "/service-worker.js" "/sw.js"
  "/swagger.json" "/swagger-ui" "/api-docs" "/openapi.json"
  "/.htaccess" "/.htpasswd" "/backup.sql" "/dump.sql" "/db.sql"
  "/debug/" "/test/" "/staging/" "/dev/" "/.backup"
  "/actuator" "/actuator/env" "/actuator/health"
  "/console/" "/_profiler/" "/elmah.axd"
)

FOUND_PATHS=()
info "Probing ${#PROBE_PATHS[@]} paths (baseline size: $BASELINE_SIZE bytes)..."

# Size tolerance — if response is within 5% of baseline, it's a catch-all SPA page
TOLERANCE=$((BASELINE_SIZE / 20))

for path in "${PROBE_PATHS[@]}"; do
  PROBE_RESPONSE=$(curl -sk -m 8 -A "$USER_AGENT" -o "$TMP" -w '%{http_code}:%{size_download}' "$BASE_URL$path" 2>/dev/null)
  PROBE_CODE="${PROBE_RESPONSE%%:*}"
  PROBE_SIZE="${PROBE_RESPONSE##*:}"
  PROBE_SIZE="${PROBE_SIZE:-0}"

  # Skip if response size is within tolerance of baseline (catch-all SPA/CDN response)
  DIFF=$((PROBE_SIZE - BASELINE_SIZE))
  DIFF_ABS=${DIFF#-}  # absolute value
  if [[ "$DIFF_ABS" -lt "$TOLERANCE" ]] && [[ "$PROBE_CODE" == "200" ]]; then
    continue
  fi

  case "$PROBE_CODE" in
    200) ok "  $path → 200 (${PROBE_SIZE} bytes)"; FOUND_PATHS+=("$path|200|${PROBE_SIZE}") ;;
    301|302) warn "  $path → $PROBE_CODE (redirect)"; FOUND_PATHS+=("$path|$PROBE_CODE|${PROBE_SIZE}") ;;
    403) warn "  $path → 403 (forbidden)"; FOUND_PATHS+=("$path|403|${PROBE_SIZE}") ;;
  esac
done

if [[ ${#FOUND_PATHS[@]} -gt 0 ]]; then
  REPORT+="Found paths (size-filtered):\n"
  for fp in "${FOUND_PATHS[@]}"; do
    REPORT+="  $fp\n"
  done
else
  ok "No unique paths detected (all responses match baseline SPA page)"
  REPORT+="No unique paths detected (SPA catch-all)\n"
fi

# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 6: SSL/TLS CERTIFICATE
# ═══════════════════════════════════════════════════════════════════════════════
header "PHASE 6: SSL/TLS CERTIFICATE"
REPORT+="━━━ SSL/TLS ━━━\n"

CERT_INFO=$(echo | openssl s_client -servername "$HOST" -connect "$HOST:443" 2>/dev/null)
if [[ -n "$CERT_INFO" ]]; then
  CERT_ISSUER=$(echo "$CERT_INFO" | openssl x509 -noout -issuer 2>/dev/null | sed 's/issuer=//')
  CERT_SUBJECT=$(echo "$CERT_INFO" | openssl x509 -noout -subject 2>/dev/null | sed 's/subject=//')
  CERT_DATES=$(echo "$CERT_INFO" | openssl x509 -noout -dates 2>/dev/null)
  CERT_ALT=$(echo "$CERT_INFO" | openssl x509 -noout -ext subjectAltName 2>/dev/null | grep -o 'DNS:[^,]*' | sed 's/DNS://')

  ok "Issuer: $CERT_ISSUER"
  ok "Subject: $CERT_SUBJECT"
  echo "$CERT_DATES" | while IFS= read -r line; do ok "  $line"; done
  REPORT+="SSL Issuer: $CERT_ISSUER\n"
  REPORT+="SSL Subject: $CERT_SUBJECT\n"

  if [[ -n "$CERT_ALT" ]]; then
    ok "SAN Domains:"
    echo "$CERT_ALT" | while IFS= read -r d; do echo "    $d"; done
    REPORT+="SAN: $(echo $CERT_ALT | tr '\n' ' ')\n"
  fi

  CERT_EXPIRE=$(echo "$CERT_INFO" | openssl x509 -noout -checkend 2592000 2>/dev/null)
  if echo "$CERT_EXPIRE" | grep -q "will expire"; then
    warn "Certificate expires within 30 days!"
    REPORT+="SSL Warning: Expiring within 30 days\n"
  else
    ok "Certificate valid (30+ days remaining)"
  fi
else
  warn "Could not retrieve SSL certificate"
fi

# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 7: NUCLEI TAG SUGGESTIONS
# ═══════════════════════════════════════════════════════════════════════════════
header "PHASE 7: NUCLEI TAG SUGGESTIONS"
REPORT+="━━━ NUCLEI RECOMMENDATIONS ━━━\n"

INCLUDE_TAGS=()
EXCLUDE_TAGS=()
declare -A SEEN_NOTES
EXTRA_NOTES=()

add_note() {
  if [[ -z "${SEEN_NOTES[$1]:-}" ]]; then
    SEEN_NOTES["$1"]=1
    EXTRA_NOTES+=("$1")
  fi
}

case "$DETECTED_CMS" in
  wordpress)
    INCLUDE_TAGS+=("wordpress" "wp-plugin" "wp-theme")
    add_note "WordPress detected — focus on plugin/theme vulns + WP REST API abuse"
    ;;
  drupal)
    INCLUDE_TAGS+=("drupal")
    add_note "Drupal detected — check for Drupalgeddon variants, plugin vulns"
    ;;
  joomla)
    INCLUDE_TAGS+=("joomla")
    ;;
  shopify)
    add_note "Shopify — limited attack surface, focus on misconfig + JS vulnerabilities"
    ;;
esac

for tech in "${DETECTED_TECH[@]}"; do
  case "$tech" in
    Laravel)      INCLUDE_TAGS+=("laravel") ;;
    Django)       INCLUDE_TAGS+=("django") ;;
    Express.js)   INCLUDE_TAGS+=("nodejs" "express") ;;
    Spring\ Boot) INCLUDE_TAGS+=("spring" "java") ;;
    ASP.NET)      INCLUDE_TAGS+=("asp" "dotnet") ;;
    Rails)        INCLUDE_TAGS+=("ruby" "rails") ;;
  esac
done

# Generic includes if nothing specific
if [[ ${#INCLUDE_TAGS[@]} -eq 0 ]]; then
  INCLUDE_TAGS+=("cves" "misconfig" "exposure" "default-login" "token")
fi

INCLUDE_TAGS+=("token" "exposure" "misconfig" "ssrf" "idor" "lfi" "rce" "sqli" "xss" "redirect")

# Build excludes based on what's NOT detected
[[ "$DETECTED_CMS" != "wordpress" ]] && EXCLUDE_TAGS+=("wordpress" "wp-plugin" "wp-theme")
[[ "$DETECTED_CMS" != "drupal" ]]   && EXCLUDE_TAGS+=("drupal")
[[ "$DETECTED_CMS" != "joomla" ]]   && EXCLUDE_TAGS+=("joomla")
[[ "$DETECTED_CMS" != "shopify" ]]  && EXCLUDE_TAGS+=("shopify")

# WAF/CDN/SPA notes
for svc in "${DETECTED_SERVICES[@]}"; do
  case "$svc" in
    Cloudflare)
      add_note "Cloudflare detected — many nuclei templates will false positive (CF returns 200/403 for everything)"
      add_note "Consider: focus on JS-based vulns, SSRF, IDOR, logic bugs rather than path-based scans"
      ;;
    Vercel|Netlify)
      add_note "Static hosting ($svc) detected — no server-side vulns expected on frontend"
      add_note "Focus: exposed JS secrets, API endpoint testing, misconfigured API backend"
      ;;
  esac
done

if $IS_SPA; then
  add_note "SPA detected — traditional path-based scanning will produce massive false positives"
  add_note "Focus on: API endpoint fuzzing, JS secrets, CORS, CSP bypass, IDOR"
fi

# Deduplicate tags
INCLUDE_TAGS=($(echo "${INCLUDE_TAGS[@]}" | tr ' ' '\n' | sort -u))
EXCLUDE_TAGS=($(echo "${EXCLUDE_TAGS[@]}" | tr ' ' '\n' | sort -u))

ok "Recommended INCLUDE tags:"
echo -e "${GRN}  --tags ${INCLUDE_TAGS[*]}${RST}"
REPORT+="Include tags: ${INCLUDE_TAGS[*]}\n"

ok "Recommended EXCLUDE tags:"
echo -e "${YEL}  --exclude-tags ${EXCLUDE_TAGS[*]}${RST}"
REPORT+="Exclude tags: ${EXCLUDE_TAGS[*]}\n"

CMD_INCLUDE=$(IFS=,; echo "${INCLUDE_TAGS[*]}")
CMD_EXCLUDE=$(IFS=,; echo "${EXCLUDE_TAGS[*]}")
echo ""
ok "Recommended nuclei command:"
echo -e "${WHT}  $NUCLEI -u $BASE_URL -t $TEMPLATES --tags $CMD_INCLUDE --exclude-tags $CMD_EXCLUDE --severity critical,high,medium${RST}"
REPORT+="\nNuclei cmd:\n$NUCLEI -u $BASE_URL -t $TEMPLATES --tags $CMD_INCLUDE --exclude-tags $CMD_EXCLUDE --severity critical,high,medium\n"

if [[ ${#EXTRA_NOTES[@]} -gt 0 ]]; then
  echo ""
  warn "Important notes:"
  for note in "${EXTRA_NOTES[@]}"; do
    warn "  ⚡ $note"
    REPORT+="Note: $note\n"
  done
fi

# ═══════════════════════════════════════════════════════════════════════════════
# PHASE 8: AUTO SCAN (if --scan)
# ═══════════════════════════════════════════════════════════════════════════════
if $DO_SCAN; then
  header "PHASE 8: NUCLEI SCAN"
  REPORT+="━━━ SCAN RESULTS ━━━\n"

  if [[ ! -x "$NUCLEI" ]]; then
    fail "nuclei-go not found at $NUCLEI"
  else
    SCAN_CMD="$NUCLEI -u $BASE_URL -t $TEMPLATES --tags $CMD_INCLUDE --exclude-tags $CMD_EXCLUDE --severity critical,high,medium -silent"
    info "Running: $SCAN_CMD"
    echo ""
    RESULTS=$(eval "$SCAN_CMD" 2>&1)
    RESULT_COUNT=$(echo "$RESULTS" | grep -c . 2>/dev/null || echo 0)
    echo "$RESULTS"
    echo ""
    ok "Scan complete: $RESULT_COUNT findings"
    REPORT+="Findings ($RESULT_COUNT):\n$RESULTS\n"
  fi
fi

# ═══════════════════════════════════════════════════════════════════════════════
# SUMMARY
# ═══════════════════════════════════════════════════════════════════════════════
header "RECON SUMMARY"

SUMMARY="\n"
SUMMARY+="Target:          $BASE_URL\n"
SUMMARY+="IP:              ${DNS_IP:-N/A}\n"
SUMMARY+="HTTP Status:     $HTTP_CODE\n"
SUMMARY+="Server:          ${SERVER:-N/A}\n"
SUMMARY+="CMS:             ${DETECTED_CMS:-None detected}\n"
SUMMARY+="Framework:       ${DETECTED_FRAMEWORK:-None detected}\n"
SUMMARY+="Backend:         ${DETECTED_LANG:-Unknown}\n"
SUMMARY+="SPA:             $IS_SPA\n"
SUMMARY+="WAF:             ${DETECTED_WAF:-None detected}\n"
SUMMARY+="Services:        ${DETECTED_SERVICES[*]:-None}\n"
SUMMARY+="Tech Stack:      ${DETECTED_TECH[*]:-None}\n"
SUMMARY+="Ext Services:    ${EXT_SERVICES[*]:-None}\n"
SUMMARY+="API Endpoints:   ${#API_ENDPOINTS[@]}\n"
SUMMARY+="Secrets Found:   ${#SECRETS_FOUND[@]}\n"
SUMMARY+="Paths Found:     ${#FOUND_PATHS[@]} (${#PROBE_PATHS[@]} probed)\n"
SUMMARY+="Missing Headers: ${#MISSING_SEC[@]}\n"

echo -e "$SUMMARY"
REPORT+="$SUMMARY"

if [[ -n "$OUTFILE" ]]; then
  echo -e "$REPORT" > "$OUTFILE"
  ok "Report saved to: $OUTFILE"
fi

sep
ok "Recon complete!"
