#!/data/data/com.termux/files/usr/bin/bash
# nuclei-go — Termux bootstrap installer
# Usage: bash install.sh
# Installs Go, clones repo, builds binary, clones templates, patches .zshrc.
set -euo pipefail

# ─── colours ──────────────────────────────────────────────────────────────
RED='\033[0;31m'; GRN='\033[0;32m'; YLW='\033[0;33m'; BLD='\033[1m'; RST='\033[0m'
info()  { echo -e "${GRN}[*]${RST} $*"; }
warn()  { echo -e "${YLW}[!]${RST} $*"; }
error() { echo -e "${RED}[✗]${RST} $*" >&2; exit 1; }
ok()    { echo -e "${GRN}[✓]${RST} $*"; }

# ─── sanity checks ────────────────────────────────────────────────────────
[[ -z "${PREFIX:-}" ]] && error "Not running in Termux. PREFIX is unset."
[[ "$(uname -m)" != "aarch64" ]] && warn "Expected aarch64, got $(uname -m) — build may fail."

REPO_DIR="${HOME}/tools/nuclei-go"
BINARY_PATH="${PREFIX}/bin/nuclei-go"
TEMPLATE_DIR="${HOME}/.nuclei-go/templates"

echo ""
echo -e "${BLD}nuclei-go — Termux installer${RST}"
echo -e "${BLD}NucleiGo Blueprint v2.1${RST}"
echo ""

# ─── Step 1: required packages ────────────────────────────────────────────
info "Installing required packages..."
pkg update -y -q
pkg install -y golang git make 2>&1 | grep -E "^(New|Upgrade|Get|Processing)" || true
ok "Packages ready"

# ─── Step 2: clone nuclei-go ──────────────────────────────────────────────
if [[ -d "${REPO_DIR}" ]]; then
  info "nuclei-go repo already cloned — pulling latest..."
  git -C "${REPO_DIR}" pull --ff-only
else
  info "Cloning nuclei-go..."
  git clone --depth=1 https://github.com/user/nuclei-go "${REPO_DIR}"
fi
ok "Repo ready at ${REPO_DIR}"

# ─── Step 3: build ────────────────────────────────────────────────────────
info "Downloading Go modules..."
cd "${REPO_DIR}"
go mod tidy

info "Building nuclei-go (CGO_ENABLED=0, static ARM64)..."
make build

ok "Build complete"

# ─── Step 4: install binary ───────────────────────────────────────────────
info "Installing to ${BINARY_PATH}..."
install -m 0755 nuclei-go "${BINARY_PATH}"
ok "Binary installed"

# ─── Step 5: verify ───────────────────────────────────────────────────────
if "${BINARY_PATH}" version &>/dev/null; then
  ok "nuclei-go $(${BINARY_PATH} version | head -1) is working"
else
  error "Binary installed but 'version' command failed"
fi

# ─── Step 6: clone official templates ─────────────────────────────────────
if [[ -d "${TEMPLATE_DIR}" ]]; then
  info "Templates already present — updating..."
  git -C "${TEMPLATE_DIR}" pull --ff-only 2>&1 | tail -1
else
  info "Cloning nuclei-templates (this may take a moment)..."
  git clone --depth=1 \
    https://github.com/projectdiscovery/nuclei-templates \
    "${TEMPLATE_DIR}"
fi
ok "Templates ready at ${TEMPLATE_DIR}"

# ─── Step 7: build template index ─────────────────────────────────────────
info "Building template index..."
"${BINARY_PATH}" update --source "${TEMPLATE_DIR}" 2>/dev/null || \
  info "Index build will happen on first update run"
ok "Index ready"

# ─── Step 8: .zshrc integration ───────────────────────────────────────────
ZSHRC="${HOME}/.zshrc"
MARKER="# === nuclei-go integration ==="

if grep -q "${MARKER}" "${ZSHRC}" 2>/dev/null; then
  warn ".zshrc already contains nuclei-go integration — skipping patch"
else
  info "Patching ${ZSHRC} with nuclei-go functions..."
  cat >> "${ZSHRC}" << 'ZSHPATCH'

# === nuclei-go integration ===
NUCLEI_GO="${HOME}/.local/bin/nuclei-go"
[[ -x "${PREFIX}/bin/nuclei-go" ]] && NUCLEI_GO="${PREFIX}/bin/nuclei-go"
NUCLEI_TEMPLATES="${HOME}/.nuclei-go/templates"

audit-nuclei() {
  local _bin="$NUCLEI_GO"
  if [[ ! -x "$_bin" ]]; then
    _bin=$(command -v nuclei 2>/dev/null)
  fi
  if [[ -z "$_bin" ]]; then
    echo "[!] Neither nuclei-go nor nuclei found."
    echo "    Build: cd ~/tools/nuclei-go && make install"
    return 1
  fi

  if [[ -z "$1" ]]; then
    echo "Usage: audit-nuclei <target-url> [flags]"
    echo "       audit-nuclei https://target.com -s critical,high -tags rce"
    return 1
  fi

  local url="$1"; shift
  [[ ! "$url" =~ ^https?:// ]] && url="https://${url}"

  local safe_host
  safe_host=$(echo "$url" | sed 's|https\?://||;s|[^a-zA-Z0-9._-]|_|g' | cut -c1-60)

  local log_dir="${TMPDIR:-/tmp}"
  local ws="${AUDIT_HOME:-${HOME}/audits}/${safe_host}"
  [[ -d "${ws}/notes" ]] && log_dir="${ws}/notes"

  local ts; ts=$(date +%Y%m%d-%H%M%S)
  local out_json="${log_dir}/nuclei-${safe_host}-${ts}.json"
  local out_txt="${log_dir}/nuclei-${safe_host}-${ts}.txt"

  echo "[*] nuclei-go  : ${url}"
  echo "[*] Templates  : ${NUCLEI_TEMPLATES}"
  echo "[*] JSON output: ${out_json}"
  echo "[!] Ensure you have authorisation to scan this target."
  echo ""

  "$_bin" scan \
    -u "$url" \
    -t "$NUCLEI_TEMPLATES" \
    -s critical,high,medium \
    -c 20 \
    --rate-limit 50 \
    -o "$out_json" \
    -stats \
    -notify \
    "$@" 2>&1 | tee "$out_txt"

  local fc=0
  [[ -f "$out_json" ]] && fc=$(wc -l < "$out_json" | tr -d ' ')
  echo ""
  echo "[*] Findings: ${fc} | JSON: ${out_json} | Log: ${out_txt}"

  if [[ "$fc" -gt 0 ]] && command -v fzf &>/dev/null; then
    echo "[?] Review findings in fzf? [Y/n]"
    read -rk1 _rv; echo
    if [[ ! "$_rv" =~ ^[Nn]$ ]]; then
      cat "$out_json" | fzf --ansi \
        --header "nuclei-go findings: ${url}" \
        --preview 'echo {} | python3 -m json.tool 2>/dev/null || echo {}' \
        --preview-window 'down:40%:wrap'
    fi
  fi
}

nuclei-update-templates() {
  if [[ -x "$NUCLEI_GO" ]]; then
    "$NUCLEI_GO" update
  else
    echo "[*] Updating via git..."
    if [[ -d "$NUCLEI_TEMPLATES" ]]; then
      git -C "$NUCLEI_TEMPLATES" pull --ff-only
    else
      git clone --depth=1 \
        https://github.com/projectdiscovery/nuclei-templates \
        "$NUCLEI_TEMPLATES"
    fi
  fi
}
# === end nuclei-go integration ===
ZSHPATCH
  ok ".zshrc patched — run: source ~/.zshrc"
fi

# ─── Done ─────────────────────────────────────────────────────────────────
echo ""
echo -e "${BLD}${GRN}Installation complete!${RST}"
echo ""
echo "  Quick start:"
echo "    nuclei-go scan -u https://target.com -t ~/.nuclei-go/templates/cves/ -s critical,high"
echo "    nuclei-go scan -l targets.txt -t ~/.nuclei-go/templates/ -tags rce -c 15 -o results.json"
echo "    nuclei-go update                    # pull latest templates + rebuild index"
echo "    nuclei-go list -s high -tags rce    # browse templates"
echo "    nuclei-go resume -state <file>      # resume killed scan"
echo ""
echo "  From .zshrc:"
echo "    audit-nuclei https://target.com"
echo ""
