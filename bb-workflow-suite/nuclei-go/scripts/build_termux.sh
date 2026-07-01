#!/data/data/com.termux/files/usr/bin/bash
# nuclei-go Termux build script
# Usage: bash scripts/build_termux.sh [--profile] [--test] [--clean]
set -euo pipefail

RED='\033[0;31m'; GRN='\033[0;32m'; YLW='\033[0;33m'; BLD='\033[1m'; RST='\033[0m'
info()  { echo -e "${GRN}[*]${RST} $*"; }
warn()  { echo -e "${YLW}[!]${RST} $*"; }
ok()    { echo -e "${GRN}[✓]${RST} $*"; }
fail()  { echo -e "${RED}[✗]${RST} $*" >&2; exit 1; }

DO_PROFILE=0; DO_TEST=0; DO_CLEAN=0
for arg in "$@"; do
  case "$arg" in
    --profile) DO_PROFILE=1 ;;
    --test)    DO_TEST=1    ;;
    --clean)   DO_CLEAN=1   ;;
  esac
done

# ── Sanity checks ─────────────────────────────────────────────────────────
[[ -z "${PREFIX:-}" ]] && fail "Not running in Termux (PREFIX unset)"
[[ ! -f "go.mod" ]]    && fail "Run from the nuclei-go repo root"

GOBIN=$(command -v go 2>/dev/null || true)
[[ -z "$GOBIN" ]] && fail "Go not found. Run: pkg install golang"

GO_VER=$(go version | awk '{print $3}' | tr -d 'go')
MAJOR=$(echo "$GO_VER" | cut -d. -f1)
MINOR=$(echo "$GO_VER" | cut -d. -f2)
if [[ "$MAJOR" -lt 1 || ( "$MAJOR" -eq 1 && "$MINOR" -lt 22 ) ]]; then
  warn "Go $GO_VER detected. Minimum is 1.22. Run: pkg upgrade golang"
fi
ok "Go $GO_VER"

# ── Clean ─────────────────────────────────────────────────────────────────
if [[ "$DO_CLEAN" -eq 1 ]]; then
  info "Cleaning build artifacts..."
  rm -f nuclei-go nuclei-go-arm64 mem.prof cpu.prof
  go clean -cache
  ok "Clean done"
fi

# ── Dependencies ──────────────────────────────────────────────────────────
info "Downloading/verifying modules..."
go mod download
go mod verify
ok "Modules verified"

# ── Tests ─────────────────────────────────────────────────────────────────
if [[ "$DO_TEST" -eq 1 ]]; then
  info "Running unit tests (race detector enabled)..."
  # Skip e2e tests in CI — they require a running network
  go test ./pkg/... -race -timeout 60s -count=1 -v 2>&1 | \
    grep -E "^(=== RUN|--- (PASS|FAIL)|FAIL|ok )" | \
    sed 's/^--- PASS/  ✓/; s/^--- FAIL/  ✗/'

  EXIT=${PIPESTATUS[0]}
  if [[ "$EXIT" -ne 0 ]]; then
    fail "Tests failed"
  fi
  ok "All tests passed"
fi

# ── Build ─────────────────────────────────────────────────────────────────
VERSION=$(git describe --tags --always --dirty 2>/dev/null || echo "dev")
LDFLAGS="-s -w -X main.Version=${VERSION}"

info "Building nuclei-go ${VERSION} (CGO_ENABLED=0, ARM64 static)..."
START_TS=$(date +%s)

CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
  go build -ldflags="${LDFLAGS}" -o nuclei-go ./cmd/nuclei-go

END_TS=$(date +%s)
BUILD_TIME=$(( END_TS - START_TS ))

SIZE=$(ls -lh nuclei-go | awk '{print $5}')
ok "Build complete in ${BUILD_TIME}s — binary size: ${SIZE}"

# ── Install ───────────────────────────────────────────────────────────────
DEST="${PREFIX}/bin/nuclei-go"
install -m 0755 nuclei-go "$DEST"
ok "Installed → ${DEST}"

# Smoke test
VERSION_OUT=$("$DEST" version 2>&1 | head -1)
ok "Smoke test: ${VERSION_OUT}"

# ── Profile build (optional) ──────────────────────────────────────────────
if [[ "$DO_PROFILE" -eq 1 ]]; then
  info "Building with profiling enabled..."
  CGO_ENABLED=0 GOOS=linux GOARCH=arm64 \
    go build -ldflags="${LDFLAGS}" \
    -gcflags="all=-N -l" \
    -o nuclei-go-debug ./cmd/nuclei-go
  ok "Debug binary: nuclei-go-debug"

  echo ""
  info "To profile a real scan:"
  echo "  GOPROF=mem nuclei-go-debug scan -u https://target.com -t templates/ -o /dev/null"
  echo "  go tool pprof -http=:6060 mem.prof"
fi

# ── Binary size breakdown ─────────────────────────────────────────────────
echo ""
info "Binary composition (top 10 symbols by size):"
go tool nm nuclei-go 2>/dev/null | \
  awk '$2 == "T" {print $3, $1}' | \
  sort -k2 -rn 2>/dev/null | \
  head -10 | \
  awk '{printf "  %-60s %s\n", $1, $2}' || true

echo ""
echo -e "${BLD}Build summary${RST}"
echo "  Version  : ${VERSION}"
echo "  Size     : ${SIZE}"
echo "  Installed: ${DEST}"
echo "  Built in : ${BUILD_TIME}s"
echo ""
echo "  Quick start:"
echo "    nuclei-go update"
echo "    nuclei-go scan -u https://target.com -t ~/.nuclei-go/templates/cves/ -s critical,high -stats"
