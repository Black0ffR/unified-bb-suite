#!/data/data/com.termux/files/usr/bin/bash
# Validate all templates in a directory and print a severity/tag summary.
# Usage: bash scripts/validate_templates.sh [template-dir]
set -euo pipefail

BINARY="${PREFIX:-/data/data/com.termux/files/usr}/bin/nuclei-go"
[[ ! -x "$BINARY" ]] && BINARY=$(command -v nuclei-go 2>/dev/null || echo "")
[[ -z "$BINARY" ]]   && { echo "[!] nuclei-go not found. Run: make install"; exit 1; }

DIR="${1:-${HOME}/.nuclei-go/templates}"
[[ ! -d "$DIR" ]] && { echo "[!] Directory not found: $DIR"; exit 1; }

echo "[*] Validating templates in: $DIR"
echo ""

TOTAL=0; OK=0; FAIL=0

while IFS= read -r -d '' f; do
  TOTAL=$(( TOTAL + 1 ))
  RESULT=$("$BINARY" validate -t "$f" 2>&1)
  if echo "$RESULT" | grep -q "^\[ OK \]"; then
    OK=$(( OK + 1 ))
  else
    FAIL=$(( FAIL + 1 ))
    echo "[FAIL] $f"
    echo "$RESULT" | grep -v "^\[ OK \]" | sed 's/^/       /'
  fi
done < <(find "$DIR" -name "*.yaml" -print0 2>/dev/null)

echo ""
echo "Results: ${TOTAL} total | ${OK} valid | ${FAIL} failed"

if [[ "$FAIL" -gt 0 ]]; then
  exit 1
fi
