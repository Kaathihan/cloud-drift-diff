#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

if command -v cloud-drift-diff >/dev/null 2>&1; then
  CLI="cloud-drift-diff"
elif [[ -x "$REPO_ROOT/.venv/bin/cloud-drift-diff" ]]; then
  CLI="$REPO_ROOT/.venv/bin/cloud-drift-diff"
else
  echo "Error: cloud-drift-diff not found in PATH or $REPO_ROOT/.venv/bin/cloud-drift-diff" >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

cd "$TMP_DIR"
"$CLI" init-sample --out-dir .
"$CLI" diff \
  --baseline baseline.json \
  --live live.json \
  --md drift-report.md \
  --patch patch.json

echo ""
echo "Generated files in $TMP_DIR:"
ls -lh "$TMP_DIR"
echo ""
echo "Preview of drift-report.md:"
head -n 25 "$TMP_DIR/drift-report.md"
