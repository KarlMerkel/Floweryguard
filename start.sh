#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

if [[ -x "$SCRIPT_DIR/Flowery" ]]; then
  exec "$SCRIPT_DIR/Flowery" --all "$@"
fi

if command -v python3 >/dev/null 2>&1; then
  exec python3 -m flowguard.main --all "$@"
fi

echo "[!] Не найден бинарник Flowery или python3." >&2
exit 1
