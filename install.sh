#!/usr/bin/env bash
# xk-pj 一键安装（macOS / Linux）。用法：bash install.sh [--profile desktop] [--dry-run]
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

find_node() {
  if command -v node >/dev/null 2>&1; then command -v node; return 0; fi
  local base="${DSH_HOME:-$HOME/.dsh}"
  local cand
  for cand in "$base"/dsh-runtimes/*/dependencies/node/bin/node "$HOME"/.dsh/dsh-runtimes/*/dependencies/node/bin/node; do
    if [ -x "$cand" ]; then echo "$cand"; return 0; fi
  done
  return 1
}

NODE_BIN="$(find_node || true)"
if [ -z "$NODE_BIN" ]; then
  echo "[xk] 没找到 node。请先安装 Node.js 20+，或确认 DSH 已安装。" >&2
  exit 1
fi

exec "$NODE_BIN" "$HERE/tools/setup.mjs" "$@"
