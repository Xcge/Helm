#!/usr/bin/env bash
set -euo pipefail

if ! command -v zig >/dev/null 2>&1 && [ -f "${HOME}/dev-env/env.sh" ]; then
  # shellcheck disable=SC1091
  source "${HOME}/dev-env/env.sh"
fi

exec zig cc -target aarch64-linux-musl "$@"
