#!/usr/bin/env bash
# 统一委托至一期重构版打包脚本（已移除 WebUI / Zashboard / 外部 curl / 旧版 SurfingTile）
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
exec "${SCRIPT_DIR}/module/build-zip.sh" "$@"
