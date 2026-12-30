#!/usr/bin/env bash
# 统一委托至 Helm 模块打包脚本（无 WebUI / 无 Zashboard / 无外部 curl）
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
exec "${SCRIPT_DIR}/module/build-zip.sh" "$@"
