#!/system/bin/sh
# Helm v8.2 极薄开机引导壳：仅负责防重入并拉起单体 Rust 守护 helmd。

if [ "${HELM_SERVICE_SHELL:-}" != "mksh" ]; then
    export HELM_SERVICE_SHELL=mksh
    exec /system/bin/sh "$0" "$@"
fi

if [ "${1:-}" != "--now" ] && [ -f /dev/.helm_svc_boot ]; then
    exit 0
fi
: > /dev/.helm_svc_boot

HELMD_BIN="/data/adb/helm/bin/helmd"
HELMD_CFG="/data/adb/helm/helmd.toml"
STATE_DIR="/dev/.helm"

/system/bin/mkdir -p "${STATE_DIR}"
chmod 711 "${STATE_DIR}" 2>/dev/null || true

[ -x "${HELMD_BIN}" ] || exit 0

if [ "${1:-}" = "--now" ]; then
    nohup "${HELMD_BIN}" daemon --config "${HELMD_CFG}" >/dev/null 2>&1 &
else
    nohup "${HELMD_BIN}" daemon --config "${HELMD_CFG}" --boot >/dev/null 2>&1 &
fi
