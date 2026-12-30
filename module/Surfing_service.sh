#!/system/bin/sh
# Surfing v8 极薄开机引导壳：仅负责防重入并拉起单体 Rust 守护 surfd。

if [ "${SURFING_SERVICE_SHELL:-}" != "mksh" ]; then
    export SURFING_SERVICE_SHELL=mksh
    exec /system/bin/sh "$0" "$@"
fi

if [ "${1:-}" != "--now" ] && [ -f /dev/.surf_svc_boot ]; then
    exit 0
fi
: > /dev/.surf_svc_boot

SURFD_BIN="/data/adb/box_bll/bin/surfd"
SURFD_CFG="/data/adb/box_bll/surfd.toml"
STATE_DIR="/dev/.surfing"

/system/bin/mkdir -p "${STATE_DIR}"
chmod 711 "${STATE_DIR}" 2>/dev/null || true

[ -x "${SURFD_BIN}" ] || exit 0

if [ "${1:-}" = "--now" ]; then
    nohup "${SURFD_BIN}" daemon --config "${SURFD_CFG}" >/dev/null 2>&1 &
else
    nohup "${SURFD_BIN}" daemon --config "${SURFD_CFG}" --boot >/dev/null 2>&1 &
fi
