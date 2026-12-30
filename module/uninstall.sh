#!/system/bin/sh
# Surfing v8 卸载清理壳：优先执行 surfctl emergency-clean 复位规则与 tether_offload，确保绝不断网。

SURFD_CTL="/data/adb/box_bll/bin/surfctl"
SURFD_CFG="/data/adb/box_bll/surfd.toml"

if [ -x "${SURFD_CTL}" ]; then
    "${SURFD_CTL}" shutdown >/dev/null 2>&1 || true
    sleep 1
    "${SURFD_CTL}" emergency-clean "${SURFD_CFG}" >/dev/null 2>&1 || true
fi

kill_surfing_proc() {
    proc="$1"
    for pid in $(pidof "${proc}" 2>/dev/null); do
        exe="$(readlink "/proc/${pid}/exe" 2>/dev/null || true)"
        case "${exe}" in
            /data/adb/box_bll/bin/*|/data/adb/modules/Surfing/*)
                kill "${pid}" 2>/dev/null || true
                ;;
        esac
    done
}

for proc in surfd clash mihomo; do
    kill_surfing_proc "${proc}"
done
sleep 1
for proc in surfd clash mihomo; do
    for pid in $(pidof "${proc}" 2>/dev/null); do
        exe="$(readlink "/proc/${pid}/exe" 2>/dev/null || true)"
        case "${exe}" in
            /data/adb/box_bll/bin/*|/data/adb/modules/Surfing/*)
                kill -9 "${pid}" 2>/dev/null || true
                ;;
        esac
    done
done

settings put global tether_offload_disabled 0 >/dev/null 2>&1 || true
device_config clear_override connectivity override_tether_enable_bpf_offload >/dev/null 2>&1 || true
device_config put connectivity override_tether_enable_bpf_offload true >/dev/null 2>&1 || true

umount -l /system/etc/hosts >/dev/null 2>&1 || true

cmd package uninstall --user 0 com.surfing.app >/dev/null 2>&1 \
    || pm uninstall com.surfing.app >/dev/null 2>&1 \
    || true

rm -f /data/adb/service.d/Surfing_service.sh 2>/dev/null || true
rm -f /data/adb/ksu/service.d/Surfing_service.sh 2>/dev/null || true
rm -rf /data/adb/box_bll 2>/dev/null || true
rm -rf /dev/.surfing /dev/.surf_svc_boot 2>/dev/null || true
