#!/system/bin/sh
# Helm v8.2 卸载清理壳：优先执行 helmctl emergency-clean 复位规则与 tether_offload，确保绝不断网。

HELMD_CTL="/data/adb/helm/bin/helmctl"
HELMD_CFG="/data/adb/helm/helmd.toml"

if [ -x "${HELMD_CTL}" ]; then
    "${HELMD_CTL}" shutdown >/dev/null 2>&1 || true
    sleep 1
    "${HELMD_CTL}" emergency-clean "${HELMD_CFG}" >/dev/null 2>&1 || true
fi

kill_helm_proc() {
    proc="$1"
    for pid in $(pidof "${proc}" 2>/dev/null); do
        exe="$(readlink "/proc/${pid}/exe" 2>/dev/null || true)"
        case "${exe}" in
            /data/adb/helm/bin/*|/data/adb/modules/Helm/*)
                kill "${pid}" 2>/dev/null || true
                ;;
        esac
    done
}

for proc in helmd clash mihomo meow; do
    kill_helm_proc "${proc}"
done
sleep 1
for proc in helmd clash mihomo meow; do
    for pid in $(pidof "${proc}" 2>/dev/null); do
        exe="$(readlink "/proc/${pid}/exe" 2>/dev/null || true)"
        case "${exe}" in
            /data/adb/helm/bin/*|/data/adb/modules/Helm/*)
                kill -9 "${pid}" 2>/dev/null || true
                ;;
        esac
    done
done

settings put global tether_offload_disabled 0 >/dev/null 2>&1 || true
device_config clear_override connectivity override_tether_enable_bpf_offload >/dev/null 2>&1 || true
device_config put connectivity override_tether_enable_bpf_offload true >/dev/null 2>&1 || true

umount -l /system/etc/hosts >/dev/null 2>&1 || true

cmd package uninstall --user 0 com.helm.app >/dev/null 2>&1 \
    || pm uninstall com.helm.app >/dev/null 2>&1 \
    || true

rm -f /data/adb/service.d/Helm_service.sh 2>/dev/null || true
rm -f /data/adb/ksu/service.d/Helm_service.sh 2>/dev/null || true
rm -rf /data/adb/helm 2>/dev/null || true
rm -rf /dev/.helm /dev/.helm_svc_boot 2>/dev/null || true
