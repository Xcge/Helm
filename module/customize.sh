#!/system/bin/sh
# Helm v8.2 极简纯净安装/升级壳（Magisk / KernelSU / APatch）
# 全新安装自动初始化 /data/adb/helm 与默认 helmd.toml；已有 Helm 时原子无损更新二进制并保留用户配置。

SKIPUNZIP=1
ASH_STANDALONE=1
MIN_KSU_VER=10670
KSU_DIR_VER=10683

HELM_PATH="/data/adb/helm"
BIN_PATH="${HELM_PATH}/bin"
CLASH_DIR="${HELM_PATH}/clash"
CONFIG_YAML="${CLASH_DIR}/config.yaml"
HELMD_TOML="${HELM_PATH}/helmd.toml"
HOSTS_FILE="${CLASH_DIR}/etc/hosts"

magisk -v 2>/dev/null | grep -qi lite && abort "Error: 不支持 Magisk Lite，请使用标准 Magisk / KernelSU / APatch"
[ "${BOOTMODE}" != "true" ] && abort "Error: 请在 Magisk / KernelSU / APatch 管理器内刷入"

if [ "${KSU}" = "true" ] && [ "${KSU_VER_CODE:-0}" -lt "${MIN_KSU_VER}" ]; then
    abort "Error: 请升级 KernelSU 管理器版本 (>= ${MIN_KSU_VER})"
fi

if [ "${KSU}" = "true" ] && [ "${KSU_VER_CODE:-0}" -lt "${KSU_DIR_VER}" ]; then
    service_dir="/data/adb/ksu/service.d"
    legacy_service_dir="/data/adb/service.d"
else
    service_dir="/data/adb/service.d"
    legacy_service_dir="/data/adb/ksu/service.d"
fi

/system/bin/mkdir -p "${service_dir}"
unzip -qo "${ZIPFILE}" -x 'META-INF/*' -d "${MODPATH}" || abort "Error: 解压模块包失败"

atomic_install_bin() {
    src="$1"
    dst="$2"
    tmp="${dst}.new.$$"
    cp -f "${src}" "${tmp}" || abort "Error: 复制二进制 $(basename "${dst}") 失败"
    chmod 0755 "${tmp}" || abort "Error: 设置二进制权限 $(basename "${dst}") 失败"
    mv -f "${tmp}" "${dst}" || {
        rm -f "${tmp}"
        abort "Error: 原子替换 $(basename "${dst}") 失败"
    }
}

if [ ! -d "${HELM_PATH}" ]; then
    ui_print "- 全新安装 Helm v8.2 (Rust Core)..."
    mv "${MODPATH}/helm" /data/adb/ || abort "Error: 初始化 ${HELM_PATH} 失败"
    /system/bin/mkdir -p "${HELM_PATH}/run" "${CLASH_DIR}/proxies" "${CLASH_DIR}/etc" "${CLASH_DIR}/rules"
    chmod 0755 "${BIN_PATH}/helmd" || abort "Error: 设置 helmd 权限失败"
    ln -sf "helmd" "${BIN_PATH}/helmctl"
    [ -f "${BIN_PATH}/clash" ] && chmod 0755 "${BIN_PATH}/clash"
    [ -f "${BIN_PATH}/meow" ] && chmod 0755 "${BIN_PATH}/meow"
    chcon -R u:object_r:system_file:s0 "${BIN_PATH}" 2>/dev/null || true

    "${BIN_PATH}/helmctl" config init "${HELMD_TOML}" || abort "Error: 生成默认 ${HELMD_TOML} 失败"
    ui_print "  -> 已生成默认配置 ${HELMD_TOML}"
    [ -f "${HELM_PATH}/block.list" ] || echo "com.mobiletools.systemhelper" > "${HELM_PATH}/block.list"
    cp -f "${CONFIG_YAML}" "${MODPATH}/default_config.yaml"
else
    ui_print "- 检测到已有 Helm 配置，执行原子无损二进制升级..."
    /system/bin/mkdir -p "${BIN_PATH}" "${HELM_PATH}/run" "${CLASH_DIR}/proxies" "${CLASH_DIR}/etc" "${CLASH_DIR}/rules"
    # 采用同目录临时文件 + mv 原子替换 inode：彻底规避 ETXTBSY，且无需在重启前强杀运行中的核心导致断网
    atomic_install_bin "${MODPATH}/helm/bin/helmd" "${BIN_PATH}/helmd"
    ln -sf "helmd" "${BIN_PATH}/helmctl"
    if [ -f "${MODPATH}/helm/bin/clash" ]; then
        atomic_install_bin "${MODPATH}/helm/bin/clash" "${BIN_PATH}/clash"
    fi
    if [ -f "${MODPATH}/helm/bin/meow" ]; then
        atomic_install_bin "${MODPATH}/helm/bin/meow" "${BIN_PATH}/meow"
        ui_print "  -> 已原子更新实验性内核 meow"
    fi
    if [ -f "${HELMD_TOML}" ] && [ ! -x "${BIN_PATH}/meow" ] && grep -Eq '^[[:space:]]*engine[[:space:]]*=[[:space:]]*"meow"' "${HELMD_TOML}"; then
        ui_print "! 警告：helmd.toml 当前配置为 meow，但未检测到 ${BIN_PATH}/meow，重启后 helmd 将自动回退至 mihomo"
    fi
    chcon -R u:object_r:system_file:s0 "${BIN_PATH}" 2>/dev/null || true

    [ -f "${HELMD_TOML}" ] || "${BIN_PATH}/helmctl" config init "${HELMD_TOML}" || abort "Error: 补建 ${HELMD_TOML} 失败"
    [ -f "${CONFIG_YAML}" ] || cp -f "${MODPATH}/helm/clash/config.yaml" "${CONFIG_YAML}"
    [ -f "${HELM_PATH}/block.list" ] || cp -f "${MODPATH}/helm/block.list" "${HELM_PATH}/block.list"
    [ -f "${HOSTS_FILE}" ] || cp -f "${MODPATH}/helm/clash/etc/hosts" "${HOSTS_FILE}" 2>/dev/null || true
    [ -f "${CLASH_DIR}/etc/dynamic_direct.list" ] || cp -f "${MODPATH}/helm/clash/etc/dynamic_direct.list" "${CLASH_DIR}/etc/dynamic_direct.list" 2>/dev/null || true
    [ -f "${CLASH_DIR}/etc/dynamic_proxy.list" ] || cp -f "${MODPATH}/helm/clash/etc/dynamic_proxy.list" "${CLASH_DIR}/etc/dynamic_proxy.list" 2>/dev/null || true
    [ -f "${CLASH_DIR}/etc/permanent_direct.list" ] || cp -f "${MODPATH}/helm/clash/etc/permanent_direct.list" "${CLASH_DIR}/etc/permanent_direct.list" 2>/dev/null || true
    [ -f "${CLASH_DIR}/etc/permanent_proxy.list" ] || cp -f "${MODPATH}/helm/clash/etc/permanent_proxy.list" "${CLASH_DIR}/etc/permanent_proxy.list" 2>/dev/null || true
    cp -f "${MODPATH}/helm/clash/config.yaml" "${MODPATH}/default_config.yaml"
    rm -rf "${MODPATH}/helm"
    ui_print "  -> 已无损保留现有 helmd.toml / config.yaml / 规则与订阅"
fi

APK_PKG="com.helm.app"
BUNDLED_APK="${MODPATH}/app/Helm.apk"
if [ -f "${BUNDLED_APK}" ]; then
    ui_print "- 检测到内置 Helm App，开始静默安装并执行 Root 双因子自动绑定..."
    apk_size="$(wc -c < "${BUNDLED_APK}" | tr -d '[:space:]')"
    install_ok=false
    if [ -n "${apk_size}" ] && [ "${apk_size}" -gt 0 ] 2>/dev/null; then
        if cmd package install -r --user 0 -i com.android.shell -S "${apk_size}" < "${BUNDLED_APK}" >/dev/null 2>&1; then
            install_ok=true
        elif pm install -r --user 0 -S "${apk_size}" < "${BUNDLED_APK}" >/dev/null 2>&1; then
            install_ok=true
        fi
    fi

    if [ -f "${HELMD_TOML}" ]; then
        if "${BIN_PATH}/helmctl" config bind-apk "${HELMD_TOML}" --package "${APK_PKG}" --apk "${BUNDLED_APK}" >/dev/null 2>&1; then
            ui_print "  -> 已通过 Root 完成双因子自动绑定 (${APK_PKG} + APK 签名 SHA-256)"
        else
            ui_print "! 警告：APK 双因子自动绑定失败，请在 App 配置页手动完成绑定"
        fi
    fi

    if [ "${install_ok}" = "true" ]; then
        ui_print "  -> Helm App 安装完成"
    else
        cp -f "${BUNDLED_APK}" "${HELM_PATH}/Helm.apk" 2>/dev/null || true
        chmod 0644 "${HELM_PATH}/Helm.apk" 2>/dev/null || true
        ui_print "! 警告：静默安装 Helm App 未成功（可能与旧版签名冲突或被系统拦截）"
        ui_print "  -> 已保留安装包至 ${HELM_PATH}/Helm.apk，可卸载旧版后手动安装"
    fi
    rm -rf "${MODPATH}/app"
fi

if [ -f "${HELMD_TOML}" ]; then
    if ! "${BIN_PATH}/helmctl" config validate "${HELMD_TOML}" --clash "${CONFIG_YAML}" >/dev/null 2>&1; then
        ui_print "! 警告：现有配置预检未通过，请重启后在 Helm App 诊断页检查配置审计详情"
    fi
fi

mv -f "${MODPATH}/Helm_service.sh" "${service_dir}/Helm_service.sh" || abort "Error: 安装开机脚本失败"
rm -f "${legacy_service_dir}/Helm_service.sh" 2>/dev/null || true

set_perm_recursive "${MODPATH}" 0 0 0755 0644
set_perm_recursive "${HELM_PATH}" 0 3005 0755 0644
[ -f "${HELMD_TOML}" ] && set_perm "${HELMD_TOML}" 0 3005 0640
[ -f "${CONFIG_YAML}" ] && set_perm "${CONFIG_YAML}" 0 3005 0640
[ -f "${CLASH_DIR}/etc/dynamic_direct.list" ] && set_perm "${CLASH_DIR}/etc/dynamic_direct.list" 0 3005 0640
[ -f "${CLASH_DIR}/etc/dynamic_proxy.list" ] && set_perm "${CLASH_DIR}/etc/dynamic_proxy.list" 0 3005 0640
[ -f "${CLASH_DIR}/etc/permanent_direct.list" ] && set_perm "${CLASH_DIR}/etc/permanent_direct.list" 0 3005 0640
[ -f "${CLASH_DIR}/etc/permanent_proxy.list" ] && set_perm "${CLASH_DIR}/etc/permanent_proxy.list" 0 3005 0640
[ -d "${HELM_PATH}/run" ] && set_perm_recursive "${HELM_PATH}/run" 0 3005 0750 0640
[ -d "${CLASH_DIR}/proxies" ] && set_perm_recursive "${CLASH_DIR}/proxies" 0 3005 0750 0640
set_perm_recursive "${BIN_PATH}" 0 0 0755 0755
[ -f "${BIN_PATH}/clash" ] && set_perm "${BIN_PATH}/clash" 0 3005 0755
[ -f "${BIN_PATH}/meow" ] && set_perm "${BIN_PATH}/meow" 0 3005 0755
set_perm "${service_dir}/Helm_service.sh" 0 0 0700
chcon -R u:object_r:system_file:s0 "${BIN_PATH}" 2>/dev/null || true

rm -f "${MODPATH}/customize.sh"
ui_print "- Helm v8.2 (Rust Core) 安装完成，重启后生效！"
