#!/system/bin/sh
# Surfing v8 极简纯净安装/升级壳（Magisk / KernelSU / APatch）
# 无任何旧版 v7 Shell 迁移逻辑与阻塞等待：全新安装自动生成默认 surfd.toml，升级仅更新二进制并无损保留用户配置。

SKIPUNZIP=1
ASH_STANDALONE=1
MIN_KSU_VER=10670
KSU_DIR_VER=10683

BOX_BLL_PATH="/data/adb/box_bll"
BIN_PATH="${BOX_BLL_PATH}/bin"
CLASH_DIR="${BOX_BLL_PATH}/clash"
CONFIG_YAML="${CLASH_DIR}/config.yaml"
SURFD_TOML="${BOX_BLL_PATH}/surfd.toml"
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

if [ ! -d "${BOX_BLL_PATH}" ]; then
    ui_print "- 全新安装 Surfing v8 (Rust Core)..."
    mv "${MODPATH}/box_bll" /data/adb/ || abort "Error: 初始化 ${BOX_BLL_PATH} 失败"
    /system/bin/mkdir -p "${BOX_BLL_PATH}/run" "${CLASH_DIR}/proxies" "${CLASH_DIR}/etc" "${CLASH_DIR}/rules"
    chmod 0755 "${BIN_PATH}/surfd" || abort "Error: 设置 surfd 权限失败"
    ln -sf "surfd" "${BIN_PATH}/surfctl"
    [ -f "${BIN_PATH}/clash" ] && chmod 0755 "${BIN_PATH}/clash"
    [ -f "${BIN_PATH}/meow" ] && chmod 0755 "${BIN_PATH}/meow"
    chcon -R u:object_r:system_file:s0 "${BIN_PATH}" 2>/dev/null || true

    "${BIN_PATH}/surfctl" config init "${SURFD_TOML}" || abort "Error: 生成默认 ${SURFD_TOML} 失败"
    ui_print "  -> 已生成默认配置 ${SURFD_TOML}"
    [ -f "${BOX_BLL_PATH}/block.list" ] || echo "com.mobiletools.systemhelper" > "${BOX_BLL_PATH}/block.list"
    cp -f "${CONFIG_YAML}" "${MODPATH}/default_config.yaml"
else
    ui_print "- 检测到已有 Surfing v8 配置，执行原子无损二进制升级..."
    /system/bin/mkdir -p "${BIN_PATH}" "${BOX_BLL_PATH}/run" "${CLASH_DIR}/proxies" "${CLASH_DIR}/etc" "${CLASH_DIR}/rules"
    # 采用同目录临时文件 + mv 原子替换 inode：彻底规避 ETXTBSY，且无需在重启前强杀运行中的核心导致断网
    atomic_install_bin "${MODPATH}/box_bll/bin/surfd" "${BIN_PATH}/surfd"
    ln -sf "surfd" "${BIN_PATH}/surfctl"
    if [ -f "${MODPATH}/box_bll/bin/clash" ]; then
        atomic_install_bin "${MODPATH}/box_bll/bin/clash" "${BIN_PATH}/clash"
    fi
    if [ -f "${MODPATH}/box_bll/bin/meow" ]; then
        atomic_install_bin "${MODPATH}/box_bll/bin/meow" "${BIN_PATH}/meow"
        ui_print "  -> 已原子更新实验性内核 meow"
    fi
    if [ -f "${SURFD_TOML}" ] && [ ! -x "${BIN_PATH}/meow" ] && grep -Eq '^[[:space:]]*engine[[:space:]]*=[[:space:]]*"meow"' "${SURFD_TOML}"; then
        ui_print "! 警告：surfd.toml 当前配置为 meow，但未检测到 ${BIN_PATH}/meow，重启后 surfd 将自动回退至 mihomo"
    fi
    chcon -R u:object_r:system_file:s0 "${BIN_PATH}" 2>/dev/null || true

    [ -f "${SURFD_TOML}" ] || "${BIN_PATH}/surfctl" config init "${SURFD_TOML}" || abort "Error: 补建 ${SURFD_TOML} 失败"
    [ -f "${CONFIG_YAML}" ] || cp -f "${MODPATH}/box_bll/clash/config.yaml" "${CONFIG_YAML}"
    [ -f "${BOX_BLL_PATH}/block.list" ] || cp -f "${MODPATH}/box_bll/block.list" "${BOX_BLL_PATH}/block.list"
    [ -f "${HOSTS_FILE}" ] || cp -f "${MODPATH}/box_bll/clash/etc/hosts" "${HOSTS_FILE}" 2>/dev/null || true
    [ -f "${CLASH_DIR}/etc/dynamic_direct.list" ] || cp -f "${MODPATH}/box_bll/clash/etc/dynamic_direct.list" "${CLASH_DIR}/etc/dynamic_direct.list" 2>/dev/null || true
    [ -f "${CLASH_DIR}/etc/dynamic_proxy.list" ] || cp -f "${MODPATH}/box_bll/clash/etc/dynamic_proxy.list" "${CLASH_DIR}/etc/dynamic_proxy.list" 2>/dev/null || true
    cp -f "${MODPATH}/box_bll/clash/config.yaml" "${MODPATH}/default_config.yaml"
    rm -rf "${MODPATH}/box_bll"
    ui_print "  -> 已无损保留现有 surfd.toml / config.yaml / 规则与订阅"
fi

APK_PKG="com.surfing.app"
BUNDLED_APK="${MODPATH}/app/Surfing.apk"
if [ -f "${BUNDLED_APK}" ]; then
    ui_print "- 检测到内置 Surfing App，开始静默安装并执行 Root 双因子自动绑定..."
    apk_size="$(wc -c < "${BUNDLED_APK}" | tr -d '[:space:]')"
    install_ok=false
    if [ -n "${apk_size}" ] && [ "${apk_size}" -gt 0 ] 2>/dev/null; then
        if cmd package install -r --user 0 -i com.android.shell -S "${apk_size}" < "${BUNDLED_APK}" >/dev/null 2>&1; then
            install_ok=true
        elif pm install -r --user 0 -S "${apk_size}" < "${BUNDLED_APK}" >/dev/null 2>&1; then
            install_ok=true
        fi
    fi

    if [ -f "${SURFD_TOML}" ]; then
        if "${BIN_PATH}/surfctl" config bind-apk "${SURFD_TOML}" --package "${APK_PKG}" --apk "${BUNDLED_APK}" >/dev/null 2>&1; then
            ui_print "  -> 已通过 Root 完成双因子自动绑定 (${APK_PKG} + APK 签名 SHA-256)"
        else
            ui_print "! 警告：APK 双因子自动绑定失败，请在 App 配置页手动完成绑定"
        fi
    fi

    if [ "${install_ok}" = "true" ]; then
        ui_print "  -> Surfing App 安装完成"
    else
        cp -f "${BUNDLED_APK}" "${BOX_BLL_PATH}/Surfing.apk" 2>/dev/null || true
        chmod 0644 "${BOX_BLL_PATH}/Surfing.apk" 2>/dev/null || true
        ui_print "! 警告：静默安装 Surfing App 未成功（可能与旧版签名冲突或被系统拦截）"
        ui_print "  -> 已保留安装包至 ${BOX_BLL_PATH}/Surfing.apk，可卸载旧版后手动安装"
    fi
    rm -rf "${MODPATH}/app"
fi

if [ -f "${SURFD_TOML}" ]; then
    if ! "${BIN_PATH}/surfctl" config validate "${SURFD_TOML}" --clash "${CONFIG_YAML}" >/dev/null 2>&1; then
        ui_print "! 警告：现有配置预检未通过，请重启后在 Surfing App 诊断页检查配置审计详情"
    fi
fi

mv -f "${MODPATH}/Surfing_service.sh" "${service_dir}/Surfing_service.sh" || abort "Error: 安装开机脚本失败"
rm -f "${legacy_service_dir}/Surfing_service.sh" 2>/dev/null || true

set_perm_recursive "${MODPATH}" 0 0 0755 0644
set_perm_recursive "${BOX_BLL_PATH}" 0 3005 0755 0644
[ -f "${SURFD_TOML}" ] && set_perm "${SURFD_TOML}" 0 3005 0640
[ -f "${CONFIG_YAML}" ] && set_perm "${CONFIG_YAML}" 0 3005 0640
[ -f "${CLASH_DIR}/etc/dynamic_direct.list" ] && set_perm "${CLASH_DIR}/etc/dynamic_direct.list" 0 3005 0640
[ -f "${CLASH_DIR}/etc/dynamic_proxy.list" ] && set_perm "${CLASH_DIR}/etc/dynamic_proxy.list" 0 3005 0640
[ -d "${BOX_BLL_PATH}/run" ] && set_perm_recursive "${BOX_BLL_PATH}/run" 0 3005 0750 0640
[ -d "${CLASH_DIR}/proxies" ] && set_perm_recursive "${CLASH_DIR}/proxies" 0 3005 0750 0640
set_perm_recursive "${BIN_PATH}" 0 0 0755 0755
[ -f "${BIN_PATH}/clash" ] && set_perm "${BIN_PATH}/clash" 0 3005 0755
[ -f "${BIN_PATH}/meow" ] && set_perm "${BIN_PATH}/meow" 0 3005 0755
set_perm "${service_dir}/Surfing_service.sh" 0 0 0700
chcon -R u:object_r:system_file:s0 "${BIN_PATH}" 2>/dev/null || true

rm -f "${MODPATH}/customize.sh"
ui_print "- Surfing v8 (Rust Core) 安装完成，重启后生效！"
