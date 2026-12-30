#!/usr/bin/env bash
# Surfing v8 刷机包组装脚本（一体化打包 Rust surfd + mihomo + 个人签名 Surfing App APK）
# - 集成静态交叉编译产物 surfd（aarch64-unknown-linux-musl）
# - 默认编译并用本地个人 keystore 签名 Android Release APK，打入包内 app/Surfing.apk
# - 彻底移除 webroot/、Zashboard、外部 curl 与旧版 SurfingTile.zip
# - 支持 --skip-download、--mihomo-bin <path>、--with-meow、--meow-bin <path>、--apk <path>、--no-apk、--keystore <path>、--ks-pass-file <path>

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
DIST_DIR="${REPO_ROOT}/dist"
BUILD_TS="${BUILD_TS:-$(date +%Y%m%d_%H%M%S)}"
STAGE_DIR="$(mktemp -d -t surfing_pkg.XXXXXX)"
trap 'rm -rf "${STAGE_DIR}"' EXIT

if [ -f "${HOME}/dev-env/env.sh" ]; then
    # shellcheck disable=SC1091
    source "${HOME}/dev-env/env.sh"
fi

SKIP_DOWNLOAD=false
MIHOMO_LOCAL_BIN=""
WITH_MEOW=false
MEOW_LOCAL_BIN=""
APK_LOCAL_BIN=""
NO_APK=false
KEYSTORE_PATH="${SURFING_KEYSTORE:-${REPO_ROOT}/.gemini-task/signing/surfing_release.jks}"
KS_PASS_FILE="${SURFING_KS_PASS_FILE:-${REPO_ROOT}/.gemini-task/signing/keystore.pass}"
IS_ALPHA="${isAlpha:-true}"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --skip-download)
            SKIP_DOWNLOAD=true
            shift
            ;;
        --mihomo-bin)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                echo "错误：--mihomo-bin 需要指定本地二进制路径" >&2
                exit 1
            fi
            MIHOMO_LOCAL_BIN="$2"
            shift 2
            ;;
        --with-meow)
            WITH_MEOW=true
            shift
            ;;
        --meow-bin)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                echo "错误：--meow-bin 需要指定本地二进制路径" >&2
                exit 1
            fi
            WITH_MEOW=true
            MEOW_LOCAL_BIN="$2"
            shift 2
            ;;
        --apk)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                echo "错误：--apk 需要指定已签名 APK 路径" >&2
                exit 1
            fi
            APK_LOCAL_BIN="$2"
            shift 2
            ;;
        --no-apk)
            NO_APK=true
            shift
            ;;
        --keystore)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                echo "错误：--keystore 需要指定 keystore 路径" >&2
                exit 1
            fi
            KEYSTORE_PATH="$2"
            shift 2
            ;;
        --ks-pass-file)
            if [ "$#" -lt 2 ] || [ -z "$2" ]; then
                echo "错误：--ks-pass-file 需要指定密码文件路径" >&2
                exit 1
            fi
            KS_PASS_FILE="$2"
            shift 2
            ;;
        --release)
            IS_ALPHA=false
            shift
            ;;
        *)
            echo "未知参数：$1" >&2
            exit 1
            ;;
    esac
done

find_sdk_tool() {
    local tool="$1"
    if command -v "${tool}" >/dev/null 2>&1; then
        command -v "${tool}"
        return 0
    fi
    local sdk_root="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-${HOME}/dev-env/android/sdk}}"
    if [ -d "${sdk_root}/build-tools" ]; then
        local found
        found="$(find "${sdk_root}/build-tools" -maxdepth 2 -type f -name "${tool}" 2>/dev/null | sort -V | tail -n 1)"
        if [ -n "${found}" ] && [ -x "${found}" ]; then
            echo "${found}"
            return 0
        fi
    fi
    return 1
}

echo "==> 1/5 编译并验证 Rust 静态产物 (aarch64-unknown-linux-musl)"
"${REPO_ROOT}/rust/scripts/build-musl.sh"
SURFD_BIN="${REPO_ROOT}/rust/target/aarch64-unknown-linux-musl/release/surfd"

echo "==> 2/5 组装极薄模块骨架（无 webroot / 无 Zashboard / 无 curl / 无 SurfingTile）"
mkdir -p "${STAGE_DIR}/META-INF/com/google/android"
mkdir -p "${STAGE_DIR}/box_bll/bin"
mkdir -p "${STAGE_DIR}/box_bll/clash"
mkdir -p "${DIST_DIR}"

cp -f "${REPO_ROOT}/META-INF/com/google/android/update-binary" "${STAGE_DIR}/META-INF/com/google/android/"
cp -f "${REPO_ROOT}/META-INF/com/google/android/updater-script" "${STAGE_DIR}/META-INF/com/google/android/"
cp -f "${REPO_ROOT}/LICENSE" "${STAGE_DIR}/"
cp -f "${REPO_ROOT}/module/module.prop" "${STAGE_DIR}/"
cp -f "${REPO_ROOT}/module/customize.sh" "${STAGE_DIR}/"
cp -f "${REPO_ROOT}/module/Surfing_service.sh" "${STAGE_DIR}/"
cp -f "${REPO_ROOT}/module/uninstall.sh" "${STAGE_DIR}/"
cp -f "${REPO_ROOT}/module/sepolicy.rule" "${STAGE_DIR}/"
cp -f "${REPO_ROOT}/box_bll/block.list" "${STAGE_DIR}/box_bll/"
cp -a "${REPO_ROOT}/box_bll/clash/." "${STAGE_DIR}/box_bll/clash/"
rm -rf "${STAGE_DIR}/box_bll/clash/webroot"

cp -f "${SURFD_BIN}" "${STAGE_DIR}/box_bll/bin/surfd"
chmod 0755 "${STAGE_DIR}/box_bll/bin/surfd"

echo "==> 3/5 准备个人签名 Surfing App APK"
if [ "${NO_APK}" = "true" ]; then
    echo "已跳过内置 APK（--no-apk）"
else
    APKSIGNER_BIN="$(find_sdk_tool apksigner || true)"
    if [ -n "${APK_LOCAL_BIN}" ]; then
        [ -f "${APK_LOCAL_BIN}" ] || { echo "错误：指定的 APK 不存在：${APK_LOCAL_BIN}" >&2; exit 1; }
        FINAL_APK="${APK_LOCAL_BIN}"
        echo "使用指定已签名 APK：${FINAL_APK}"
    else
        ZIPALIGN_BIN="$(find_sdk_tool zipalign || true)"
        [ -n "${ZIPALIGN_BIN}" ] || { echo "错误：未找到 zipalign，请检查 Android SDK build-tools" >&2; exit 1; }
        [ -n "${APKSIGNER_BIN}" ] || { echo "错误：未找到 apksigner，请检查 Android SDK build-tools" >&2; exit 1; }
        [ -f "${KEYSTORE_PATH}" ] || { echo "错误：未找到个人签名 keystore：${KEYSTORE_PATH}（可通过 --keystore 或 --apk 指定）" >&2; exit 1; }
        [ -f "${KS_PASS_FILE}" ] || { echo "错误：未找到 keystore 密码文件：${KS_PASS_FILE}（可通过 --ks-pass-file 指定）" >&2; exit 1; }

        app_ver="$(grep -E 'versionName\s*=' "${REPO_ROOT}/android/app/build.gradle.kts" | head -n 1 | sed -E 's/.*"([^"]+)".*/\1/')"
        [ -n "${app_ver}" ] || app_ver="8.0.1"

        echo "编译 Android Release APK (v${app_ver})..."
        if [ -x "${REPO_ROOT}/android/gradlew" ]; then
            (cd "${REPO_ROOT}/android" && ./gradlew :app:assembleRelease)
        elif command -v gradle >/dev/null 2>&1; then
            (cd "${REPO_ROOT}/android" && gradle :app:assembleRelease)
        else
            echo "错误：未找到 gradle / gradlew，无法编译 Android APK" >&2
            exit 1
        fi

        UNSIGNED_APK="${REPO_ROOT}/android/app/build/outputs/apk/release/app-release-unsigned.apk"
        [ -f "${UNSIGNED_APK}" ] || { echo "错误：未找到编译产物：${UNSIGNED_APK}" >&2; exit 1; }

        ALIGNED_APK="${STAGE_DIR}/app-release-aligned.apk"
        FINAL_APK="${DIST_DIR}/Surfing_${app_ver}_${BUILD_TS}.apk"
        rm -f "${FINAL_APK}"

        "${ZIPALIGN_BIN}" -p -f 4 "${UNSIGNED_APK}" "${ALIGNED_APK}"
        "${APKSIGNER_BIN}" sign \
            --v2-signing-enabled true \
            --v3-signing-enabled true \
            --ks "${KEYSTORE_PATH}" \
            --ks-pass "file:${KS_PASS_FILE}" \
            --out "${FINAL_APK}" \
            "${ALIGNED_APK}"
        rm -f "${ALIGNED_APK}" "${FINAL_APK}.idsig"
        echo "已产出个人签名 APK：${FINAL_APK}"
    fi

    if [ -n "${APKSIGNER_BIN}" ]; then
        "${APKSIGNER_BIN}" verify --print-certs "${FINAL_APK}" | grep -E 'Signer #1 certificate (DN|SHA-256)' || true
    fi

    mkdir -p "${STAGE_DIR}/app"
    cp -f "${FINAL_APK}" "${STAGE_DIR}/app/Surfing.apk"
    chmod 0644 "${STAGE_DIR}/app/Surfing.apk"
fi

echo "==> 4/5 准备代理内核 (mihomo / 可选 meow)"
if [ -n "${MIHOMO_LOCAL_BIN}" ]; then
    [ -f "${MIHOMO_LOCAL_BIN}" ] || { echo "错误：指定的 mihomo 核心不存在：${MIHOMO_LOCAL_BIN}" >&2; exit 1; }
    if ! file "${MIHOMO_LOCAL_BIN}" | grep -qiE 'ELF 64-bit.*(ARM aarch64|aarch64)'; then
        echo "错误：指定的 mihomo 核心不是 ARM64 ELF 可执行文件：${MIHOMO_LOCAL_BIN}" >&2
        exit 1
    fi
    cp -f "${MIHOMO_LOCAL_BIN}" "${STAGE_DIR}/box_bll/bin/clash"
    chmod 0755 "${STAGE_DIR}/box_bll/bin/clash"
    echo "已注入本地 mihomo 核心：${MIHOMO_LOCAL_BIN}"
elif [ "${SKIP_DOWNLOAD}" = "true" ]; then
    echo "已跳过 mihomo 下载（--skip-download，仅用于离线结构验证）"
else
    MIHOMO_API="https://api.github.com/repos/MetaCubeX/mihomo/releases/latest"
    MIHOMO_BASE="https://github.com/MetaCubeX/mihomo/releases/download"
    MIHOMO_NAME="mihomo-android-arm64-v8"
    AUTH_ARGS=()
    if [ -n "${GITHUB_TOKEN:-}" ]; then
        AUTH_ARGS=(-H "Authorization: token ${GITHUB_TOKEN}")
    fi
    latest_version=$(curl -fsSL --retry 3 "${AUTH_ARGS[@]}" "${MIHOMO_API}" \
        | grep '"tag_name":' | head -n 1 \
        | sed -E 's/.*"tag_name": *"([^"]+)".*/\1/')
    [ -n "${latest_version}" ] || { echo "获取 Mihomo 最新版本失败" >&2; exit 1; }
    echo "拉取 Mihomo ${latest_version}..."
    curl -fL --retry 3 "${MIHOMO_BASE}/${latest_version}/${MIHOMO_NAME}-${latest_version}.gz" \
        | gunzip -c > "${STAGE_DIR}/box_bll/bin/clash"
    chmod 0755 "${STAGE_DIR}/box_bll/bin/clash"
fi

if [ "${WITH_MEOW}" = "true" ]; then
    resolved_meow_bin="${MEOW_LOCAL_BIN}"
    if [ -z "${resolved_meow_bin}" ] && [ -n "${MEOW_BIN:-}" ]; then
        resolved_meow_bin="${MEOW_BIN}"
    fi
    if [ -z "${resolved_meow_bin}" ] && [ -f "${REPO_ROOT}/.gemini-task/bin/meow" ]; then
        resolved_meow_bin="${REPO_ROOT}/.gemini-task/bin/meow"
    fi

    if [ -n "${resolved_meow_bin}" ]; then
        [ -f "${resolved_meow_bin}" ] || { echo "错误：指定的 meow 核心不存在：${resolved_meow_bin}" >&2; exit 1; }
        if ! file "${resolved_meow_bin}" | grep -qiE 'ELF 64-bit.*(ARM aarch64|aarch64)'; then
            echo "错误：指定的 meow 核心不是 ARM64 ELF 可执行文件：${resolved_meow_bin}" >&2
            exit 1
        fi
        cp -f "${resolved_meow_bin}" "${STAGE_DIR}/box_bll/bin/meow"
        chmod 0755 "${STAGE_DIR}/box_bll/bin/meow"
        echo "已注入本地实验性 meow 核心：${resolved_meow_bin} ($(ls -lh "${resolved_meow_bin}" | awk '{print $5}'))"
    elif [ "${SKIP_DOWNLOAD}" = "true" ]; then
        echo "已跳过 meow 下载（--skip-download，仅用于离线结构验证）"
    elif [ -n "${MEOW_BIN_URL:-}" ]; then
        echo "拉取实验性 meow 核心：${MEOW_BIN_URL}..."
        if echo "${MEOW_BIN_URL}" | grep -qiE '\.gz$'; then
            curl -fL --retry 3 "${MEOW_BIN_URL}" | gunzip -c > "${STAGE_DIR}/box_bll/bin/meow"
        else
            curl -fL --retry 3 "${MEOW_BIN_URL}" -o "${STAGE_DIR}/box_bll/bin/meow"
        fi
        if ! file "${STAGE_DIR}/box_bll/bin/meow" | grep -qiE 'ELF 64-bit.*(ARM aarch64|aarch64)'; then
            echo "错误：拉取的 meow 核心不是 ARM64 ELF 可执行文件" >&2
            exit 1
        fi
        chmod 0755 "${STAGE_DIR}/box_bll/bin/meow"
    else
        echo "错误：已启用 --with-meow 但未找到 meow 二进制，请通过 --meow-bin <path> 或 MEOW_BIN_URL 指定" >&2
        exit 1
    fi
fi

echo "==> 5/5 打包刷机 ZIP"
base_ver=$(grep '^version=' "${STAGE_DIR}/module.prop" | cut -d'=' -f2- | sed 's/ (.*//')
short_hash=$(git -C "${REPO_ROOT}" rev-parse --short=7 HEAD)
dirty_suffix=""
if [ -n "$(git -C "${REPO_ROOT}" status --porcelain 2>/dev/null)" ]; then
    dirty_suffix="-dirty"
fi

if [ "${IS_ALPHA}" = "true" ]; then
    new_ver="${base_ver} (v8-${short_hash}${dirty_suffix})"
    out_zip="${DIST_DIR}/Surfing_v8_${short_hash}${dirty_suffix}_${BUILD_TS}.zip"
else
    new_ver="${base_ver} (release-${short_hash}${dirty_suffix})"
    out_zip="${DIST_DIR}/Surfing_${base_ver}_release_${BUILD_TS}.zip"
fi

awk -v v="${new_ver}" 'BEGIN{FS=OFS="="} $1=="version"{$2=v} {print}' \
    "${STAGE_DIR}/module.prop" > "${STAGE_DIR}/module.prop.tmp"
mv -f "${STAGE_DIR}/module.prop.tmp" "${STAGE_DIR}/module.prop"

rm -f "${out_zip}"
(cd "${STAGE_DIR}" && zip -r -q -o -X "${out_zip}" ./*)

echo "==> 刷机包构建完成：${out_zip}"
ls -lh "${out_zip}"
echo "==> 包内顶层与关键条目校验："
unzip -l "${out_zip}" | grep -E 'module\.prop|customize\.sh|Surfing_service\.sh|uninstall\.sh|sepolicy\.rule|box_bll/bin/|app/Surfing\.apk|webroot|SurfingTile|curl' || true
