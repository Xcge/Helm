//! UDS 对端身份提取（Linux `SO_PEERCRED`）与最小权限鉴权器。

use std::os::unix::net::UnixStream;

use surf_config::IpcConfig;
use surf_net::uid::ANDROID_PER_USER_RANGE;
use surf_net::PackageUidCache;

use crate::apk_cert::{normalize_sha256_hex, ApkCertCache};

/// 连接对端的内核级进程凭据。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerIdentity {
    pub pid: Option<u32>,
    pub uid: u32,
    pub gid: u32,
}

impl PeerIdentity {
    /// 表示本地 root / stdio 通道身份。
    pub fn local_root() -> Self {
        Self {
            pid: Some(std::process::id()),
            uid: 0,
            gid: 0,
        }
    }
}

/// 从已建立的 Unix Domain Socket 提取对端凭据（Linux 走内核 `SO_PEERCRED`，零 `unsafe`）。
#[cfg(target_os = "linux")]
pub fn extract_peer_identity(stream: &UnixStream) -> Result<PeerIdentity, String> {
    let cred = rustix::net::sockopt::socket_peercred(stream)
        .map_err(|e| format!("读取 SO_PEERCRED 失败：{e}"))?;
    Ok(PeerIdentity {
        pid: Some(cred.pid.as_raw_nonzero().get() as u32),
        uid: cred.uid.as_raw(),
        gid: cred.gid.as_raw(),
    })
}

/// 非 Linux 平台（macOS 本地测试）回退为当前进程 UID/GID。
#[cfg(not(target_os = "linux"))]
pub fn extract_peer_identity(_stream: &UnixStream) -> Result<PeerIdentity, String> {
    Ok(PeerIdentity {
        pid: Some(std::process::id()),
        uid: rustix::process::getuid().as_raw(),
        gid: rustix::process::getgid().as_raw(),
    })
}

/// 校验对端是否有权调用 `surfd` 控制接口。
///
/// 规则：
/// 1. `uid == 0`（root，供 `surfctl` 与 KSU/Magisk 脚本）始终放行；
/// 2. 非 root 时，检查 `uid % 100_000` 是否属于 `ipc.allowed_apk_packages` 中任一已安装包；
/// 3. 若 `ipc.allowed_apk_cert_sha256` 非空，还必须验证对应 APK 的 v2/v3 签名证书 SHA-256
///    命中白名单（Fail-Closed：读取/解析失败或证书不匹配一律拒绝）。
pub fn authorize_peer(
    peer: &PeerIdentity,
    ipc_cfg: &IpcConfig,
    pkg_cache: &PackageUidCache,
    cert_cache: &mut ApkCertCache,
) -> Result<(), String> {
    if peer.uid == 0 {
        return Ok(());
    }

    let app_id = peer.uid % ANDROID_PER_USER_RANGE;
    let matched_pkgs: Vec<&str> = ipc_cfg
        .allowed_apk_packages
        .iter()
        .filter(|pkg| pkg_cache.app_id(pkg) == Some(app_id))
        .map(String::as_str)
        .collect();

    if matched_pkgs.is_empty() {
        return Err(format!(
            "拒绝未授权的对端 UID {}（app_id={}，pid={:?}）访问 surfd.sock",
            peer.uid, app_id, peer.pid
        ));
    }

    // 未配置证书指纹白名单时向后兼容，仅校验包名 UID
    if ipc_cfg.allowed_apk_cert_sha256.is_empty() {
        return Ok(());
    }

    let allowed_certs: Vec<String> = ipc_cfg
        .allowed_apk_cert_sha256
        .iter()
        .filter_map(|raw| normalize_sha256_hex(raw))
        .collect();
    if allowed_certs.is_empty() {
        return Err(
            "配置了 ipc.allowed_apk_cert_sha256 但不含任何合法 64 位 SHA-256 指纹，拒绝放行"
                .to_string(),
        );
    }

    let mut last_err = None;
    for pkg in matched_pkgs {
        match cert_cache.get_cert_sha256s(pkg) {
            Ok(apk_certs) => {
                if apk_certs.iter().any(|c| allowed_certs.contains(c)) {
                    return Ok(());
                }
                last_err = Some(format!("包 `{pkg}` 的 APK 签名证书 SHA-256 未命中白名单"));
            }
            Err(e) => {
                last_err = Some(format!("校验包 `{pkg}` 签名证书失败：{e}"));
            }
        }
    }

    Err(last_err.unwrap_or_else(|| {
        format!(
            "拒绝证书校验未通过的对端 UID {}（app_id={}）",
            peer.uid, app_id
        )
    }))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::tempdir;

    use super::*;
    use crate::apk_cert::{build_synthetic_signed_apk, extract_apk_cert_sha256s};

    #[test]
    fn allows_root_and_whitelisted_apk_uid_and_rejects_others() {
        let pkg_cache = PackageUidCache::parse(
            "com.surfing.app 10320 0 /data/user/0/com.surfing.app default none 0 1 1 @null\n",
        );
        let ipc = IpcConfig {
            allowed_apk_packages: vec!["com.surfing.app".to_string()],
            ..Default::default()
        };
        let mut cert_cache = ApkCertCache::new();

        // root 始终放行
        assert!(authorize_peer(
            &PeerIdentity::local_root(),
            &ipc,
            &pkg_cache,
            &mut cert_cache
        )
        .is_ok());

        // 白名单 APK（含双开空间 999）放行
        let apk_u0 = PeerIdentity {
            pid: Some(100),
            uid: 10320,
            gid: 10320,
        };
        let apk_u999 = PeerIdentity {
            pid: Some(101),
            uid: 99_910_320,
            gid: 99_910_320,
        };
        assert!(authorize_peer(&apk_u0, &ipc, &pkg_cache, &mut cert_cache).is_ok());
        assert!(authorize_peer(&apk_u999, &ipc, &pkg_cache, &mut cert_cache).is_ok());

        // 未知第三方 App 必须拒绝
        let rogue = PeerIdentity {
            pid: Some(200),
            uid: 10999,
            gid: 10999,
        };
        assert!(authorize_peer(&rogue, &ipc, &pkg_cache, &mut cert_cache).is_err());
    }

    #[test]
    fn enforces_apk_cert_sha256_when_configured_and_fails_closed() {
        let dir = tempdir().unwrap();
        let apk_path = dir.path().join("base.apk");
        let apk_bytes = build_synthetic_signed_apk(0x7109_871a, b"SURFING-OFFICIAL-SIGN-CERT");
        fs::write(&apk_path, apk_bytes).unwrap();
        let real_sha256 = extract_apk_cert_sha256s(&apk_path).unwrap().remove(0);

        // 转为冒号分隔大写格式，测试归一化匹配
        let colon_upper = real_sha256
            .as_bytes()
            .chunks(2)
            .map(|c| std::str::from_utf8(c).unwrap().to_ascii_uppercase())
            .collect::<Vec<_>>()
            .join(":");

        let pkg_cache = PackageUidCache::parse(
            "com.surfing.app 10320 0 /data/user/0/com.surfing.app default none 0 1 1 @null\n",
        );
        let peer = PeerIdentity {
            pid: Some(123),
            uid: 10320,
            gid: 10320,
        };

        let mut cert_cache = ApkCertCache::new();
        cert_cache.set_path_override("com.surfing.app", apk_path);

        // 证书命中 -> 放行
        let ipc_ok = IpcConfig {
            allowed_apk_packages: vec!["com.surfing.app".to_string()],
            allowed_apk_cert_sha256: vec![colon_upper],
            ..Default::default()
        };
        assert!(authorize_peer(&peer, &ipc_ok, &pkg_cache, &mut cert_cache).is_ok());

        // 证书不匹配 -> 拒绝
        let ipc_mismatch = IpcConfig {
            allowed_apk_packages: vec!["com.surfing.app".to_string()],
            allowed_apk_cert_sha256: vec!["0".repeat(64)],
            ..Default::default()
        };
        assert!(authorize_peer(&peer, &ipc_mismatch, &pkg_cache, &mut cert_cache).is_err());

        // APK 不存在 -> Fail-Closed 拒绝
        let mut missing_cache = ApkCertCache::new();
        missing_cache.set_path_override("com.surfing.app", dir.path().join("missing.apk"));
        assert!(authorize_peer(&peer, &ipc_ok, &pkg_cache, &mut missing_cache).is_err());
    }
}
