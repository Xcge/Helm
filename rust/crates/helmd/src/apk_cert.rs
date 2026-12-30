//! 零重型依赖的 Android APK 签名证书 SHA-256 提取器与缓存。
//!
//! Android 12~17 上 `/data/system/packages.xml` 为二进制 ABX 格式且 `dumpsys package`
//! 仅输出签名短哈希；本模块直接解析 APK 文件中的 **APK Signature Scheme v2 / v3 / v3.1**
//! Signing Block，提取 X.509 DER 证书并计算 SHA-256，天然适配 Android 17（强制 v2/v3 签名）
//! 且满足 `unsafe_code = "forbid"`。

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;

use sha2::{Digest, Sha256};

const ZIP_EOCD_SIG: u32 = 0x0605_4b50;
const ZIP_EOCD_MIN_LEN: usize = 22;
const ZIP_MAX_COMMENT_LEN: usize = 65_535;
const APK_SIG_BLOCK_MAGIC: &[u8; 16] = b"APK Sig Block 42";
const APK_SIG_SCHEME_V2_ID: u32 = 0x7109_871a;
const APK_SIG_SCHEME_V3_ID: u32 = 0xf053_68c0;
const APK_SIG_SCHEME_V31_ID: u32 = 0x1b93_ad61;
/// 单次读取 APK Signing Block 的体积上限（4 MiB），防止畸形文件造成 OOM。
const MAX_SIG_BLOCK_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct FileFingerprint {
    dev: u64,
    ino: u64,
    file_len: u64,
    mtime_secs: i64,
    mtime_nsec: i64,
}

#[derive(Debug, Clone)]
struct CachedApkCerts {
    apk_path: PathBuf,
    fingerprint: FileFingerprint,
    cert_sha256s: Vec<String>,
}

/// 按 `(package_name, apk_path, file_len, mtime)` 缓存 APK 签名证书 SHA-256，避免每次 UDS 连接重复读盘。
#[derive(Debug, Default)]
pub struct ApkCertCache {
    entries: BTreeMap<String, CachedApkCerts>,
    /// 供单元测试或特殊环境直接注入包名 -> APK 路径映射，绕过 `pm path`。
    path_overrides: BTreeMap<String, PathBuf>,
}

impl ApkCertCache {
    pub fn new() -> Self {
        Self::default()
    }

    #[cfg(test)]
    pub fn set_path_override(&mut self, package_name: impl Into<String>, path: PathBuf) {
        self.path_overrides.insert(package_name.into(), path);
    }

    /// 获取指定包名安装 APK 的全部签名证书 SHA-256（小写 64 位十六进制）。
    pub fn get_cert_sha256s(&mut self, package_name: &str) -> Result<Vec<String>, String> {
        if let Some(cached) = self.entries.get(package_name) {
            if let Ok(fp) = file_fingerprint(&cached.apk_path) {
                if fp == cached.fingerprint {
                    return Ok(cached.cert_sha256s.clone());
                }
            }
        }

        let apk_path = if let Some(p) = self.path_overrides.get(package_name) {
            p.clone()
        } else {
            resolve_apk_path_via_pm(package_name)?
        };

        let fingerprint = file_fingerprint(&apk_path)
            .map_err(|e| format!("读取 APK 元数据 `{}` 失败：{e}", apk_path.display()))?;
        let cert_sha256s = extract_apk_cert_sha256s(&apk_path)?;

        self.entries.insert(
            package_name.to_string(),
            CachedApkCerts {
                apk_path,
                fingerprint,
                cert_sha256s: cert_sha256s.clone(),
            },
        );
        Ok(cert_sha256s)
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }
}

/// 归一化 SHA-256 十六进制指纹（移除空白、冒号与连字符并转小写），非法则返回 `None`。
pub fn normalize_sha256_hex(input: &str) -> Option<String> {
    let cleaned: String = input
        .chars()
        .filter(|c| !c.is_ascii_whitespace() && *c != ':' && *c != '-')
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if cleaned.len() == 64 && cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
        Some(cleaned)
    } else {
        None
    }
}

/// 从 APK 文件中解析 APK Signature Scheme v2/v3/v3.1 Signing Block，返回去重后的证书 SHA-256 列表。
pub fn extract_apk_cert_sha256s(apk_path: &Path) -> Result<Vec<String>, String> {
    let mut file =
        File::open(apk_path).map_err(|e| format!("打开 APK `{}` 失败：{e}", apk_path.display()))?;
    let file_len = file
        .metadata()
        .map_err(|e| format!("读取 APK 长度失败：{e}"))?
        .len();
    if file_len < (ZIP_EOCD_MIN_LEN as u64) {
        return Err("APK 文件过小，缺少 ZIP EOCD".to_string());
    }

    // 1. 读取文件尾部并定位 ZIP EOCD，提取 Central Directory 偏移量
    let tail_len = file_len.min((ZIP_EOCD_MIN_LEN + ZIP_MAX_COMMENT_LEN) as u64) as usize;
    file.seek(SeekFrom::End(-(tail_len as i64)))
        .map_err(|e| format!("定位 ZIP 尾部失败：{e}"))?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail)
        .map_err(|e| format!("读取 ZIP 尾部失败：{e}"))?;

    let cd_offset = find_central_dir_offset(&tail)? as u64;
    if cd_offset < 32 || cd_offset > file_len {
        return Err(format!("非法 Central Directory 偏移量：{cd_offset}"));
    }

    // 2. 检查 cd_offset 前 24 字节是否为 APK Signing Block 尾部（size_of_block + magic）
    file.seek(SeekFrom::Start(cd_offset - 24))
        .map_err(|e| format!("定位 APK Signing Block 尾部失败：{e}"))?;
    let mut footer = [0u8; 24];
    file.read_exact(&mut footer)
        .map_err(|e| format!("读取 APK Signing Block 尾部失败：{e}"))?;
    if &footer[8..24] != APK_SIG_BLOCK_MAGIC {
        return Err("未找到 APK Signing Block（仅支持 v2/v3/v3.1 签名 APK）".to_string());
    }

    let size_in_footer = read_u64_le(&footer, 0)?;
    if size_in_footer < 24 {
        return Err("APK Signing Block 尾部声明长度非法".to_string());
    }
    let total_block_size = size_in_footer
        .checked_add(8)
        .ok_or_else(|| "APK Signing Block 长度溢出".to_string())?;
    if total_block_size > MAX_SIG_BLOCK_BYTES || total_block_size > cd_offset {
        return Err(format!(
            "APK Signing Block 体积异常：{total_block_size} 字节"
        ));
    }

    // 3. 读取完整 Signing Block 并核对头尾长度一致性
    let block_start = cd_offset - total_block_size;
    file.seek(SeekFrom::Start(block_start))
        .map_err(|e| format!("定位 APK Signing Block 起始处失败：{e}"))?;
    let mut block = vec![0u8; total_block_size as usize];
    file.read_exact(&mut block)
        .map_err(|e| format!("读取 APK Signing Block 失败：{e}"))?;

    let size_in_header = read_u64_le(&block, 0)?;
    if size_in_header != size_in_footer {
        return Err("APK Signing Block 头尾长度不一致".to_string());
    }

    // 4. 遍历 ID-value pairs 提取 v2 / v3 / v3.1 签名块中的 X.509 DER 证书
    let pairs_slice = &block[8..block.len() - 24];
    let certs = parse_sig_block_pairs(pairs_slice)?;
    if certs.is_empty() {
        return Err("APK Signing Block 中未解析到任何有效签名证书".to_string());
    }
    Ok(certs)
}

fn find_central_dir_offset(tail: &[u8]) -> Result<u32, String> {
    if tail.len() < ZIP_EOCD_MIN_LEN {
        return Err("ZIP 尾部不足 22 字节".to_string());
    }
    let max_start = tail.len() - ZIP_EOCD_MIN_LEN;
    for pos in (0..=max_start).rev() {
        if read_u32_le(tail, pos)? == ZIP_EOCD_SIG {
            let comment_len = read_u16_le(tail, pos + 20)? as usize;
            if pos + ZIP_EOCD_MIN_LEN + comment_len == tail.len() {
                return read_u32_le(tail, pos + 16);
            }
        }
    }
    Err("未在 APK 尾部找到有效的 ZIP EOCD 记录".to_string())
}

fn parse_sig_block_pairs(pairs: &[u8]) -> Result<Vec<String>, String> {
    let mut cursor = 0usize;
    let mut digests = BTreeSet::new();

    while cursor < pairs.len() {
        if pairs.len() - cursor < 12 {
            return Err("APK Signing Block ID-value pair 截断".to_string());
        }
        let pair_len = read_u64_le(pairs, cursor)? as usize;
        cursor += 8;
        if pair_len < 4 || pair_len > pairs.len() - cursor {
            return Err("APK Signing Block ID-value pair 长度越界".to_string());
        }
        let id = read_u32_le(pairs, cursor)?;
        let value = &pairs[cursor + 4..cursor + pair_len];
        cursor += pair_len;

        if matches!(
            id,
            APK_SIG_SCHEME_V2_ID | APK_SIG_SCHEME_V3_ID | APK_SIG_SCHEME_V31_ID
        ) {
            extract_certs_from_scheme_block(value, &mut digests)?;
        }
    }

    Ok(digests.into_iter().collect())
}

/// 解析 v2 / v3 / v3.1 方案块：`signers -> signer -> signed_data -> (digests, certificates)`。
fn extract_certs_from_scheme_block(
    scheme_bytes: &[u8],
    out_sha256s: &mut BTreeSet<String>,
) -> Result<(), String> {
    let mut top = scheme_bytes;
    let mut signers = take_len_prefixed(&mut top)?;

    while !signers.is_empty() {
        let mut signer = take_len_prefixed(&mut signers)?;
        let mut signed_data = take_len_prefixed(&mut signer)?;
        // 1. 跳过 digests
        let _digests = take_len_prefixed(&mut signed_data)?;
        // 2. 遍历 certificates（每个条目为 X.509 DER 证书字节）
        let mut certs = take_len_prefixed(&mut signed_data)?;
        while !certs.is_empty() {
            let cert_der = take_len_prefixed(&mut certs)?;
            if !cert_der.is_empty() {
                out_sha256s.insert(sha256_hex(cert_der));
            }
        }
    }
    Ok(())
}

fn take_len_prefixed<'a>(input: &mut &'a [u8]) -> Result<&'a [u8], String> {
    if input.len() < 4 {
        return Err("签名块长度前缀截断".to_string());
    }
    let len = u32::from_le_bytes([input[0], input[1], input[2], input[3]]) as usize;
    let rest = &input[4..];
    if len > rest.len() {
        return Err("签名块字段长度越界".to_string());
    }
    let (head, tail) = rest.split_at(len);
    *input = tail;
    Ok(head)
}

fn resolve_apk_path_via_pm(package_name: &str) -> Result<PathBuf, String> {
    if package_name.is_empty()
        || !package_name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
    {
        return Err(format!("非法包名：`{package_name}`"));
    }

    let output = Command::new("/system/bin/pm")
        .args(["path", package_name])
        .output()
        .map_err(|e| format!("执行 `/system/bin/pm path {package_name}` 失败：{e}"))?;
    if !output.status.success() {
        return Err(format!("`pm path {package_name}` 返回非零退出码"));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let mut paths: Vec<PathBuf> = stdout
        .lines()
        .filter_map(|line| line.trim().strip_prefix("package:"))
        .map(|p| PathBuf::from(p.trim()))
        .collect();

    if paths.is_empty() {
        return Err(format!("未找到已安装包 `{package_name}` 的 APK 路径"));
    }
    // 优先选择 base.apk（split APK 场景下主包承载完整签名与主体）
    let chosen = paths
        .iter()
        .find(|p| p.file_name().and_then(|n| n.to_str()) == Some("base.apk"))
        .cloned()
        .unwrap_or_else(|| paths.remove(0));

    validate_trusted_apk_path(&chosen)?;
    Ok(chosen)
}

/// 校验 APK 位于受信任的 Android 系统/应用安装目录且不可被其他用户写入。
fn validate_trusted_apk_path(path: &Path) -> Result<(), String> {
    const TRUSTED_PREFIXES: &[&str] = &[
        "/data/app/",
        "/system/",
        "/product/",
        "/vendor/",
        "/system_ext/",
        "/apex/",
    ];
    let canon = fs::canonicalize(path)
        .map_err(|e| format!("规范化 APK 路径 `{}` 失败：{e}", path.display()))?;
    let canon_str = canon.to_string_lossy();
    if !TRUSTED_PREFIXES
        .iter()
        .any(|prefix| canon_str.starts_with(prefix))
    {
        return Err(format!("拒绝读取非受信任目录 APK：`{canon_str}`"));
    }
    let meta =
        fs::metadata(&canon).map_err(|e| format!("读取 APK 元数据 `{canon_str}` 失败：{e}"))?;
    if !meta.is_file() || (meta.mode() & 0o002) != 0 {
        return Err(format!(
            "APK 文件权限异常（非普通文件或全局可写）：`{canon_str}`"
        ));
    }
    Ok(())
}

fn file_fingerprint(path: &Path) -> Result<FileFingerprint, std::io::Error> {
    let meta = fs::metadata(path)?;
    Ok(FileFingerprint {
        dev: meta.dev(),
        ino: meta.ino(),
        file_len: meta.len(),
        mtime_secs: meta.mtime(),
        mtime_nsec: meta.mtime_nsec(),
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn read_u16_le(buf: &[u8], offset: usize) -> Result<u16, String> {
    let slice = buf
        .get(offset..offset + 2)
        .ok_or_else(|| "读取 u16 越界".to_string())?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32, String> {
    let slice = buf
        .get(offset..offset + 4)
        .ok_or_else(|| "读取 u32 越界".to_string())?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(buf: &[u8], offset: usize) -> Result<u64, String> {
    let slice = buf
        .get(offset..offset + 8)
        .ok_or_else(|| "读取 u64 越界".to_string())?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

#[cfg(test)]
pub(crate) fn build_synthetic_signed_apk(scheme_id: u32, cert_der: &[u8]) -> Vec<u8> {
    fn len_prefixed(data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + data.len());
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
        out
    }

    // 1. 构造 scheme block：signers -> signer -> signed_data(digests=[], certs=[cert_der])
    let certs = len_prefixed(&len_prefixed(cert_der));
    let digests = len_prefixed(&[]);
    let mut signed_data_body = Vec::new();
    signed_data_body.extend_from_slice(&digests);
    signed_data_body.extend_from_slice(&certs);
    let signer = len_prefixed(&signed_data_body);
    let signers = len_prefixed(&len_prefixed(&signer));

    // 2. 构造 ID-value pair
    let mut pair = Vec::new();
    let pair_len = (4 + signers.len()) as u64;
    pair.extend_from_slice(&pair_len.to_le_bytes());
    pair.extend_from_slice(&scheme_id.to_le_bytes());
    pair.extend_from_slice(&signers);

    // 3. 构造 APK Signing Block
    let size_of_block = (pair.len() + 24) as u64;
    let mut sig_block = Vec::new();
    sig_block.extend_from_slice(&size_of_block.to_le_bytes());
    sig_block.extend_from_slice(&pair);
    sig_block.extend_from_slice(&size_of_block.to_le_bytes());
    sig_block.extend_from_slice(APK_SIG_BLOCK_MAGIC);

    // 4. 构造伪 ZIP 内容 + Signing Block + 空 Central Directory + 合法 22 字节 EOCD
    let mut apk = b"PK\x03\x04dummy-zip-entry".to_vec();
    apk.extend_from_slice(&sig_block);
    let cd_offset = apk.len() as u32;

    let mut eocd = [0u8; ZIP_EOCD_MIN_LEN];
    eocd[0..4].copy_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
    eocd[16..20].copy_from_slice(&cd_offset.to_le_bytes());
    apk.extend_from_slice(&eocd);
    apk
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn extracts_v2_and_v3_certificates_and_computes_sha256() {
        let dir = tempdir().unwrap();
        let fake_cert_v2 = b"FAKE-X509-DER-CERT-V2-PAYLOAD";
        let apk_v2 = dir.path().join("v2.apk");
        fs::write(
            &apk_v2,
            build_synthetic_signed_apk(APK_SIG_SCHEME_V2_ID, fake_cert_v2),
        )
        .unwrap();

        let certs_v2 = extract_apk_cert_sha256s(&apk_v2).expect("应成功提取 v2 证书");
        assert_eq!(certs_v2, vec![sha256_hex(fake_cert_v2)]);

        let fake_cert_v3 = b"FAKE-X509-DER-CERT-V3-PAYLOAD";
        let apk_v3 = dir.path().join("v3.apk");
        fs::write(
            &apk_v3,
            build_synthetic_signed_apk(APK_SIG_SCHEME_V3_ID, fake_cert_v3),
        )
        .unwrap();

        let certs_v3 = extract_apk_cert_sha256s(&apk_v3).expect("应成功提取 v3 证书");
        assert_eq!(certs_v3, vec![sha256_hex(fake_cert_v3)]);
    }

    #[test]
    fn rejects_unsigned_or_corrupted_apk_fail_closed() {
        let dir = tempdir().unwrap();
        let bad = dir.path().join("unsigned.apk");
        // 合法 EOCD 但缺少 APK Sig Block 42
        let mut raw = vec![0u8; 64];
        let mut eocd = [0u8; ZIP_EOCD_MIN_LEN];
        eocd[0..4].copy_from_slice(&ZIP_EOCD_SIG.to_le_bytes());
        eocd[16..20].copy_from_slice(&64u32.to_le_bytes());
        raw.extend_from_slice(&eocd);
        fs::write(&bad, raw).unwrap();

        assert!(extract_apk_cert_sha256s(&bad).is_err());
    }

    #[test]
    fn normalizes_colon_separated_and_uppercase_sha256() {
        let sample = "AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89";
        let norm = normalize_sha256_hex(sample).expect("应接受冒号分隔的大写 SHA-256");
        assert_eq!(norm.len(), 64);
        assert!(norm.starts_with("abcdef012345"));
        assert!(normalize_sha256_hex("too-short").is_none());
    }
}
