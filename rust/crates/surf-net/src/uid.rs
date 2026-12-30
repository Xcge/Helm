//! Android `/data/system/packages.list` 内存 UID 解析缓存与 `block.list` 解析器。
//!
//! 一次性扫描并缓存包名 -> `app_id` 映射，彻底替代旧版逐包 `awk` 与 `pm list packages -U`。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

/// Android 多用户空间 UID 步长（`effective_uid = user_id * 100_000 + app_id`）。
pub const ANDROID_PER_USER_RANGE: u32 = 100_000;

/// 单条已安装包记录（含 `app_id`、`seinfo` 与系统应用判定结果）。
#[derive(Debug, Clone, PartialEq, Eq)]
struct PackageRecord {
    app_id: u32,
    seinfo: String,
    is_system: bool,
}

/// `/data/system/packages.list` 的内存哈希缓存。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackageUidCache {
    pkg_to_record: BTreeMap<String, PackageRecord>,
}

/// 分应用 / 断网名单解析结果（包含未安装或格式异常的跳过清单）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ResolvedUidReport {
    /// 去重排序后的有效 UID 列表。
    pub uids: Vec<u32>,
    /// 未在 `packages.list` 中找到或格式无效的条目。
    pub skipped: Vec<String>,
}

impl PackageUidCache {
    /// 从文件路径加载 `/data/system/packages.list`，并结合 `/data/app` 交叉判定系统应用。
    pub fn load_from_path(path: &Path) -> Result<Self, std::io::Error> {
        Self::load_from_path_with_data_app(path, Path::new("/data/app"))
    }

    /// 从指定 `packages.list` 与 `data_app_root` 加载缓存（支持单元测试注入临时目录）。
    pub fn load_from_path_with_data_app(
        path: &Path,
        data_app_root: &Path,
    ) -> Result<Self, std::io::Error> {
        let content = fs::read_to_string(path)?;
        let data_app_pkgs = scan_data_app_packages(data_app_root);
        Ok(Self::parse_with_data_app(&content, data_app_pkgs.as_ref()))
    }

    /// 从 `packages.list` 文本内容构建缓存（不扫描 `/data/app`，纯 `seinfo` + `app_id` 判定）。
    ///
    /// 标准行格式（已在 Android 17 真机核实）：
    /// `<package_name> <app_id> <debuggable> <data_dir> <seinfo> <gids> ...`
    pub fn parse(content: &str) -> Self {
        Self::parse_with_data_app(content, None)
    }

    /// 从 `packages.list` 文本内容结合可选的 `/data/app` 包名集合构建缓存。
    pub fn parse_with_data_app(content: &str, data_app_pkgs: Option<&BTreeSet<String>>) -> Self {
        let mut pkg_to_record = BTreeMap::new();
        for line in content.lines() {
            let mut parts = line.split_whitespace();
            let Some(pkg) = parts.next() else {
                continue;
            };
            let Some(uid_str) = parts.next() else {
                continue;
            };
            let Ok(app_id) = uid_str.parse::<u32>() else {
                continue;
            };
            let _debuggable = parts.next();
            let _data_dir = parts.next();
            let seinfo = parts.next().unwrap_or("");
            let in_data_app = data_app_pkgs.map(|set| set.contains(pkg));
            let is_system = classify_is_system(app_id, seinfo, in_data_app);

            pkg_to_record
                .entry(pkg.to_string())
                .or_insert(PackageRecord {
                    app_id,
                    seinfo: seinfo.to_string(),
                    is_system,
                });
        }
        Self { pkg_to_record }
    }

    /// 查询单个包的基础 `app_id`。
    pub fn app_id(&self, package: &str) -> Option<u32> {
        self.pkg_to_record.get(package).map(|r| r.app_id)
    }

    /// 查询单个包是否被判定为系统应用。
    pub fn is_system(&self, package: &str) -> Option<bool> {
        self.pkg_to_record.get(package).map(|r| r.is_system)
    }

    /// 查询单个包的原始 `seinfo` 标识。
    pub fn seinfo(&self, package: &str) -> Option<&str> {
        self.pkg_to_record.get(package).map(|r| r.seinfo.as_str())
    }

    /// 返回当前缓存的包数量。
    pub fn len(&self) -> usize {
        self.pkg_to_record.len()
    }

    pub fn is_empty(&self) -> bool {
        self.pkg_to_record.is_empty()
    }

    /// 按包名字典序遍历缓存中的 `(package_name, app_id)`。
    pub fn iter(&self) -> impl Iterator<Item = (&str, u32)> {
        self.pkg_to_record
            .iter()
            .map(|(k, v)| (k.as_str(), v.app_id))
    }

    /// 按包名字典序遍历缓存中的 `(package_name, app_id, is_system)`。
    pub fn iter_with_system(&self) -> impl Iterator<Item = (&str, u32, bool)> {
        self.pkg_to_record
            .iter()
            .map(|(k, v)| (k.as_str(), v.app_id, v.is_system))
    }

    /// 解析 `user_packages_list`（条目格式 `<user_id>:<package_name>`，如 `0:com.tencent.mm`、`999:com.tencent.mm`）。
    pub fn resolve_user_packages(&self, entries: &[String]) -> ResolvedUidReport {
        let mut uid_set = BTreeSet::new();
        let mut skipped = Vec::new();

        for entry in entries {
            let trimmed = entry.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Some((user_str, pkg)) = trimmed.split_once(':') else {
                skipped.push(trimmed.to_string());
                continue;
            };
            let Ok(user_id) = user_str.parse::<u32>() else {
                skipped.push(trimmed.to_string());
                continue;
            };
            let Some(app_id) = self.app_id(pkg) else {
                skipped.push(trimmed.to_string());
                continue;
            };
            if let Some(effective) = user_id
                .checked_mul(ANDROID_PER_USER_RANGE)
                .and_then(|base| base.checked_add(app_id))
            {
                uid_set.insert(effective);
            } else {
                skipped.push(trimmed.to_string());
            }
        }

        ResolvedUidReport {
            uids: uid_set.into_iter().collect(),
            skipped,
        }
    }

    /// 解析 `block.list` 中的包名列表，按活跃用户空间集合（默认 `[0]`）展开有效 UID。
    ///
    /// 若某条目显式写成 `<user_id>:<package_name>`，则仅针对指定用户空间计算；
    /// 若写成纯 `<package_name>`（兼容原 `box.block`），则对 `user_ids` 中的每个用户空间生成对应 UID。
    pub fn resolve_block_packages(
        &self,
        packages: &[String],
        user_ids: &[u32],
    ) -> ResolvedUidReport {
        let mut uid_set = BTreeSet::new();
        let mut skipped = Vec::new();
        let effective_users: &[u32] = if user_ids.is_empty() { &[0] } else { user_ids };

        for item in packages {
            let trimmed = item.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }

            if let Some((user_str, pkg)) = trimmed.split_once(':') {
                let Ok(user_id) = user_str.parse::<u32>() else {
                    skipped.push(trimmed.to_string());
                    continue;
                };
                if let Some(app_id) = self.app_id(pkg) {
                    if let Some(uid) = user_id
                        .checked_mul(ANDROID_PER_USER_RANGE)
                        .and_then(|b| b.checked_add(app_id))
                    {
                        uid_set.insert(uid);
                    }
                } else {
                    skipped.push(trimmed.to_string());
                }
            } else if let Some(app_id) = self.app_id(trimmed) {
                for &user_id in effective_users {
                    if let Some(uid) = user_id
                        .checked_mul(ANDROID_PER_USER_RANGE)
                        .and_then(|b| b.checked_add(app_id))
                    {
                        uid_set.insert(uid);
                    }
                }
            } else {
                skipped.push(trimmed.to_string());
            }
        }

        ResolvedUidReport {
            uids: uid_set.into_iter().collect(),
            skipped,
        }
    }
}

/// 结合 `app_id`、`seinfo` 前缀与 `/data/app` 交叉扫描结果判定系统应用。
pub fn classify_is_system(app_id: u32, seinfo: &str, in_data_app: Option<bool>) -> bool {
    if app_id < 10_000 {
        return true;
    }
    let prefix = seinfo.split(':').next().unwrap_or("").trim();
    if matches!(
        prefix,
        "platform"
            | "privapp"
            | "system"
            | "system_app"
            | "media"
            | "network_stack"
            | "radio"
            | "bluetooth"
            | "nfc"
            | "shared"
    ) {
        return true;
    }
    if in_data_app == Some(true) {
        return false;
    }
    if prefix == "default" || prefix.starts_with("untrusted") {
        return false;
    }
    // 未知 seinfo 时：若 /data/app 扫描可用且不在其中，视作系统包；否则保守视为用户应用（宁可展示不隐藏）
    in_data_app == Some(false)
}

/// 一次性轻量扫描 `/data/app`（最多 2 层纯 `read_dir`，零子进程），提取已安装用户包名集合。
///
/// 兼容 Android 11+ 随机外壳目录（`/data/app/~~rand==/com.pkg.name-hash==`）
/// 与早期扁平目录（`/data/app/com.pkg.name-1`）。若目录不可读返回 `None`。
pub fn scan_data_app_packages(data_app_root: &Path) -> Option<BTreeSet<String>> {
    let entries = fs::read_dir(data_app_root).ok()?;
    let mut pkgs = BTreeSet::new();
    for entry in entries.flatten() {
        if !entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if name.starts_with("~~") {
            if let Ok(sub_entries) = fs::read_dir(entry.path()) {
                for sub in sub_entries.flatten() {
                    if !sub.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                        continue;
                    }
                    if let Some(sub_name) = sub.file_name().to_str() {
                        if let Some(pkg) = extract_pkg_from_data_app_dir(sub_name) {
                            pkgs.insert(pkg);
                        }
                    }
                }
            }
        } else if let Some(pkg) = extract_pkg_from_data_app_dir(&name) {
            pkgs.insert(pkg);
        }
    }
    Some(pkgs)
}

fn extract_pkg_from_data_app_dir(dir_name: &str) -> Option<String> {
    let candidate = dir_name.split('-').next().unwrap_or("").trim();
    if candidate.contains('.')
        && !candidate.starts_with('.')
        && !candidate.ends_with('.')
        && candidate
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_'))
    {
        Some(candidate.to_string())
    } else {
        None
    }
}

/// 扫描 Android 用户数据根目录（通常为 `/data/user`），发现所有活跃的 `user_id`（始终包含 `0`）。
pub fn discover_active_users(user_data_root: &Path) -> Vec<u32> {
    let mut users = BTreeSet::new();
    users.insert(0u32);
    if let Ok(entries) = fs::read_dir(user_data_root) {
        for entry in entries.flatten() {
            if entry.file_type().map(|t| t.is_dir()).unwrap_or(false) {
                if let Some(name) = entry.file_name().to_str() {
                    if let Ok(uid) = name.parse::<u32>() {
                        users.insert(uid);
                    }
                }
            }
        }
    }
    users.into_iter().collect()
}

/// 解析 `block.list` 文本内容（过滤空行与 `#` 注释行并去重）。
pub fn parse_block_list(content: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if seen.insert(trimmed.to_string()) {
            out.push(trimmed.to_string());
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_PACKAGES_LIST: &str = "\
com.miui.screenrecorder 10289 0 /data/user/0/com.miui.screenrecorder platform:targetSdkVersion=36 3002,3003 0 41603041 1 @null
com.google.android.youtube 10139 0 /data/user/0/com.google.android.youtube default:targetSdkVersion=37 3003 0 1561325216 1 com.android.vending
com.mobiletools.systemhelper 10321 0 /data/user/0/com.mobiletools.systemhelper default:targetSdkVersion=35 none 0 1 1 @null
";

    #[test]
    fn resolves_multi_user_packages_and_skips_missing() {
        let cache = PackageUidCache::parse(SAMPLE_PACKAGES_LIST);
        assert_eq!(cache.len(), 3);
        assert_eq!(cache.app_id("com.google.android.youtube"), Some(10139));

        let entries = vec![
            "0:com.google.android.youtube".to_string(),
            "999:com.google.android.youtube".to_string(),
            "0:com.not.installed".to_string(),
            "bad_format".to_string(),
        ];
        let report = cache.resolve_user_packages(&entries);
        assert_eq!(report.uids, vec![10139, 99_910_139]);
        assert_eq!(report.skipped, vec!["0:com.not.installed", "bad_format"]);
    }

    #[test]
    fn parses_block_list_and_resolves_for_users() {
        let raw = "\n# comment\ncom.mobiletools.systemhelper\ncom.mobiletools.systemhelper\n0:com.miui.screenrecorder\n";
        let pkgs = parse_block_list(raw);
        assert_eq!(
            pkgs,
            vec!["com.mobiletools.systemhelper", "0:com.miui.screenrecorder"]
        );

        let cache = PackageUidCache::parse(SAMPLE_PACKAGES_LIST);
        let report = cache.resolve_block_packages(&pkgs, &[0, 999]);
        assert_eq!(report.uids, vec![10289, 10321, 99_910_321]);
        assert!(report.skipped.is_empty());
    }

    #[test]
    fn classifies_system_and_user_apps_with_seinfo_and_data_app() {
        let dir = tempfile::tempdir().unwrap();
        let pkg_list = dir.path().join("packages.list");
        let data_app = dir.path().join("data_app");
        fs::create_dir_all(data_app.join("~~rand1==/com.xingin.xhs-abc123==")).unwrap();
        fs::create_dir_all(data_app.join("com.tencent.mm-1")).unwrap();

        fs::write(
            &pkg_list,
            "\
android 1000 0 /data/system platform:targetSdkVersion=37 none 0 1 1 @null
com.miui.screenrecorder 10289 0 /data/user/0/com.miui.screenrecorder platform:targetSdkVersion=36 3002 0 1 1 @null
com.google.android.youtube 10139 0 /data/user/0/com.google.android.youtube default:targetSdkVersion=37 3003 0 1 1 @null
com.xingin.xhs 10305 0 /data/user/0/com.xingin.xhs release:targetSdkVersion=36 3003 0 1 1 @null
com.xiaomi.vendor.preinstall 10310 0 /data/user/0/com.xiaomi.vendor.preinstall vendor:targetSdkVersion=36 none 0 1 1 @null
",
        )
        .unwrap();

        let cache = PackageUidCache::load_from_path_with_data_app(&pkg_list, &data_app).unwrap();
        assert_eq!(cache.is_system("android"), Some(true));
        assert_eq!(cache.is_system("com.miui.screenrecorder"), Some(true));
        assert_eq!(cache.is_system("com.google.android.youtube"), Some(false));
        assert_eq!(cache.is_system("com.xingin.xhs"), Some(false));
        assert_eq!(cache.is_system("com.xiaomi.vendor.preinstall"), Some(true));
    }
}
