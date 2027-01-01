//! 规则页「当前连接」动态直连/代理规则存储、JSONL 审计记录、单条撤销与一键恢复引擎。
//!
//! 独立托管 `etc/dynamic_direct.list`、`etc/dynamic_proxy.list` 与 `run/dynamic_audit.jsonl`，
//! 严禁污染用户手工维护的 `自定义规则.list`。

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use ipnet::IpNet;
use rustix::fs::{flock, FlockOperation};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::tx::{harden_dir_permissions, harden_file_permissions, NET_ADMIN_GID};

const DIRECT_HEADER: &str = "# Helm v8.2 动态直连规则（由 helmd 自动托管，请勿手工修改）\n";
const PROXY_HEADER: &str = "# Helm v8.2 动态代理规则（由 helmd 自动托管，请勿手工修改）\n";
const PERMANENT_DIRECT_HEADER: &str =
    "# Helm v8.2 永久直连规则（由 helmd 托管，不受一键恢复影响）\n";
const PERMANENT_PROXY_HEADER: &str =
    "# Helm v8.2 永久代理规则（由 helmd 托管，不受一键恢复影响）\n";
const MAX_INACTIVE_AUDIT_RECORDS: usize = 200;

static RECORD_SEQ: AtomicU64 = AtomicU64::new(1);

/// 动态规则匹配粒度。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DynamicMatchType {
    #[serde(rename = "DOMAIN")]
    Domain,
    #[serde(rename = "DOMAIN-SUFFIX")]
    DomainSuffix,
    #[serde(rename = "IP-CIDR")]
    IpCidr,
    #[serde(rename = "PROCESS-NAME")]
    ProcessName,
}

/// 动态规则目标动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum DynamicAction {
    Direct,
    Proxy,
}

/// 持久化于 `dynamic_audit.jsonl` 的单条动态规则审计记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicAuditEntry {
    pub id: String,
    pub ts_ms: u64,
    pub active: bool,
    pub source_label: String,
    pub match_type: DynamicMatchType,
    pub target: String,
    pub prev_action: String,
    pub new_action: DynamicAction,
    pub prev_rule: String,
    pub rule_line: String,
}

/// 写入一条动态规则的请求参数。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicApplyRequest {
    pub match_type: DynamicMatchType,
    pub target: String,
    pub action: DynamicAction,
    pub source_label: String,
    pub prev_action: String,
    pub prev_rule: String,
}

/// 当前生效动态规则列表快照。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DynamicListSnapshot {
    pub entries: Vec<DynamicAuditEntry>,
    pub direct_count: u32,
    pub proxy_count: u32,
}

/// 单条撤销结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicUndoOutcome {
    pub undone: DynamicAuditEntry,
}

/// 一键恢复全部结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicResetOutcome {
    pub cleared_count: u32,
    pub cleared_entries: Vec<DynamicAuditEntry>,
}

/// 永久保存（从「临时变更」升级至「永久规则」）结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynamicPromoteOutcome {
    pub record: DynamicAuditEntry,
    pub target_file: String,
    pub added: bool,
}

/// 动态规则引擎错误类型。
#[derive(Debug, Error)]
pub enum DynamicRuleError {
    #[error("无效的规则目标：`{0}`")]
    InvalidTarget(String),

    #[error("未找到生效中的动态规则记录：`{0}`")]
    NotFound(String),

    #[error("文件 I/O 失败：{0}")]
    Io(#[from] std::io::Error),

    #[error("审计日志编解码失败：{0}")]
    Json(#[from] serde_json::Error),
}

/// 动态规则存储与事务管理器（跨进程 `flock` 串行化 + 原子 `fsync` + `rename`）。
#[derive(Debug, Clone)]
pub struct DynamicRuleStore {
    direct_list_path: PathBuf,
    proxy_list_path: PathBuf,
    permanent_direct_list_path: PathBuf,
    permanent_proxy_list_path: PathBuf,
    audit_log_path: PathBuf,
    lock_path: PathBuf,
}

impl DynamicRuleStore {
    pub fn from_dirs(clash_dir: &Path, run_dir: &Path) -> Self {
        let etc_dir = clash_dir.join("etc");
        Self {
            direct_list_path: etc_dir.join("dynamic_direct.list"),
            proxy_list_path: etc_dir.join("dynamic_proxy.list"),
            permanent_direct_list_path: etc_dir.join("permanent_direct.list"),
            permanent_proxy_list_path: etc_dir.join("permanent_proxy.list"),
            audit_log_path: run_dir.join("dynamic_audit.jsonl"),
            lock_path: run_dir.join(".dynamic_rules.lock"),
        }
    }

    pub fn direct_list_path(&self) -> &Path {
        &self.direct_list_path
    }

    pub fn proxy_list_path(&self) -> &Path {
        &self.proxy_list_path
    }

    pub fn permanent_direct_list_path(&self) -> &Path {
        &self.permanent_direct_list_path
    }

    pub fn permanent_proxy_list_path(&self) -> &Path {
        &self.permanent_proxy_list_path
    }

    pub fn audit_log_path(&self) -> &Path {
        &self.audit_log_path
    }

    /// 确保 `etc/dynamic_*.list`、`etc/permanent_*.list` 与 `run/` 目录存在且权限固化（绝不触碰 `自定义规则.list`）。
    pub fn ensure_rule_files_exist(&self) -> Result<(), DynamicRuleError> {
        if let Some(run_dir) = self.lock_path.parent() {
            fs::create_dir_all(run_dir)?;
            harden_dir_permissions(run_dir, 0o750, Some(NET_ADMIN_GID));
        }
        if let Some(etc_dir) = self.direct_list_path.parent() {
            fs::create_dir_all(etc_dir)?;
        }
        if !self.direct_list_path.exists() {
            atomic_write_hardened(&self.direct_list_path, DIRECT_HEADER.as_bytes())?;
        }
        if !self.proxy_list_path.exists() {
            atomic_write_hardened(&self.proxy_list_path, PROXY_HEADER.as_bytes())?;
        }
        if !self.permanent_direct_list_path.exists() {
            atomic_write_hardened(
                &self.permanent_direct_list_path,
                PERMANENT_DIRECT_HEADER.as_bytes(),
            )?;
        }
        if !self.permanent_proxy_list_path.exists() {
            atomic_write_hardened(
                &self.permanent_proxy_list_path,
                PERMANENT_PROXY_HEADER.as_bytes(),
            )?;
        }
        Ok(())
    }

    /// 列出所有生效中的动态规则（按时间倒序）。
    pub fn list(&self) -> Result<DynamicListSnapshot, DynamicRuleError> {
        let _lock = self.acquire_lock()?;
        let all = self.read_audit_entries()?;
        let mut active: Vec<DynamicAuditEntry> = all.into_iter().filter(|e| e.active).collect();
        active.sort_by(|a, b| b.ts_ms.cmp(&a.ts_ms).then_with(|| b.id.cmp(&a.id)));

        let direct_count = active
            .iter()
            .filter(|e| e.new_action == DynamicAction::Direct)
            .count() as u32;
        let proxy_count = active
            .iter()
            .filter(|e| e.new_action == DynamicAction::Proxy)
            .count() as u32;

        Ok(DynamicListSnapshot {
            entries: active,
            direct_count,
            proxy_count,
        })
    }

    /// 写入或覆盖一条动态规则，自动互斥清理对立方向同目标旧规则并落盘审计。
    pub fn apply(&self, req: DynamicApplyRequest) -> Result<DynamicAuditEntry, DynamicRuleError> {
        let (normalized_target, rule_line) = format_rule_line(req.match_type, &req.target)?;
        let _lock = self.acquire_lock()?;
        self.ensure_rule_files_exist()?;

        let mut entries = self.read_audit_entries()?;
        for item in &mut entries {
            if item.active
                && ((item.match_type == req.match_type && item.target == normalized_target)
                    || item.rule_line == rule_line)
            {
                item.active = false;
            }
        }

        let ts_ms = now_unix_ms();
        let seq = RECORD_SEQ.fetch_add(1, Ordering::Relaxed);
        let record = DynamicAuditEntry {
            id: format!("dr_{ts_ms}_{seq:04}"),
            ts_ms,
            active: true,
            source_label: req.source_label,
            match_type: req.match_type,
            target: normalized_target,
            prev_action: req.prev_action,
            new_action: req.action,
            prev_rule: req.prev_rule,
            rule_line,
        };
        entries.push(record.clone());

        self.persist_all(&mut entries)?;
        Ok(record)
    }

    /// 单条撤销生效中的动态规则。
    pub fn undo(&self, record_id: &str) -> Result<DynamicUndoOutcome, DynamicRuleError> {
        let _lock = self.acquire_lock()?;
        self.ensure_rule_files_exist()?;

        let mut entries = self.read_audit_entries()?;
        let Some(pos) = entries.iter().position(|e| e.id == record_id && e.active) else {
            return Err(DynamicRuleError::NotFound(record_id.to_string()));
        };
        entries[pos].active = false;
        let undone = entries[pos].clone();

        self.persist_all(&mut entries)?;
        Ok(DynamicUndoOutcome { undone })
    }

    /// 一键清空全部生效中的动态规则。
    pub fn reset(&self) -> Result<DynamicResetOutcome, DynamicRuleError> {
        let _lock = self.acquire_lock()?;
        self.ensure_rule_files_exist()?;

        let mut entries = self.read_audit_entries()?;
        let mut cleared_entries = Vec::new();
        for item in &mut entries {
            if item.active {
                item.active = false;
                cleared_entries.push(item.clone());
            }
        }
        let cleared_count = cleared_entries.len() as u32;
        self.persist_all(&mut entries)?;

        Ok(DynamicResetOutcome {
            cleared_count,
            cleared_entries,
        })
    }

    /// 将指定临时变更升级为永久规则（写入 `permanent_direct.list` 或 `permanent_proxy.list`），
    /// 自动互斥清理对立永久文件中的同目标规则，并从「临时变更」列表移除该条记录。
    pub fn promote_to_permanent(
        &self,
        record_id: &str,
    ) -> Result<DynamicPromoteOutcome, DynamicRuleError> {
        let _lock = self.acquire_lock()?;
        self.ensure_rule_files_exist()?;

        let mut entries = self.read_audit_entries()?;
        let Some(pos) = entries.iter().position(|e| e.id == record_id && e.active) else {
            return Err(DynamicRuleError::NotFound(record_id.to_string()));
        };
        let record = entries[pos].clone();

        let (target_path, target_header, target_name, opposite_path, opposite_header) =
            match record.new_action {
                DynamicAction::Direct => (
                    &self.permanent_direct_list_path,
                    PERMANENT_DIRECT_HEADER,
                    "permanent_direct.list",
                    &self.permanent_proxy_list_path,
                    PERMANENT_PROXY_HEADER,
                ),
                DynamicAction::Proxy => (
                    &self.permanent_proxy_list_path,
                    PERMANENT_PROXY_HEADER,
                    "permanent_proxy.list",
                    &self.permanent_direct_list_path,
                    PERMANENT_DIRECT_HEADER,
                ),
            };

        // 1. 清理对立永久文件中同规则行（同目标切换方向时避免冲突残留）
        let opp_raw = fs::read_to_string(opposite_path).unwrap_or_default();
        let (opp_next, opp_changed) =
            remove_rule_line_from_list(&opp_raw, opposite_header, &record.rule_line);
        if opp_changed {
            atomic_write_hardened(opposite_path, opp_next.as_bytes())?;
        }

        // 2. 去重追加至目标永久文件（附简短来源与日期注释，保留文件已有全部内容）
        let target_raw = fs::read_to_string(target_path).unwrap_or_default();
        let date_str = format_utc8_date(now_unix_ms());
        let comment = build_permanent_comment(&record.source_label, &date_str);
        let (target_next, added) =
            append_rule_line_to_list(&target_raw, target_header, &record.rule_line, &comment);
        if added {
            atomic_write_hardened(target_path, target_next.as_bytes())?;
        }

        // 3. 写入永久文件成功后再从临时变更清理该条记录
        entries[pos].active = false;
        self.persist_all(&mut entries)?;

        Ok(DynamicPromoteOutcome {
            record,
            target_file: target_name.to_string(),
            added,
        })
    }

    fn persist_all(&self, entries: &mut Vec<DynamicAuditEntry>) -> Result<(), DynamicRuleError> {
        prune_inactive_entries(entries);

        let mut direct_content = String::from(DIRECT_HEADER);
        let mut proxy_content = String::from(PROXY_HEADER);
        for item in entries.iter().filter(|e| e.active) {
            match item.new_action {
                DynamicAction::Direct => {
                    direct_content.push_str(&item.rule_line);
                    direct_content.push('\n');
                }
                DynamicAction::Proxy => {
                    proxy_content.push_str(&item.rule_line);
                    proxy_content.push('\n');
                }
            }
        }

        let mut audit_content = String::new();
        for item in entries.iter() {
            audit_content.push_str(&serde_json::to_string(item)?);
            audit_content.push('\n');
        }

        atomic_write_hardened(&self.direct_list_path, direct_content.as_bytes())?;
        atomic_write_hardened(&self.proxy_list_path, proxy_content.as_bytes())?;
        atomic_write_hardened(&self.audit_log_path, audit_content.as_bytes())?;
        Ok(())
    }

    fn read_audit_entries(&self) -> Result<Vec<DynamicAuditEntry>, DynamicRuleError> {
        if !self.audit_log_path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&self.audit_log_path)?;
        let mut entries = Vec::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(entry) = serde_json::from_str::<DynamicAuditEntry>(trimmed) {
                entries.push(entry);
            }
        }
        Ok(entries)
    }

    fn acquire_lock(&self) -> Result<RuleLockGuard, DynamicRuleError> {
        if let Some(run_dir) = self.lock_path.parent() {
            fs::create_dir_all(run_dir)?;
            harden_dir_permissions(run_dir, 0o750, Some(NET_ADMIN_GID));
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&self.lock_path)?;
        harden_file_permissions(&self.lock_path, 0o600, Some(NET_ADMIN_GID));
        flock(&file, FlockOperation::LockExclusive)
            .map_err(|e| DynamicRuleError::Io(std::io::Error::from(e)))?;
        Ok(RuleLockGuard(file))
    }
}

struct RuleLockGuard(File);

impl Drop for RuleLockGuard {
    fn drop(&mut self) {
        let _ = flock(&self.0, FlockOperation::Unlock);
    }
}

/// 严格校验并规范化生成 Mihomo Classical 规则行，返回 `(normalized_target, rule_line)`。
pub fn format_rule_line(
    match_type: DynamicMatchType,
    raw_target: &str,
) -> Result<(String, String), DynamicRuleError> {
    let trimmed = raw_target.trim();
    if trimmed.is_empty()
        || trimmed.len() > 256
        || trimmed
            .bytes()
            .any(|b| b.is_ascii_control() || b.is_ascii_whitespace() || b == b',')
    {
        return Err(DynamicRuleError::InvalidTarget(raw_target.to_string()));
    }

    match match_type {
        DynamicMatchType::Domain | DynamicMatchType::DomainSuffix => {
            let host = trimmed.trim_start_matches('.').to_ascii_lowercase();
            if host.is_empty()
                || !host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
            {
                return Err(DynamicRuleError::InvalidTarget(raw_target.to_string()));
            }
            let prefix = if match_type == DynamicMatchType::Domain {
                "DOMAIN"
            } else {
                "DOMAIN-SUFFIX"
            };
            Ok((host.clone(), format!("{prefix},{host}")))
        }
        DynamicMatchType::IpCidr => {
            let net: IpNet = if let Ok(n) = trimmed.parse::<IpNet>() {
                n
            } else if let Ok(ip) = trimmed.parse::<IpAddr>() {
                IpNet::from(ip)
            } else {
                return Err(DynamicRuleError::InvalidTarget(raw_target.to_string()));
            };
            let normalized = net.to_string();
            let prefix = match net {
                IpNet::V4(_) => "IP-CIDR",
                IpNet::V6(_) => "IP-CIDR6",
            };
            Ok((
                normalized.clone(),
                format!("{prefix},{normalized},no-resolve"),
            ))
        }
        DynamicMatchType::ProcessName => {
            if trimmed.contains('/') || trimmed.contains('\\') {
                return Err(DynamicRuleError::InvalidTarget(raw_target.to_string()));
            }
            Ok((trimmed.to_string(), format!("PROCESS-NAME,{trimmed}")))
        }
    }
}

/// 纯函数判断一条 Mihomo 活跃连接是否匹配指定的动态规则目标（用于精准断开旧连接）。
pub fn matches_connection(
    match_type: DynamicMatchType,
    target: &str,
    host: &str,
    dest_ip: &str,
    process_path: &str,
) -> bool {
    let target = target.trim();
    if target.is_empty() {
        return false;
    }
    match match_type {
        DynamicMatchType::Domain => !host.is_empty() && host.eq_ignore_ascii_case(target),
        DynamicMatchType::DomainSuffix => {
            if host.is_empty() {
                return false;
            }
            let h = host.to_ascii_lowercase();
            let t = target.trim_start_matches('.').to_ascii_lowercase();
            h == t || h.ends_with(&format!(".{t}"))
        }
        DynamicMatchType::IpCidr => {
            let Ok(ip) = dest_ip.trim().parse::<IpAddr>() else {
                return false;
            };
            if let Ok(net) = target.parse::<IpNet>() {
                net.contains(&ip)
            } else if let Ok(exact) = target.parse::<IpAddr>() {
                exact == ip
            } else {
                false
            }
        }
        DynamicMatchType::ProcessName => {
            let base = process_path.trim().rsplit(['/', '\\']).next().unwrap_or("");
            !base.is_empty() && base == target
        }
    }
}

fn prune_inactive_entries(entries: &mut Vec<DynamicAuditEntry>) {
    let inactive_count = entries.iter().filter(|e| !e.active).count();
    if inactive_count <= MAX_INACTIVE_AUDIT_RECORDS {
        return;
    }
    let mut to_drop = inactive_count - MAX_INACTIVE_AUDIT_RECORDS;
    entries.retain(|e| {
        if !e.active && to_drop > 0 {
            to_drop -= 1;
            false
        } else {
            true
        }
    });
}

fn atomic_write_hardened(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("dynamic");
    let seq = RECORD_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{fname}.{seq}.tmp"));

    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);

    harden_file_permissions(&tmp, 0o640, Some(NET_ADMIN_GID));
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Ok(dir) = File::open(parent) {
        let _ = dir.sync_all();
    }
    Ok(())
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn strip_rule_line_comment(line: &str) -> &str {
    match line.find('#') {
        Some(idx) => line[..idx].trim(),
        None => line.trim(),
    }
}

fn remove_rule_line_from_list(raw: &str, default_header: &str, rule_line: &str) -> (String, bool) {
    let mut kept = Vec::new();
    let mut removed = false;
    for line in raw.lines() {
        let stripped = strip_rule_line_comment(line);
        if !stripped.is_empty() && stripped == rule_line {
            removed = true;
            continue;
        }
        kept.push(line);
    }
    if !removed {
        return (raw.to_string(), false);
    }
    if kept.is_empty() {
        return (default_header.to_string(), true);
    }
    let mut out = kept.join("\n");
    out.push('\n');
    (out, true)
}

fn append_rule_line_to_list(
    raw: &str,
    default_header: &str,
    rule_line: &str,
    comment: &str,
) -> (String, bool) {
    for line in raw.lines() {
        let stripped = strip_rule_line_comment(line);
        if !stripped.is_empty() && stripped == rule_line {
            return (raw.to_string(), false);
        }
    }
    let mut out = if raw.trim().is_empty() {
        default_header.to_string()
    } else {
        let mut s = raw.to_string();
        if !s.ends_with('\n') {
            s.push('\n');
        }
        s
    };
    if comment.is_empty() {
        out.push_str(rule_line);
    } else {
        out.push_str(rule_line);
        out.push_str(" # ");
        out.push_str(comment);
    }
    out.push('\n');
    (out, true)
}

fn build_permanent_comment(source_label: &str, date_str: &str) -> String {
    let cleaned: String = source_label
        .chars()
        .filter(|c| !c.is_control() && *c != '#')
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() || trimmed == "系统 / 未知" || trimmed == "未知来源" {
        date_str.to_string()
    } else {
        format!("{trimmed} · {date_str}")
    }
}

/// 零依赖将 Unix 毫秒时间戳转换为北京时间（UTC+8）`YYYY-MM-DD`。
fn format_utc8_date(ts_ms: u64) -> String {
    let secs = (ts_ms / 1000).saturating_add(8 * 3600);
    let days = (secs / 86_400) as i64;
    // Howard Hinnant civil_from_days 算法
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    format!("{year:04}-{m:02}-{d:02}")
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn formats_domain_ipv4_ipv6_and_rejects_injection() {
        assert_eq!(
            format_rule_line(DynamicMatchType::Domain, "Edith.XiaoHongShu.com").unwrap(),
            (
                "edith.xiaohongshu.com".to_string(),
                "DOMAIN,edith.xiaohongshu.com".to_string()
            )
        );
        assert_eq!(
            format_rule_line(DynamicMatchType::IpCidr, "1.1.1.1").unwrap(),
            (
                "1.1.1.1/32".to_string(),
                "IP-CIDR,1.1.1.1/32,no-resolve".to_string()
            )
        );
        assert_eq!(
            format_rule_line(DynamicMatchType::IpCidr, "2606:4700:4700::1111").unwrap(),
            (
                "2606:4700:4700::1111/128".to_string(),
                "IP-CIDR6,2606:4700:4700::1111/128,no-resolve".to_string()
            )
        );
        assert!(format_rule_line(DynamicMatchType::Domain, "a.com\nMATCH,DIRECT").is_err());
        assert!(format_rule_line(DynamicMatchType::Domain, "a.com,DIRECT").is_err());
        assert!(format_rule_line(DynamicMatchType::ProcessName, "/system/bin/sh").is_err());
    }

    #[test]
    fn apply_overwrite_undo_reset_and_permissions_work() {
        let dir = tempdir().unwrap();
        let clash_dir = dir.path().join("clash");
        let run_dir = dir.path().join("run");
        let store = DynamicRuleStore::from_dirs(&clash_dir, &run_dir);

        // 1. 首次设为直连
        let r1 = store
            .apply(DynamicApplyRequest {
                match_type: DynamicMatchType::Domain,
                target: "edith.xiaohongshu.com".to_string(),
                action: DynamicAction::Direct,
                source_label: "小红书".to_string(),
                prev_action: "PROXY".to_string(),
                prev_rule: "MATCH".to_string(),
            })
            .expect("写入动态直连应成功");
        assert!(fs::read_to_string(store.direct_list_path())
            .unwrap()
            .contains("DOMAIN,edith.xiaohongshu.com"));
        assert!(!fs::read_to_string(store.proxy_list_path())
            .unwrap()
            .contains("edith.xiaohongshu.com"));

        // 权限固化检查
        assert_eq!(
            fs::metadata(&run_dir).unwrap().permissions().mode() & 0o777,
            0o750
        );
        assert_eq!(
            fs::metadata(store.direct_list_path())
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o640
        );

        // 2. 同目标切换为代理 → 自动清理直连侧旧规则，防止冲突
        let r2 = store
            .apply(DynamicApplyRequest {
                match_type: DynamicMatchType::Domain,
                target: "edith.xiaohongshu.com".to_string(),
                action: DynamicAction::Proxy,
                source_label: "小红书".to_string(),
                prev_action: "DIRECT".to_string(),
                prev_rule: "RULE-SET · 动态直连".to_string(),
            })
            .expect("互斥切换应成功");
        assert_ne!(r1.id, r2.id);
        assert!(!fs::read_to_string(store.direct_list_path())
            .unwrap()
            .contains("edith.xiaohongshu.com"));
        assert!(fs::read_to_string(store.proxy_list_path())
            .unwrap()
            .contains("DOMAIN,edith.xiaohongshu.com"));

        let snap = store.list().unwrap();
        assert_eq!(snap.entries.len(), 1);
        assert_eq!(snap.direct_count, 0);
        assert_eq!(snap.proxy_count, 1);

        // 3. 单条撤销
        let undone = store.undo(&r2.id).expect("单条撤销应成功");
        assert_eq!(undone.undone.id, r2.id);
        assert!(store.list().unwrap().entries.is_empty());
        assert!(!fs::read_to_string(store.proxy_list_path())
            .unwrap()
            .contains("edith.xiaohongshu.com"));

        // 4. 写入两条后一键恢复
        store
            .apply(DynamicApplyRequest {
                match_type: DynamicMatchType::DomainSuffix,
                target: "xiaomi.com".to_string(),
                action: DynamicAction::Direct,
                source_label: "小米商城".to_string(),
                prev_action: "PROXY".to_string(),
                prev_rule: "MATCH".to_string(),
            })
            .unwrap();
        store
            .apply(DynamicApplyRequest {
                match_type: DynamicMatchType::IpCidr,
                target: "8.8.8.8".to_string(),
                action: DynamicAction::Proxy,
                source_label: "系统".to_string(),
                prev_action: "DIRECT".to_string(),
                prev_rule: "CN_IP".to_string(),
            })
            .unwrap();

        let reset = store.reset().expect("一键恢复应成功");
        assert_eq!(reset.cleared_count, 2);
        assert!(store.list().unwrap().entries.is_empty());
        assert_eq!(
            fs::read_to_string(store.direct_list_path()).unwrap(),
            DIRECT_HEADER
        );
        assert_eq!(
            fs::read_to_string(store.proxy_list_path()).unwrap(),
            PROXY_HEADER
        );
    }

    #[test]
    fn matches_connection_covers_all_match_types() {
        assert!(matches_connection(
            DynamicMatchType::Domain,
            "api.github.com",
            "API.GITHUB.COM",
            "140.82.121.6",
            ""
        ));
        assert!(matches_connection(
            DynamicMatchType::DomainSuffix,
            "xiaomi.com",
            "api.installer.xiaomi.com",
            "",
            ""
        ));
        assert!(!matches_connection(
            DynamicMatchType::DomainSuffix,
            "xiaomi.com",
            "notxiaomi.com",
            "",
            ""
        ));
        assert!(matches_connection(
            DynamicMatchType::IpCidr,
            "192.168.43.0/24",
            "",
            "192.168.43.88",
            ""
        ));
        assert!(matches_connection(
            DynamicMatchType::ProcessName,
            "com.xingin.xhs",
            "",
            "",
            "/data/app/com.xingin.xhs"
        ));
    }

    #[test]
    fn promote_to_permanent_writes_dedupes_migrates_and_preserves_custom_rules() {
        let dir = tempdir().unwrap();
        let clash_dir = dir.path().join("clash");
        let run_dir = dir.path().join("run");
        let etc_dir = clash_dir.join("etc");
        fs::create_dir_all(&etc_dir).unwrap();
        let custom_path = etc_dir.join("自定义规则.list");
        let custom_original = "# 用户手工维护规则\nDOMAIN-SUFFIX,douyin.com\n";
        fs::write(&custom_path, custom_original).unwrap();

        let store = DynamicRuleStore::from_dirs(&clash_dir, &run_dir);

        // 1. 临时直连 -> 永久保存
        let r1 = store
            .apply(DynamicApplyRequest {
                match_type: DynamicMatchType::Domain,
                target: "api.example.com".to_string(),
                action: DynamicAction::Direct,
                source_label: "小红书".to_string(),
                prev_action: "PROXY".to_string(),
                prev_rule: "MATCH".to_string(),
            })
            .unwrap();
        let p1 = store.promote_to_permanent(&r1.id).unwrap();
        assert_eq!(p1.target_file, "permanent_direct.list");
        assert!(p1.added);
        assert!(store.list().unwrap().entries.is_empty());
        assert!(!fs::read_to_string(store.direct_list_path())
            .unwrap()
            .contains("api.example.com"));
        let perm_d = fs::read_to_string(store.permanent_direct_list_path()).unwrap();
        assert!(perm_d.contains("DOMAIN,api.example.com # 小红书 · "));

        // 2. 同目标再次临时直连并永久保存 -> 去重不重复追加
        let r2 = store
            .apply(DynamicApplyRequest {
                match_type: DynamicMatchType::Domain,
                target: "api.example.com".to_string(),
                action: DynamicAction::Direct,
                source_label: "小红书".to_string(),
                prev_action: "DIRECT".to_string(),
                prev_rule: "RULE-SET".to_string(),
            })
            .unwrap();
        let p2 = store.promote_to_permanent(&r2.id).unwrap();
        assert!(!p2.added);
        assert_eq!(
            fs::read_to_string(store.permanent_direct_list_path())
                .unwrap()
                .matches("DOMAIN,api.example.com")
                .count(),
            1
        );

        // 3. 同目标改方向为代理并永久保存 -> 自动从 permanent_direct 迁移到 permanent_proxy
        let r3 = store
            .apply(DynamicApplyRequest {
                match_type: DynamicMatchType::Domain,
                target: "api.example.com".to_string(),
                action: DynamicAction::Proxy,
                source_label: "小红书".to_string(),
                prev_action: "DIRECT".to_string(),
                prev_rule: "RULE-SET".to_string(),
            })
            .unwrap();
        let p3 = store.promote_to_permanent(&r3.id).unwrap();
        assert_eq!(p3.target_file, "permanent_proxy.list");
        assert!(p3.added);
        assert!(!fs::read_to_string(store.permanent_direct_list_path())
            .unwrap()
            .contains("DOMAIN,api.example.com"));
        assert!(fs::read_to_string(store.permanent_proxy_list_path())
            .unwrap()
            .contains("DOMAIN,api.example.com"));

        // 4. 一键恢复临时变更不影响永久规则，且自定义规则.list 字节级零变化
        store
            .apply(DynamicApplyRequest {
                match_type: DynamicMatchType::IpCidr,
                target: "1.1.1.1".to_string(),
                action: DynamicAction::Direct,
                source_label: "".to_string(),
                prev_action: "PROXY".to_string(),
                prev_rule: "MATCH".to_string(),
            })
            .unwrap();
        let reset = store.reset().unwrap();
        assert_eq!(reset.cleared_count, 1);
        assert!(fs::read_to_string(store.permanent_proxy_list_path())
            .unwrap()
            .contains("DOMAIN,api.example.com"));
        assert_eq!(fs::read_to_string(&custom_path).unwrap(), custom_original);
    }
}
