//! 原子配置事务管理器（临时文件 → 预检 → 快照留存 → `fsync` + `rename` → 探活失败回滚）。

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use rustix::fs::{chown, flock, FlockOperation, Gid, Uid};
use rustix::process::getuid;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::model::HelmdConfig;

/// 默认滚动保留的历史配置快照份数。
pub const DEFAULT_MAX_SNAPSHOTS: usize = 5;

/// Android `net_admin` 组 ID（与 `box_user_group = "root:net_admin"` 对齐）。
pub const NET_ADMIN_GID: u32 = 3005;

/// 固化文件权限与属组（非 root 环境如本地单测时仅设置 mode，跳过 chown 避免 EPERM）。
pub fn harden_file_permissions(path: &Path, mode: u32, root_chown_gid: Option<u32>) {
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
    if getuid().is_root() {
        if let Some(gid) = root_chown_gid {
            let _ = chown(path, Some(Uid::from_raw(0)), Some(Gid::from_raw(gid)));
        }
    }
}

/// 固化目录权限与属组（非 root 环境如本地单测时仅设置 mode，跳过 chown 避免 EPERM）。
pub fn harden_dir_permissions(path: &Path, mode: u32, root_chown_gid: Option<u32>) {
    harden_file_permissions(path, mode, root_chown_gid);
}

static TX_SEQ: AtomicU64 = AtomicU64::new(1);

/// 外部配置预检器抽象（例如 `HelmdTomlValidator` 或后续 `helm-proc` 注入的 `MihomoValidator`）。
pub trait ConfigValidator {
    /// 校验暂存配置文件，返回非阻断警告或阻断错误消息。
    fn validate(&self, staged_path: &Path) -> Result<Vec<String>, String>;
}

/// 不执行额外校验的空校验器（用于纯文本目标如 `hosts` / `block.list`）。
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopValidator;

impl ConfigValidator for NoopValidator {
    fn validate(&self, _staged_path: &Path) -> Result<Vec<String>, String> {
        Ok(Vec::new())
    }
}

/// `helmd.toml` 内置强类型预检器。
#[derive(Debug, Default, Clone, Copy)]
pub struct HelmdTomlValidator;

impl ConfigValidator for HelmdTomlValidator {
    fn validate(&self, staged_path: &Path) -> Result<Vec<String>, String> {
        let content = fs::read_to_string(staged_path)
            .map_err(|e| format!("读取暂存 helmd.toml 失败：{e}"))?;
        let (_, warnings) = HelmdConfig::from_toml_str(&content)
            .map_err(|e| format!("helmd.toml 校验失败：{e}"))?;
        Ok(warnings
            .into_iter()
            .map(|w| format!("[{}] {}", w.code, w.message))
            .collect())
    }
}

/// 原子配置事务执行选项。
#[derive(Debug, Clone, Default)]
pub struct TxApplyOptions {
    /// 若为 `true`，仅落临时文件并执行预检，不覆盖目标文件。
    pub dry_run: bool,
    /// 可选乐观锁：要求目标文件当前 SHA-256 与此值一致。
    pub expected_sha256: Option<String>,
    /// 写入快照元数据的变更备注。
    pub reason: Option<String>,
}

/// 快照元数据（与快照文件同目录保存）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SnapshotMeta {
    pub snapshot_id: String,
    pub created_ts_ms: u64,
    pub size_bytes: u64,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// 配置事务提交结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxCommitOutcome {
    pub tx_id: String,
    pub dry_run: bool,
    pub new_sha256: String,
    /// 覆盖前为旧配置创建的快照 ID（首次创建或 dry-run 时为 `None`）。
    pub backup_snapshot_id: Option<String>,
    pub warnings: Vec<String>,
}

/// 配置回滚结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RollbackOutcome {
    pub restored_snapshot_id: String,
    pub restored_sha256: String,
}

/// 原子配置事务错误。
#[derive(Debug, Error)]
pub enum TxError {
    #[error("文件 I/O 失败：{0}")]
    Io(#[from] std::io::Error),

    #[error("快照元数据编解码失败：{0}")]
    MetaJson(#[from] serde_json::Error),

    #[error("乐观锁冲突：期望摘要 `{expected}`，当前摘要 `{actual}`")]
    ShaMismatch { expected: String, actual: String },

    #[error("配置预检失败：{0}")]
    ValidationFailed(String),

    #[error("配置提交后探活失败（{reason}），已自动回滚至快照 `{restored_snapshot_id}`")]
    HealthCheckFailedRolledBack {
        reason: String,
        restored_snapshot_id: String,
    },

    #[error("配置提交后探活失败（{reason}），且自动回滚失败：{rollback_error}")]
    HealthCheckAndRollbackFailed {
        reason: String,
        rollback_error: String,
    },

    #[error("未找到可用的历史快照：{0}")]
    SnapshotNotFound(String),
}

/// 管理单个目标文件的事务提交、快照轮转与原子回滚。
#[derive(Debug, Clone)]
pub struct ConfigTxManager {
    target_path: PathBuf,
    snapshot_dir: PathBuf,
    max_snapshots: usize,
    file_mode: Option<u32>,
    file_gid: Option<u32>,
}

impl ConfigTxManager {
    /// 创建事务管理器，指定目标路径、快照目录及保留上限（至少 1 份）。
    pub fn new(
        target_path: impl Into<PathBuf>,
        snapshot_dir: impl Into<PathBuf>,
        max_snapshots: usize,
    ) -> Self {
        Self {
            target_path: target_path.into(),
            snapshot_dir: snapshot_dir.into(),
            max_snapshots: max_snapshots.max(1),
            file_mode: None,
            file_gid: None,
        }
    }

    /// 配置提交与回滚后的文件权限固化参数（例如 `0o640` + `Some(NET_ADMIN_GID)`）。
    pub fn with_permissions(mut self, mode: u32, root_chown_gid: Option<u32>) -> Self {
        self.file_mode = Some(mode);
        self.file_gid = root_chown_gid;
        self
    }

    pub fn target_path(&self) -> &Path {
        &self.target_path
    }

    pub fn snapshot_dir(&self) -> &Path {
        &self.snapshot_dir
    }

    /// 计算当前目标文件的 SHA-256 摘要（若文件不存在返回 `Ok(None)`）。
    pub fn current_sha256(&self) -> Result<Option<String>, TxError> {
        if !self.target_path.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&self.target_path)?;
        Ok(Some(sha256_hex(&bytes)))
    }

    /// 执行「临时文件 → `fsync` → 预检 → 快照备份 → 原子 `rename` → 快照清理」。
    pub fn apply(
        &self,
        content: &str,
        validator: &dyn ConfigValidator,
        opts: TxApplyOptions,
    ) -> Result<TxCommitOutcome, TxError> {
        let _tx_lock = self.acquire_tx_lock()?;
        if let Some(expected) = opts.expected_sha256.as_deref() {
            let actual = self.current_sha256()?.unwrap_or_default();
            if actual != expected {
                return Err(TxError::ShaMismatch {
                    expected: expected.to_string(),
                    actual,
                });
            }
        }

        let parent = self
            .target_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;

        let tx_id = generate_id("tx");
        let staged_path = parent.join(format!(".{}.{}.staged", self.target_file_name(), tx_id));

        // 1. 写入同目录临时文件并 fsync，确保与目标位于同一挂载点以保证 rename 原子性
        write_and_fsync(&staged_path, content.as_bytes())?;

        // 2. 执行校验器预检；失败立即清理暂存文件并返回，原目标文件不受任何影响
        let warnings = match validator.validate(&staged_path) {
            Ok(w) => w,
            Err(msg) => {
                let _ = fs::remove_file(&staged_path);
                return Err(TxError::ValidationFailed(msg));
            }
        };

        let new_sha256 = sha256_hex(content.as_bytes());
        if opts.dry_run {
            let _ = fs::remove_file(&staged_path);
            return Ok(TxCommitOutcome {
                tx_id,
                dry_run: true,
                new_sha256,
                backup_snapshot_id: None,
                warnings,
            });
        }

        // 3. 若目标已存在，先落盘不可变快照
        let backup_snapshot_id = if self.target_path.exists() {
            Some(self.create_snapshot(opts.reason.clone())?)
        } else {
            None
        };

        // 4. 固化权限并原子替换目标文件、同步父目录元数据
        if let Some(mode) = self.file_mode {
            harden_file_permissions(&staged_path, mode, self.file_gid);
        }
        if let Err(err) = fs::rename(&staged_path, &self.target_path) {
            let _ = fs::remove_file(&staged_path);
            return Err(TxError::Io(err));
        }
        sync_dir(parent)?;

        // 5. 滚动清理超出上限的旧快照
        self.prune_snapshots()?;

        Ok(TxCommitOutcome {
            tx_id,
            dry_run: false,
            new_sha256,
            backup_snapshot_id,
            warnings,
        })
    }

    /// 完整事务闭环：提交新配置后执行探活回调，探活失败自动回滚至本次提交前快照。
    pub fn apply_with_health_check<F>(
        &self,
        content: &str,
        validator: &dyn ConfigValidator,
        opts: TxApplyOptions,
        health_check: F,
    ) -> Result<TxCommitOutcome, TxError>
    where
        F: FnOnce(&Path) -> Result<(), String>,
    {
        let outcome = self.apply(content, validator, opts)?;
        if outcome.dry_run {
            return Ok(outcome);
        }

        if let Err(reason) = health_check(&self.target_path) {
            if let Some(snap_id) = outcome.backup_snapshot_id.as_deref() {
                match self.rollback(Some(snap_id)) {
                    Ok(rb) => {
                        return Err(TxError::HealthCheckFailedRolledBack {
                            reason,
                            restored_snapshot_id: rb.restored_snapshot_id,
                        });
                    }
                    Err(rb_err) => {
                        return Err(TxError::HealthCheckAndRollbackFailed {
                            reason,
                            rollback_error: rb_err.to_string(),
                        });
                    }
                }
            }
            // 若提交前原目标文件不存在，探活失败时直接删除新写入文件
            let _ = fs::remove_file(&self.target_path);
            return Err(TxError::HealthCheckAndRollbackFailed {
                reason,
                rollback_error: "提交前不存在旧文件快照，已移除新写入文件".to_string(),
            });
        }

        Ok(outcome)
    }

    /// 按最新优先顺序列出所有有效快照。
    pub fn list_snapshots(&self) -> Result<Vec<SnapshotMeta>, TxError> {
        if !self.snapshot_dir.exists() {
            return Ok(Vec::new());
        }

        let mut list = Vec::new();
        for entry in fs::read_dir(&self.snapshot_dir)? {
            let entry = entry?;
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !name.ends_with(".meta.json") {
                continue;
            }
            let raw = fs::read_to_string(&path)?;
            if let Ok(meta) = serde_json::from_str::<SnapshotMeta>(&raw) {
                if self.snapshot_data_path(&meta.snapshot_id).exists() {
                    list.push(meta);
                }
            }
        }

        list.sort_by(|a, b| {
            b.created_ts_ms
                .cmp(&a.created_ts_ms)
                .then_with(|| b.snapshot_id.cmp(&a.snapshot_id))
        });
        Ok(list)
    }

    /// 原子回滚到指定快照（或 `None` 表示最近一份快照）。
    pub fn rollback(&self, snapshot_id: Option<&str>) -> Result<RollbackOutcome, TxError> {
        let _tx_lock = self.acquire_tx_lock()?;
        let target_id = match snapshot_id {
            Some(id) => {
                if !is_valid_snapshot_id(id) {
                    return Err(TxError::SnapshotNotFound(format!("非法快照 ID：{id}")));
                }
                id.to_string()
            }
            None => self
                .list_snapshots()?
                .into_iter()
                .next()
                .map(|m| m.snapshot_id)
                .ok_or_else(|| TxError::SnapshotNotFound("历史快照目录为空".to_string()))?,
        };

        let snap_path = self.snapshot_data_path(&target_id);
        let meta_path = self.snapshot_meta_path(&target_id);
        if !snap_path.exists() || !meta_path.exists() {
            return Err(TxError::SnapshotNotFound(target_id));
        }

        let meta_raw = fs::read_to_string(&meta_path)?;
        let meta: SnapshotMeta = serde_json::from_str(&meta_raw)?;
        let bytes = fs::read(&snap_path)?;
        let actual_sha = sha256_hex(&bytes);
        if actual_sha != meta.sha256 {
            return Err(TxError::ValidationFailed(format!(
                "快照 `{target_id}` SHA-256 校验失败（期望 {}，实际 {actual_sha}）",
                meta.sha256
            )));
        }
        let parent = self
            .target_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;

        let staged_path = parent.join(format!(
            ".{}.{}.rollback",
            self.target_file_name(),
            generate_id("rb")
        ));
        write_and_fsync(&staged_path, &bytes)?;
        if let Some(mode) = self.file_mode {
            harden_file_permissions(&staged_path, mode, self.file_gid);
        }
        if let Err(err) = fs::rename(&staged_path, &self.target_path) {
            let _ = fs::remove_file(&staged_path);
            return Err(TxError::Io(err));
        }
        sync_dir(parent)?;

        Ok(RollbackOutcome {
            restored_snapshot_id: target_id,
            restored_sha256: actual_sha,
        })
    }

    fn create_snapshot(&self, reason: Option<String>) -> Result<String, TxError> {
        self.ensure_snapshot_dir_hardened()?;
        let snap_mode = self.file_mode.unwrap_or(0o640);
        let snap_gid = self.file_gid.or(Some(NET_ADMIN_GID));

        let bytes = fs::read(&self.target_path)?;
        let snapshot_id = generate_id("snap");
        let created_ts_ms = now_unix_ms();

        let data_path = self.snapshot_data_path(&snapshot_id);
        write_and_fsync(&data_path, &bytes)?;
        harden_file_permissions(&data_path, snap_mode, snap_gid);

        let meta = SnapshotMeta {
            snapshot_id: snapshot_id.clone(),
            created_ts_ms,
            size_bytes: bytes.len() as u64,
            sha256: sha256_hex(&bytes),
            reason,
        };
        let meta_path = self.snapshot_meta_path(&snapshot_id);
        let meta_bytes = serde_json::to_vec_pretty(&meta)?;
        write_and_fsync(&meta_path, &meta_bytes)?;
        harden_file_permissions(&meta_path, snap_mode, snap_gid);
        sync_dir(&self.snapshot_dir)?;

        Ok(snapshot_id)
    }

    fn ensure_snapshot_dir_hardened(&self) -> Result<(), TxError> {
        fs::create_dir_all(&self.snapshot_dir)?;
        let snap_gid = self.file_gid.or(Some(NET_ADMIN_GID));
        if let Some(parent) = self.snapshot_dir.parent() {
            if parent.file_name().and_then(|n| n.to_str()) == Some(".snapshots") {
                harden_dir_permissions(parent, 0o750, snap_gid);
            }
        }
        harden_dir_permissions(&self.snapshot_dir, 0o750, snap_gid);
        Ok(())
    }

    fn prune_snapshots(&self) -> Result<(), TxError> {
        let snapshots = self.list_snapshots()?;
        if snapshots.len() <= self.max_snapshots {
            return Ok(());
        }
        for stale in snapshots.into_iter().skip(self.max_snapshots) {
            let _ = fs::remove_file(self.snapshot_data_path(&stale.snapshot_id));
            let _ = fs::remove_file(self.snapshot_meta_path(&stale.snapshot_id));
        }
        Ok(())
    }

    fn target_file_name(&self) -> String {
        self.target_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("config")
            .to_string()
    }

    fn snapshot_data_path(&self, snapshot_id: &str) -> PathBuf {
        self.snapshot_dir.join(format!("{snapshot_id}.bak"))
    }

    fn snapshot_meta_path(&self, snapshot_id: &str) -> PathBuf {
        self.snapshot_dir.join(format!("{snapshot_id}.meta.json"))
    }

    /// 跨进程事务独占锁（内核 `flock`），防止 CLI 与 `helmd` 并发修改同一配置或快照目录。
    fn acquire_tx_lock(&self) -> Result<TxLockGuard, TxError> {
        self.ensure_snapshot_dir_hardened()?;
        let lock_path = self.snapshot_dir.join(".tx.lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)?;
        harden_file_permissions(&lock_path, 0o640, self.file_gid.or(Some(NET_ADMIN_GID)));
        flock(&file, FlockOperation::LockExclusive)
            .map_err(|e| TxError::Io(std::io::Error::from(e)))?;
        Ok(TxLockGuard(file))
    }
}

struct TxLockGuard(File);

impl Drop for TxLockGuard {
    fn drop(&mut self) {
        let _ = flock(&self.0, FlockOperation::Unlock);
    }
}

/// 严格校验快照 ID 仅包含 `[A-Za-z0-9_-]`，防止路径穿越（如 `../evil`）。
fn is_valid_snapshot_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= 128
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// 计算字节切片的小写十六进制 SHA-256 摘要。
pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn write_and_fsync(path: &Path, bytes: &[u8]) -> Result<(), std::io::Error> {
    let mut file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

fn sync_dir(dir: &Path) -> Result<(), std::io::Error> {
    let handle = File::open(dir)?;
    // 在部分虚拟文件系统上目录 fsync 可能返回 EINVAL，容忍该特定错误
    match handle.sync_all() {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::InvalidInput => Ok(()),
        Err(e) => Err(e),
    }
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn generate_id(prefix: &str) -> String {
    let ts = now_unix_ms();
    let seq = TX_SEQ.fetch_add(1, Ordering::Relaxed);
    format!("{prefix}_{ts}_{seq:04}")
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;

    struct RejectKeywordValidator(&'static str);

    impl ConfigValidator for RejectKeywordValidator {
        fn validate(&self, staged_path: &Path) -> Result<Vec<String>, String> {
            let text = fs::read_to_string(staged_path).map_err(|e| e.to_string())?;
            if text.contains(self.0) {
                return Err(format!("检测到非法关键字 `{}`", self.0));
            }
            Ok(vec!["校验通过".to_string()])
        }
    }

    #[test]
    fn dry_run_and_validation_failure_never_touch_target() {
        let dir = tempdir().expect("创建临时目录应成功");
        let target = dir.path().join("config.yaml");
        let snaps = dir.path().join("snapshots");
        fs::write(&target, "mixed-port: 7890\n").expect("写入初始文件应成功");

        let mgr = ConfigTxManager::new(&target, &snaps, DEFAULT_MAX_SNAPSHOTS);
        let validator = RejectKeywordValidator("BROKEN");

        // 1. 预检失败不得修改原文件也不得残留临时文件
        let err = mgr
            .apply("BROKEN: true\n", &validator, TxApplyOptions::default())
            .expect_err("预检失败应报错");
        assert!(matches!(err, TxError::ValidationFailed(_)));
        assert_eq!(fs::read_to_string(&target).unwrap(), "mixed-port: 7890\n");

        // 2. dry_run 成功同样不得修改原文件
        let dry = mgr
            .apply(
                "mixed-port: 7899\n",
                &validator,
                TxApplyOptions {
                    dry_run: true,
                    ..Default::default()
                },
            )
            .expect("dry_run 应通过");
        assert!(dry.dry_run);
        assert_eq!(fs::read_to_string(&target).unwrap(), "mixed-port: 7890\n");
        assert!(mgr.list_snapshots().unwrap().is_empty());
    }

    #[test]
    fn commits_prunes_to_five_snapshots_and_rolls_back() {
        let dir = tempdir().expect("创建临时目录应成功");
        let target = dir.path().join("helmd.toml");
        let snaps = dir.path().join("snapshots");

        let init_cfg = HelmdConfig::default().to_toml_string().unwrap();
        fs::write(&target, &init_cfg).unwrap();

        let mgr = ConfigTxManager::new(&target, &snaps, DEFAULT_MAX_SNAPSHOTS);

        // 连续提交 7 次，验证快照严格截断为 5 份
        for i in 1..=7u16 {
            let mut cfg = HelmdConfig::default();
            cfg.ports.tproxy_port = 1536 + i;
            let text = cfg.to_toml_string().unwrap();
            mgr.apply(
                &text,
                &HelmdTomlValidator,
                TxApplyOptions {
                    reason: Some(format!("第 {i} 次更新")),
                    ..Default::default()
                },
            )
            .expect("合法提交应成功");
        }

        let list = mgr.list_snapshots().unwrap();
        assert_eq!(list.len(), 5);

        // 探活失败自动回滚：提交 port=1600 但探活失败，应自动回滚到第 7 次提交状态（1543）
        let before_sha = mgr.current_sha256().unwrap().unwrap();
        let mut bad_live = HelmdConfig::default();
        bad_live.ports.tproxy_port = 1600;
        let err = mgr
            .apply_with_health_check(
                &bad_live.to_toml_string().unwrap(),
                &HelmdTomlValidator,
                TxApplyOptions::default(),
                |_path| Err("mihomo 探活超时".to_string()),
            )
            .expect_err("探活失败应返回自动回滚错误");
        assert!(matches!(err, TxError::HealthCheckFailedRolledBack { .. }));
        assert_eq!(mgr.current_sha256().unwrap().unwrap(), before_sha);

        // 手动回滚至倒数第二份快照（对应第 6 次提交，1542）
        let snaps_after = mgr.list_snapshots().unwrap();
        let rb = mgr
            .rollback(Some(&snaps_after[1].snapshot_id))
            .expect("手动回滚应成功");
        assert_eq!(rb.restored_snapshot_id, snaps_after[1].snapshot_id);
        let (restored_cfg, _) =
            HelmdConfig::from_toml_str(&fs::read_to_string(&target).unwrap()).unwrap();
        assert_eq!(restored_cfg.ports.tproxy_port, 1542);
    }

    #[test]
    fn rejects_optimistic_lock_sha_mismatch() {
        let dir = tempdir().expect("创建临时目录应成功");
        let target = dir.path().join("block.list");
        let snaps = dir.path().join("snapshots");
        fs::write(&target, "com.example.a\n").unwrap();

        let mgr = ConfigTxManager::new(&target, &snaps, DEFAULT_MAX_SNAPSHOTS);
        let err = mgr
            .apply(
                "com.example.b\n",
                &NoopValidator,
                TxApplyOptions {
                    expected_sha256: Some("0000deadbeef".to_string()),
                    ..Default::default()
                },
            )
            .expect_err("摘要不匹配必须拒绝");
        assert!(matches!(err, TxError::ShaMismatch { .. }));
    }

    #[test]
    fn rollback_rejects_path_traversal_and_corrupted_snapshot() {
        let dir = tempdir().expect("创建临时目录应成功");
        let target = dir.path().join("block.list");
        let snaps = dir.path().join("snapshots");
        fs::write(&target, "com.example.orig\n").unwrap();
        fs::write(dir.path().join("evil.bak"), "pwned\n").unwrap();

        let mgr = ConfigTxManager::new(&target, &snaps, DEFAULT_MAX_SNAPSHOTS);
        let err = mgr
            .rollback(Some("../evil"))
            .expect_err("路径穿越 snapshot_id 必须拒绝");
        assert!(matches!(err, TxError::SnapshotNotFound(_)));
        assert_eq!(fs::read_to_string(&target).unwrap(), "com.example.orig\n");

        // 正常提交生成快照，随后篡改 .bak 内容验证 SHA-256 校验拦截
        let res = mgr
            .apply(
                "com.example.new\n",
                &NoopValidator,
                TxApplyOptions::default(),
            )
            .expect("提交应成功");
        let snap_id = res.backup_snapshot_id.expect("应生成备份快照");
        fs::write(snaps.join(format!("{snap_id}.bak")), "tampered\n").unwrap();
        let corrupt_err = mgr
            .rollback(Some(&snap_id))
            .expect_err("损坏快照应拒绝回滚");
        assert!(matches!(corrupt_err, TxError::ValidationFailed(_)));
    }

    #[test]
    fn hardens_file_mode_on_apply_and_rollback() {
        let dir = tempdir().expect("创建临时目录应成功");
        let target = dir.path().join("config.yaml");
        let snaps = dir.path().join("snapshots");
        fs::write(&target, "mixed-port: 7890\n").unwrap();

        let mgr = ConfigTxManager::new(&target, &snaps, DEFAULT_MAX_SNAPSHOTS)
            .with_permissions(0o640, Some(NET_ADMIN_GID));
        mgr.apply(
            "mixed-port: 7891\n",
            &NoopValidator,
            TxApplyOptions::default(),
        )
        .expect("提交应成功");
        let mode_after_apply = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode_after_apply, 0o640);
        let snap_dir_mode = fs::metadata(&snaps).unwrap().permissions().mode() & 0o777;
        assert_eq!(snap_dir_mode, 0o750);
        let latest_snap = mgr.list_snapshots().unwrap().into_iter().next().unwrap();
        let bak_mode = fs::metadata(snaps.join(format!("{}.bak", latest_snap.snapshot_id)))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        let meta_mode = fs::metadata(snaps.join(format!("{}.meta.json", latest_snap.snapshot_id)))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(bak_mode, 0o640);
        assert_eq!(meta_mode, 0o640);

        mgr.rollback(None).expect("回滚应成功");
        let mode_after_rb = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode_after_rb, 0o640);
    }
}
