//! `ProxyCore` 抽象、`MihomoCore` 进程生命周期监督、`MihomoValidator`（`-t` 预检）与退避监督器。

use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use helm_config::{ConfigValidator, CoreEngine, HelmdConfig};
use helm_proto::CoreState;
use rustix::fs::Mode;
use rustix::process::{getuid, kill_process, setrlimit, umask, Pid, Resource, Rlimit, Signal};
use thiserror::Error;

use crate::api_client::{MihomoApiClient, MihomoEndpoint};
use crate::config_translate::{translate_clash_yaml_for_meow, TranslateOptions};
use crate::log_rotator::RotatingLog;
use crate::proc_scan::{
    classify_port_occupier, find_core_pids, read_proc_comm, read_proc_info, resolve_user_group,
    scan_port_occupiers, PortAction, ALLOWED_CORE_COMMS,
};

/// `cache.db` 自动重建阈值（超过 32 MiB 时启动前清理，防止 bbolt 长期单调膨胀）。
pub const MAX_CACHE_DB_BYTES: u64 = 32 * 1024 * 1024;
/// 当 `meow` 二进制未打 G6 补丁时触发兜底转译的提示文案。
pub const MEOW_REJECT_FALLBACK_WARNING: &str =
    "检测到未支持 type: reject 的 meow 二进制，已自动启用兜底转译";

static TEMP_TRANSLATE_SEQ: AtomicU64 = AtomicU64::new(1);

/// 根据活动引擎返回对应的核心可执行文件路径。
pub fn core_bin_path(cfg: &HelmdConfig, engine: CoreEngine) -> PathBuf {
    match engine {
        CoreEngine::Mihomo => PathBuf::from(&cfg.paths.bin_path),
        CoreEngine::Meow => PathBuf::from(&cfg.core.meow_bin_path),
    }
}

/// 根据活动引擎返回 `(stdout_log, stderr_log)` 路径。
pub fn core_log_paths(cfg: &HelmdConfig, engine: CoreEngine) -> (PathBuf, PathBuf) {
    let run_dir = PathBuf::from(&cfg.paths.run_path);
    match engine {
        CoreEngine::Mihomo => (
            run_dir.join(format!("{}.log", cfg.core.bin_name)),
            run_dir.join(format!("error_{}.log", cfg.core.bin_name)),
        ),
        CoreEngine::Meow => (run_dir.join("meow.log"), run_dir.join("error_meow.log")),
    }
}

/// 校验路径为存在的普通文件且具备可执行权限位（`0o111`）。
pub fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    meta.is_file() && (meta.permissions().mode() & 0o111) != 0
}

/// 若工作目录下的 `cache.db` 为普通文件且体积超过 `max_bytes`，则删除以便核心重建。
/// 清理失败不阻断启动，返回是否实际删除。
pub fn cleanup_oversized_cache_db(work_dir: &Path, max_bytes: u64) -> bool {
    let cache_path = work_dir.join("cache.db");
    let Ok(meta) = fs::metadata(&cache_path) else {
        return false;
    };
    if !meta.is_file() || meta.len() <= max_bytes {
        return false;
    }
    fs::remove_file(&cache_path).is_ok()
}

/// 核心进程管理错误类型。
#[derive(Debug, Error)]
pub enum ProcError {
    #[error("不支持的代理核心名称：`{0}`（仅允许 `clash` / `mihomo`）")]
    UnsupportedCore(String),

    #[error("核心可执行文件不存在或不可执行：`{0}`")]
    BinaryNotFound(PathBuf),

    #[error("核心配置 `-t` 预检失败：{0}")]
    ConfigCheckFailed(String),

    #[error("端口 {port} 被未知进程 `{comm}`（PID {pid}）占用，按安全红线拒绝盲杀")]
    PortOccupiedByUnknown { port: u16, pid: u32, comm: String },

    #[error("核心启动参数或权限配置无效：{0}")]
    InvalidConfig(String),

    #[error("核心进程启动后提前退出（状态：{0}）")]
    ExitedEarly(String),

    #[error("等待核心就绪超时（{timeout_ms}ms）")]
    StartupTimeout { timeout_ms: u64 },

    #[error("停止核心进程（PID {pid}）失败：{reason}")]
    StopFailed { pid: u32, reason: String },

    #[error("I/O 错误：{0}")]
    Io(#[from] std::io::Error),
}

/// 运行中代理核心的状态摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoreStatusInfo {
    pub state: CoreState,
    pub pid: Option<u32>,
    pub uid_gid: Option<(u32, u32)>,
    pub rss_kb: Option<u64>,
    pub controller_ready: bool,
}

/// 代理核心统一抽象（一期实现 [`MihomoCore`]，后续可扩展 `SingBoxCore`）。
pub trait ProxyCore {
    fn validate_config(&self, config_path: &Path) -> Result<Vec<String>, ProcError>;
    fn start(&mut self) -> Result<u32, ProcError>;
    fn stop(&mut self) -> Result<(), ProcError>;
    fn restart(&mut self) -> Result<u32, ProcError> {
        self.stop()?;
        self.start()
    }
    fn status(&self) -> CoreStatusInfo;
    fn is_healthy(&self) -> bool;
}

/// 实现 [`helm_config::ConfigValidator`] 的双核 `-t` 预检器，可直接注入 `ConfigTxManager`。
#[derive(Debug, Clone)]
pub struct MihomoValidator {
    engine: CoreEngine,
    bin_path: PathBuf,
    work_dir: PathBuf,
}

impl MihomoValidator {
    pub fn new(bin_path: impl Into<PathBuf>, work_dir: impl Into<PathBuf>) -> Self {
        Self::for_engine(CoreEngine::Mihomo, bin_path, work_dir)
    }

    pub fn for_engine(
        engine: CoreEngine,
        bin_path: impl Into<PathBuf>,
        work_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            engine,
            bin_path: bin_path.into(),
            work_dir: work_dir.into(),
        }
    }

    pub fn from_config(cfg: &HelmdConfig) -> Self {
        Self::from_config_for_engine(cfg, cfg.core.engine)
    }

    pub fn from_config_for_engine(cfg: &HelmdConfig, engine: CoreEngine) -> Self {
        let work_dir = PathBuf::from(&cfg.paths.box_path).join(&cfg.core.bin_name);
        Self::for_engine(engine, core_bin_path(cfg, engine), work_dir)
    }

    /// 执行带可选超时保护的 `-t` 离线预检；在 `CoreEngine::Meow` 模式下自动对输入配置执行无损转译。
    pub fn validate_with_timeout(
        &self,
        staged_path: &Path,
        timeout: Option<Duration>,
    ) -> Result<Vec<String>, String> {
        if !self.bin_path.exists() {
            return Err(format!("核心二进制不存在：{}", self.bin_path.display()));
        }

        match self.engine {
            CoreEngine::Mihomo => {
                run_core_check_cmd(&self.bin_path, &self.work_dir, staged_path, timeout)?;
                Ok(Vec::new())
            }
            CoreEngine::Meow => {
                let raw = fs::read_to_string(staged_path)
                    .map_err(|e| format!("读取待预检配置 `{}` 失败：{e}", staged_path.display()))?;
                let primary = translate_clash_yaml_for_meow(&raw, TranslateOptions::default());
                let primary_tmp = TempTranslateFile::write_near(staged_path, &primary.yaml)?;
                match run_core_check_cmd(
                    &self.bin_path,
                    &self.work_dir,
                    primary_tmp.path(),
                    timeout,
                ) {
                    Ok(()) => Ok(Vec::new()),
                    Err(first_err) if first_err.contains("unsupported proxy type: reject") => {
                        let fallback = translate_clash_yaml_for_meow(
                            &raw,
                            TranslateOptions {
                                strip_reject_proxies: true,
                            },
                        );
                        let fallback_tmp =
                            TempTranslateFile::write_near(staged_path, &fallback.yaml)?;
                        run_core_check_cmd(
                            &self.bin_path,
                            &self.work_dir,
                            fallback_tmp.path(),
                            timeout,
                        )?;
                        Ok(vec![MEOW_REJECT_FALLBACK_WARNING.to_string()])
                    }
                    Err(err) => Err(err),
                }
            }
        }
    }
}

impl ConfigValidator for MihomoValidator {
    fn validate(&self, staged_path: &Path) -> Result<Vec<String>, String> {
        self.validate_with_timeout(staged_path, Some(Duration::from_secs(15)))
    }
}

struct TempTranslateFile {
    path: PathBuf,
}

impl TempTranslateFile {
    fn write_near(staged_path: &Path, content: &str) -> Result<Self, String> {
        let seq = TEMP_TRANSLATE_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = staged_path
            .parent()
            .filter(|p| p.exists())
            .map(Path::to_path_buf)
            .unwrap_or_else(std::env::temp_dir);
        let path = dir.join(format!(".meow_check_{}_{seq}.yaml", std::process::id()));
        fs::write(&path, content)
            .map_err(|e| format!("写入 meow 预检临时配置 `{}` 失败：{e}", path.display()))?;
        Ok(Self { path })
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempTranslateFile {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn run_core_check_cmd(
    bin_path: &Path,
    work_dir: &Path,
    cfg_path: &Path,
    timeout: Option<Duration>,
) -> Result<(), String> {
    let mut child = Command::new(bin_path)
        .arg("-t")
        .arg("-d")
        .arg(work_dir)
        .arg("-f")
        .arg(cfg_path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("执行 `{}` -t 失败：{e}", bin_path.display()))?;

    let mut stdout_pipe = child.stdout.take();
    let mut stderr_pipe = child.stderr.take();
    let stdout_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stdout_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });
    let stderr_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(ref mut r) = stderr_pipe {
            let _ = r.read_to_end(&mut buf);
        }
        buf
    });

    let status = if let Some(limit) = timeout {
        let deadline = Instant::now() + limit;
        loop {
            match child.try_wait() {
                Ok(Some(st)) => break st,
                Ok(None) => {
                    if Instant::now() >= deadline {
                        let _ = child.kill();
                        let _ = child.wait();
                        let _ = stdout_handle.join();
                        let _ = stderr_handle.join();
                        return Err(format!("核心 `-t` 预检超时（>{}ms）", limit.as_millis()));
                    }
                    thread::sleep(Duration::from_millis(25));
                }
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(format!("等待核心 `-t` 退出失败：{e}"));
                }
            }
        }
    } else {
        child
            .wait()
            .map_err(|e| format!("等待核心 `-t` 退出失败：{e}"))?
    };

    let stdout_bytes = stdout_handle.join().unwrap_or_default();
    let stderr_bytes = stderr_handle.join().unwrap_or_default();

    if status.success() {
        return Ok(());
    }

    let stdout = String::from_utf8_lossy(&stdout_bytes);
    let stderr = String::from_utf8_lossy(&stderr_bytes);
    let detail = [stderr.trim(), stdout.trim()]
        .into_iter()
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" | ");
    Err(if detail.is_empty() {
        format!("核心 `-t` 返回非零退出码：{status}")
    } else {
        detail
    })
}

/// 退避重启监督器：连续异常崩溃达到上限（默认 3 次）后通知上层触发 `disarm()` 防断网兜底。
#[derive(Debug, Clone)]
pub struct RestartSupervisor {
    max_consecutive_failures: u32,
    consecutive_failures: u32,
    base_backoff: Duration,
    max_backoff: Duration,
}

impl RestartSupervisor {
    pub fn new(max_consecutive_failures: u32) -> Self {
        Self {
            max_consecutive_failures: max_consecutive_failures.max(1),
            consecutive_failures: 0,
            base_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(10),
        }
    }

    /// 记录一次核心异常退出，返回是否允许继续重试以及本次退避时长；
    /// 若返回 `None`，表示已达连续失败上限，上层应立即 `disarm()` 放行直连。
    pub fn record_failure(&mut self) -> Option<Duration> {
        self.consecutive_failures += 1;
        if self.consecutive_failures > self.max_consecutive_failures {
            return None;
        }
        let mult = 1u32 << (self.consecutive_failures - 1).min(4);
        let delay = self.base_backoff.saturating_mul(mult).min(self.max_backoff);
        Some(delay)
    }

    /// 核心恢复健康稳定运行后重置失败计数。
    pub fn record_healthy(&mut self) {
        self.consecutive_failures = 0;
    }

    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }
}

/// `mihomo` / `meow` 双核代理核心生产管理器。
#[derive(Debug)]
pub struct MihomoCore {
    cfg: HelmdConfig,
    child: Option<Child>,
    proc_root: PathBuf,
    startup_timeout: Duration,
    check_ports_before_start: bool,
    meow_strip_reject: bool,
}

impl MihomoCore {
    pub fn new(cfg: HelmdConfig) -> Self {
        Self {
            cfg,
            child: None,
            proc_root: PathBuf::from("/proc"),
            startup_timeout: Duration::from_secs(8),
            check_ports_before_start: true,
            meow_strip_reject: false,
        }
    }

    /// 供单元测试覆盖 `/proc` 路径、超时或端口扫描行为。
    pub fn with_startup_timeout(mut self, timeout: Duration) -> Self {
        self.startup_timeout = timeout;
        self
    }

    pub fn with_port_check(mut self, enabled: bool) -> Self {
        self.check_ports_before_start = enabled;
        self
    }

    /// 热更新核心管理器持有的 `HelmdConfig` 副本，确保配置提交或回滚后与守护状态同步。
    pub fn update_config(&mut self, cfg: HelmdConfig) {
        self.cfg = cfg;
    }

    /// 主动回收已退出的受管子进程（防止僵尸态驻留），并在退出时清理残留 pid 与 UDS 控制面文件。
    pub fn reap_if_exited(&mut self) -> bool {
        let exited = match self.child.as_mut() {
            Some(child) => matches!(child.try_wait(), Ok(Some(_)) | Err(_)),
            None => false,
        };
        if exited {
            self.child = None;
            let _ = fs::remove_file(&self.cfg.paths.pid_file);
            let _ = fs::remove_file(self.controller_socket_path());
        }
        exited
    }

    pub fn work_dir(&self) -> PathBuf {
        PathBuf::from(&self.cfg.paths.box_path).join(&self.cfg.core.bin_name)
    }

    pub fn active_engine(&self) -> CoreEngine {
        self.cfg.core.engine
    }

    pub fn active_bin_path(&self) -> PathBuf {
        core_bin_path(&self.cfg, self.cfg.core.engine)
    }

    pub fn config_yaml_path(&self) -> PathBuf {
        self.work_dir().join("config.yaml")
    }

    pub fn meow_runtime_yaml_path(&self) -> PathBuf {
        PathBuf::from(&self.cfg.paths.run_path).join("meow.runtime.yaml")
    }

    pub fn stdout_log_path(&self) -> PathBuf {
        core_log_paths(&self.cfg, self.cfg.core.engine).0
    }

    pub fn stderr_log_path(&self) -> PathBuf {
        core_log_paths(&self.cfg, self.cfg.core.engine).1
    }

    pub fn set_meow_strip_reject(&mut self, strip: bool) {
        self.meow_strip_reject = strip;
    }

    /// 准备当前活动核心实际消费的配置路径：
    /// - `Mihomo`：直接返回 `helm/clash/config.yaml`；
    /// - `Meow`：基于 `config.yaml` 无损转译并原子写入 `run/meow.runtime.yaml`（绝不修改原配置）。
    pub fn prepare_effective_config(&self) -> Result<PathBuf, ProcError> {
        let src = self.config_yaml_path();
        match self.cfg.core.engine {
            CoreEngine::Mihomo => Ok(src),
            CoreEngine::Meow => {
                let raw = fs::read_to_string(&src)?;
                let translated = translate_clash_yaml_for_meow(
                    &raw,
                    TranslateOptions {
                        strip_reject_proxies: self.meow_strip_reject,
                    },
                );
                let run_dir = PathBuf::from(&self.cfg.paths.run_path);
                fs::create_dir_all(&run_dir)?;
                helm_config::harden_dir_permissions(
                    &run_dir,
                    0o750,
                    Some(helm_config::NET_ADMIN_GID),
                );
                let target = self.meow_runtime_yaml_path();
                let seq = TEMP_TRANSLATE_SEQ.fetch_add(1, Ordering::Relaxed);
                let tmp = run_dir.join(format!(".meow.runtime.{}.{seq}.tmp", std::process::id()));
                {
                    let mut f = File::create(&tmp)?;
                    f.write_all(translated.yaml.as_bytes())?;
                    f.sync_all()?;
                }
                helm_config::harden_file_permissions(&tmp, 0o640, Some(helm_config::NET_ADMIN_GID));
                fs::rename(&tmp, &target)?;
                helm_config::harden_file_permissions(
                    &target,
                    0o640,
                    Some(helm_config::NET_ADMIN_GID),
                );
                Ok(target)
            }
        }
    }

    pub fn controller_socket_path(&self) -> PathBuf {
        PathBuf::from(&self.cfg.ipc.core_controller_unix)
    }

    /// 返回指向当前 `mihomo` 私有 UDS 控制面的 API 客户端。
    pub fn api_client(&self) -> MihomoApiClient {
        MihomoApiClient::new(MihomoEndpoint::UnixSocket(self.controller_socket_path()))
    }

    fn raise_nofile_limit() {
        for target in [1_000_000u64, 65_536u64] {
            let limit = Rlimit {
                current: Some(target),
                maximum: Some(target),
            };
            if setrlimit(Resource::Nofile, limit).is_ok() {
                break;
            }
        }
    }

    /// 安全检查并清理被残留核心占用的端口；遇到非核心进程立即拒绝并返回错误。
    fn ensure_ports_free(&self) -> Result<(), ProcError> {
        if !self.check_ports_before_start {
            return Ok(());
        }
        let ports = [
            self.cfg.ports.redir_port,
            self.cfg.ports.tproxy_port,
            self.cfg.ports.clash_dns_port,
        ];
        let occupiers = scan_port_occupiers(&ports);
        let mut stale_core_pids = Vec::new();

        for occ in occupiers {
            let comm = read_proc_comm(&self.proc_root, occ.pid)
                .or(occ.ss_process_name)
                .unwrap_or_else(|| "unknown".to_string());
            match classify_port_occupier(&comm, ALLOWED_CORE_COMMS) {
                PortAction::SafeToTerminate => {
                    if !stale_core_pids.contains(&occ.pid) {
                        stale_core_pids.push(occ.pid);
                    }
                }
                PortAction::RefuseUnknownProcess => {
                    return Err(ProcError::PortOccupiedByUnknown {
                        port: occ.port,
                        pid: occ.pid,
                        comm,
                    });
                }
            }
        }

        for pid in stale_core_pids {
            terminate_pid_gracefully(&self.proc_root, pid, Duration::from_secs(2))?;
        }
        Ok(())
    }

    fn expected_comm_matches(&self, comm: &str) -> bool {
        let trimmed = comm.trim();
        match self.cfg.core.engine {
            CoreEngine::Mihomo => {
                trimmed == self.cfg.core.bin_name || trimmed == "clash" || trimmed == "mihomo"
            }
            CoreEngine::Meow => trimmed == "meow",
        }
    }

    fn active_pid(&self) -> Option<u32> {
        if let Some(child) = &self.child {
            return Some(child.id());
        }
        if let Ok(raw) = fs::read_to_string(&self.cfg.paths.pid_file) {
            if let Ok(pid) = raw.trim().parse::<u32>() {
                if let Some(comm) = read_proc_comm(&self.proc_root, pid) {
                    if self.expected_comm_matches(&comm) {
                        return Some(pid);
                    }
                }
            }
        }
        let lookup_name = match self.cfg.core.engine {
            CoreEngine::Mihomo => self.cfg.core.bin_name.as_str(),
            CoreEngine::Meow => "meow",
        };
        find_core_pids(&self.proc_root, lookup_name)
            .into_iter()
            .next()
    }
    /// 跳过 `-t` 预检直接启动核心（供已在锁外完成预检的 `core.switch` / 开机流程调用，
    /// 避免在持有全局 `DaemonState` 锁期间重复执行最长 15s 的 `-t` 预检并保留预检结果 `strip_reject`）。
    pub fn start_prevalidated(&mut self, strip_reject: bool) -> Result<u32, ProcError> {
        self.meow_strip_reject = strip_reject;
        self.start_inner(true)
    }

    fn start_inner(&mut self, skip_validate: bool) -> Result<u32, ProcError> {
        if self.cfg.core.bin_name != "clash" && self.cfg.core.bin_name != "mihomo" {
            return Err(ProcError::UnsupportedCore(self.cfg.core.bin_name.clone()));
        }

        let engine = self.cfg.core.engine;
        let bin_path = self.active_bin_path();
        if !is_executable_file(&bin_path) {
            return Err(ProcError::BinaryNotFound(bin_path));
        }

        // 若已有受管进程仍在运行则直接返回其 PID
        if let Some(child) = self.child.as_mut() {
            if child.try_wait()?.is_none() {
                return Ok(child.id());
            }
            self.child = None;
        }

        // 1. 启动前预检 config.yaml（Meow 模式下自动转译并探测是否需兜底剥离 type: reject）
        if !skip_validate {
            let cfg_yaml = self.config_yaml_path();
            let warnings = self.validate_config(&cfg_yaml)?;
            if engine == CoreEngine::Meow {
                self.meow_strip_reject = warnings.iter().any(|w| w == MEOW_REJECT_FALLBACK_WARNING);
            }
        }

        // 2. 安全端口冲突检查（绝不盲杀未知进程）
        self.ensure_ports_free()?;

        // 2.5 Mihomo 模式若 cache.db 超过 32 MiB 则启动前自动清理重建，防止 mmap RSS 单调膨胀
        if engine == CoreEngine::Mihomo {
            let _ = cleanup_oversized_cache_db(&self.work_dir(), MAX_CACHE_DB_BYTES);
        }

        // 3. 准备运行目录、UDS 目录、派生配置与日志输出文件
        let run_dir = PathBuf::from(&self.cfg.paths.run_path);
        fs::create_dir_all(&run_dir)?;
        helm_config::harden_dir_permissions(&run_dir, 0o750, Some(helm_config::NET_ADMIN_GID));
        let ctl_sock = self.controller_socket_path();
        if let Some(sock_dir) = ctl_sock.parent() {
            fs::create_dir_all(sock_dir)?;
        }
        if ctl_sock.exists() {
            let _ = fs::remove_file(&ctl_sock);
        }

        let (uid, gid) =
            resolve_user_group(&self.cfg.core.box_user_group).map_err(ProcError::InvalidConfig)?;

        Self::raise_nofile_limit();

        let (stdout_log_path, stderr_log_path) = core_log_paths(&self.cfg, engine);
        let max_log_bytes = self.cfg.logging.max_file_bytes.max(64 * 1024);
        let max_log_files = self.cfg.logging.max_files.max(1);

        let mut cmd = Command::new(&bin_path);
        match engine {
            CoreEngine::Mihomo => {
                cmd.arg("-d")
                    .arg(self.work_dir())
                    .arg("-ext-ctl-unix")
                    .arg(&ctl_sock);
                if self.cfg.core.mihomo_gogc > 0 {
                    cmd.env("GOGC", self.cfg.core.mihomo_gogc.to_string());
                }
                if self.cfg.core.mihomo_memlimit_mib > 0 {
                    cmd.env(
                        "GOMEMLIMIT",
                        format!("{}MiB", self.cfg.core.mihomo_memlimit_mib),
                    );
                }
            }
            CoreEngine::Meow => {
                let runtime_yaml = self.prepare_effective_config()?;
                cmd.arg("-d")
                    .arg(self.work_dir())
                    .arg("-f")
                    .arg(&runtime_yaml)
                    .arg("--ext-ctl-unix")
                    .arg(&ctl_sock);
            }
        }
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        // 仅在当前进程具备 root 权限时降权至配置的 uid:gid（safe CommandExt）
        if getuid().is_root() {
            cmd.uid(uid).gid(gid);
        }

        // 收敛既有 fakeip-*.json 权限，并收敛子核心 umask（0027），防止落成 0666 全局可写
        for name in ["fakeip-v4.json", "fakeip-v6.json"] {
            let fakeip_path = self.work_dir().join(name);
            if fakeip_path.exists() {
                helm_config::harden_file_permissions(
                    &fakeip_path,
                    0o640,
                    Some(helm_config::NET_ADMIN_GID),
                );
            }
        }
        let prev_umask = umask(Mode::from_raw_mode(0o027));
        let spawn_result = cmd.spawn();
        let _ = umask(prev_umask);
        let mut child = spawn_result?;
        if let Some(stdout_pipe) = child.stdout.take() {
            spawn_pipe_to_rotating_log(stdout_pipe, stdout_log_path, max_log_bytes, max_log_files);
        }
        if let Some(stderr_pipe) = child.stderr.take() {
            spawn_pipe_to_rotating_log(stderr_pipe, stderr_log_path, max_log_bytes, max_log_files);
        }
        let pid = child.id();
        let _ = fs::write(&self.cfg.paths.pid_file, format!("{pid}\n"));
        helm_config::harden_file_permissions(
            Path::new(&self.cfg.paths.pid_file),
            0o640,
            Some(helm_config::NET_ADMIN_GID),
        );

        // 4. 等待控制 UDS 真正创建并可连通，期间检测是否早退（禁止被其他早期 socket fd 短路）
        let deadline = Instant::now() + self.startup_timeout;
        let ready = loop {
            if let Some(exit_status) = child.try_wait()? {
                let _ = fs::remove_file(&self.cfg.paths.pid_file);
                return Err(ProcError::ExitedEarly(exit_status.to_string()));
            }
            if is_controller_socket_ready(&ctl_sock) {
                break true;
            }
            if Instant::now() >= deadline {
                break false;
            }
            thread::sleep(Duration::from_millis(50));
        };

        if !ready {
            let _ = child.kill();
            let _ = child.wait();
            let _ = fs::remove_file(&self.cfg.paths.pid_file);
            return Err(ProcError::StartupTimeout {
                timeout_ms: self.startup_timeout.as_millis() as u64,
            });
        }

        // 收紧内部控制 UDS 权限为 0600（仅 uid=0 独占，满足 meow-rs 强校验且禁止非 root 绕过 helmd）
        if ctl_sock.exists() {
            let _ = fs::set_permissions(&ctl_sock, fs::Permissions::from_mode(0o600));
        }

        self.child = Some(child);
        Ok(pid)
    }
}

impl ProxyCore for MihomoCore {
    fn validate_config(&self, config_path: &Path) -> Result<Vec<String>, ProcError> {
        let validator = MihomoValidator::from_config(&self.cfg);
        validator
            .validate(config_path)
            .map_err(ProcError::ConfigCheckFailed)
    }

    fn start(&mut self) -> Result<u32, ProcError> {
        self.start_inner(false)
    }

    fn stop(&mut self) -> Result<(), ProcError> {
        if let Some(mut child) = self.child.take() {
            let pid = child.id();
            if let Some(raw_pid) = Pid::from_raw(pid as i32) {
                let _ = kill_process(raw_pid, Signal::TERM);
            }
            let deadline = Instant::now() + Duration::from_secs(3);
            loop {
                if child.try_wait()?.is_some() {
                    break;
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    break;
                }
                thread::sleep(Duration::from_millis(50));
            }
        } else if let Some(pid) = self.active_pid() {
            terminate_pid_gracefully(&self.proc_root, pid, Duration::from_secs(3))?;
        }

        let _ = fs::remove_file(&self.cfg.paths.pid_file);
        let ctl_sock = self.controller_socket_path();
        if ctl_sock.exists() {
            let _ = fs::remove_file(&ctl_sock);
        }
        Ok(())
    }

    fn status(&self) -> CoreStatusInfo {
        let Some(pid) = self.active_pid() else {
            return CoreStatusInfo {
                state: CoreState::Stopped,
                pid: None,
                uid_gid: None,
                rss_kb: None,
                controller_ready: false,
            };
        };

        let Some(info) = read_proc_info(&self.proc_root, pid) else {
            return CoreStatusInfo {
                state: CoreState::Stopped,
                pid: None,
                uid_gid: None,
                rss_kb: None,
                controller_ready: false,
            };
        };
        let controller_ready = self.controller_socket_path().exists();
        let state = if controller_ready || info.has_socket_fd {
            CoreState::Running
        } else {
            CoreState::Starting
        };

        CoreStatusInfo {
            state,
            pid: Some(pid),
            uid_gid: info.uid.zip(info.gid),
            rss_kb: info.rss_kb,
            controller_ready,
        }
    }

    fn is_healthy(&self) -> bool {
        if self.active_pid().is_none() {
            return false;
        }
        self.api_client().get_version().is_ok()
    }
}

/// 验证控制面 UDS 路径已创建且 listener 已就绪可连（短超时配置避免阻塞）。
fn is_controller_socket_ready(ctl_sock: &Path) -> bool {
    if !ctl_sock.exists() {
        return false;
    }
    match UnixStream::connect(ctl_sock) {
        Ok(stream) => {
            let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
            let _ = stream.set_write_timeout(Some(Duration::from_millis(200)));
            true
        }
        Err(_) => false,
    }
}

/// 将子进程管道输出按行转发至定长轮转日志（2 MB × 3），子进程退出管道 EOF 后线程自动结束。
fn spawn_pipe_to_rotating_log<R: std::io::Read + Send + 'static>(
    pipe: R,
    log_path: PathBuf,
    max_file_bytes: u64,
    max_files: usize,
) {
    let _ = thread::Builder::new()
        .name("helm-core-log".to_string())
        .spawn(move || {
            let mut rotator = RotatingLog::open(log_path, max_file_bytes, max_files).ok();
            let mut reader = BufReader::new(pipe);
            let mut line = Vec::with_capacity(512);
            loop {
                line.clear();
                match reader.read_until(b'\n', &mut line) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        if let Some(rot) = rotator.as_mut() {
                            let _ = rot.write_raw(&line);
                        }
                    }
                }
            }
        });
}

fn is_pid_alive_non_zombie(proc_root: &Path, pid: u32) -> bool {
    let pid_dir = proc_root.join(pid.to_string());
    if !pid_dir.exists() {
        return false;
    }
    if let Ok(status) = fs::read_to_string(pid_dir.join("status")) {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("State:") {
                if rest.trim_start().starts_with('Z') {
                    return false;
                }
                break;
            }
        }
    }
    true
}

fn terminate_pid_gracefully(proc_root: &Path, pid: u32, grace: Duration) -> Result<(), ProcError> {
    let Some(raw_pid) = Pid::from_raw(pid as i32) else {
        return Ok(());
    };
    if !is_pid_alive_non_zombie(proc_root, pid) {
        return Ok(());
    }
    let _ = kill_process(raw_pid, Signal::TERM);
    let deadline = Instant::now() + grace;
    while is_pid_alive_non_zombie(proc_root, pid) {
        if Instant::now() >= deadline {
            let _ = kill_process(raw_pid, Signal::KILL);
            thread::sleep(Duration::from_millis(100));
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    if is_pid_alive_non_zombie(proc_root, pid) {
        return Err(ProcError::StopFailed {
            pid,
            reason: "SIGKILL 后进程目录依然存在".to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use helm_config::{ConfigTxManager, TxApplyOptions, TxError, DEFAULT_MAX_SNAPSHOTS};
    use tempfile::tempdir;

    use super::*;

    fn write_mock_mihomo_script(dir: &Path) -> PathBuf {
        let script_path = dir.join("clash");
        let script = r#"#!/usr/bin/env python3
import os, signal, socket, sys, time

args = sys.argv[1:]
if len(args) > 0 and args[0] == "-t":
    cfg = ""
    i = 1
    while i < len(args):
        if args[i] == "-f" and i + 1 < len(args):
            cfg = args[i + 1]
            i += 2
        else:
            i += 1
    try:
        with open(cfg, "r", encoding="utf-8") as fh:
            if "INVALID_YAML" in fh.read():
                sys.stderr.write("line 1: invalid config syntax\n")
                sys.exit(1)
    except OSError:
        pass
    print("configuration file test is successful")
    sys.exit(0)

sock_path = ""
i = 0
while i < len(args):
    if args[i] == "-ext-ctl-unix" and i + 1 < len(args):
        sock_path = args[i + 1]
        i += 2
    else:
        i += 1

srv = None
if sock_path:
    if os.path.exists(sock_path):
        os.unlink(sock_path)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(8)

def _stop(_sig, _frame):
    if srv is not None:
        try:
            srv.close()
        except OSError:
            pass
    sys.exit(0)

signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)
time.sleep(30)
"#;
        fs::write(&script_path, script).expect("写入模拟脚本应成功");
        let mut perms = fs::metadata(&script_path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms).unwrap();
        script_path
    }

    #[test]
    fn mihomo_validator_integrates_with_config_tx_manager() {
        let dir = tempdir().expect("创建临时目录应成功");
        let bin = write_mock_mihomo_script(dir.path());
        let work_dir = dir.path().join("clash_work");
        fs::create_dir_all(&work_dir).unwrap();
        let target = work_dir.join("config.yaml");
        fs::write(&target, "mixed-port: 7890\n").unwrap();

        let validator = MihomoValidator::new(&bin, &work_dir);
        let tx = ConfigTxManager::new(&target, dir.path().join("snaps"), DEFAULT_MAX_SNAPSHOTS);

        // 非法配置必须被 mihomo -t 拦截且原文件不变
        let err = tx
            .apply("INVALID_YAML: [\n", &validator, TxApplyOptions::default())
            .expect_err("非法 YAML 必须被拦截");
        assert!(matches!(err, TxError::ValidationFailed(msg) if msg.contains("invalid config")));
        assert_eq!(fs::read_to_string(&target).unwrap(), "mixed-port: 7890\n");

        // 合法配置应通过预检并原子提交
        let ok = tx
            .apply("mixed-port: 7891\n", &validator, TxApplyOptions::default())
            .expect("合法 YAML 应提交成功");
        assert!(ok.backup_snapshot_id.is_some());
        assert_eq!(fs::read_to_string(&target).unwrap(), "mixed-port: 7891\n");
    }

    #[test]
    fn mihomo_core_starts_tracks_pid_and_stops_cleanly() {
        let dir = tempdir().expect("创建临时目录应成功");
        let bin = write_mock_mihomo_script(dir.path());
        let clash_dir = dir.path().join("clash_box").join("clash");
        let run_dir = dir.path().join("run");
        fs::create_dir_all(&clash_dir).unwrap();
        fs::write(clash_dir.join("config.yaml"), "mixed-port: 7890\n").unwrap();

        let mut cfg = HelmdConfig::default();
        cfg.paths.box_path = dir.path().join("clash_box").to_string_lossy().into_owned();
        cfg.paths.bin_path = bin.to_string_lossy().into_owned();
        cfg.paths.run_path = run_dir.to_string_lossy().into_owned();
        cfg.paths.pid_file = run_dir.join("clash.pid").to_string_lossy().into_owned();
        cfg.ipc.core_controller_unix = run_dir.join("core.sock").to_string_lossy().into_owned();

        let mut core = MihomoCore::new(cfg)
            .with_port_check(false)
            .with_startup_timeout(Duration::from_secs(3));
        let pid = core.start().expect("启动模拟核心应成功");
        assert!(pid > 0);
        assert!(core.controller_socket_path().exists());

        core.stop().expect("停止模拟核心应成功");
        assert!(!core.controller_socket_path().exists());
    }

    #[test]
    fn restart_supervisor_caps_consecutive_failures_and_resets() {
        let mut sup = RestartSupervisor::new(3);
        assert_eq!(sup.record_failure(), Some(Duration::from_secs(1)));
        assert_eq!(sup.record_failure(), Some(Duration::from_secs(2)));
        assert_eq!(sup.record_failure(), Some(Duration::from_secs(4)));
        assert_eq!(sup.record_failure(), None);

        sup.record_healthy();
        assert_eq!(sup.consecutive_failures(), 0);
        assert_eq!(sup.record_failure(), Some(Duration::from_secs(1)));
    }

    #[test]
    fn mihomo_core_injects_go_memory_env_without_godebug() {
        let dir = tempdir().expect("创建临时目录应成功");
        let env_dump = dir.path().join("env_dump.txt");
        let script_path = dir.path().join("clash");
        let script = format!(
            r#"#!/usr/bin/env python3
import os, signal, socket, sys, time

args = sys.argv[1:]
if len(args) > 0 and args[0] == "-t":
    sys.exit(0)

with open("{dump}", "w", encoding="utf-8") as fh:
    fh.write(f"GOGC={{os.environ.get('GOGC', '<unset>')}}\n")
    fh.write(f"GOMEMLIMIT={{os.environ.get('GOMEMLIMIT', '<unset>')}}\n")
    fh.write(f"GODEBUG={{os.environ.get('GODEBUG', '<unset>')}}\n")

sock_path = ""
i = 0
while i < len(args):
    if args[i] == "-ext-ctl-unix" and i + 1 < len(args):
        sock_path = args[i + 1]
        i += 2
    else:
        i += 1

srv = None
if sock_path:
    if os.path.exists(sock_path):
        os.unlink(sock_path)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(8)

signal.signal(signal.SIGTERM, lambda _s, _f: sys.exit(0))
signal.signal(signal.SIGINT, lambda _s, _f: sys.exit(0))
time.sleep(30)
"#,
            dump = env_dump.display()
        );
        fs::write(&script_path, script).expect("写入模拟脚本应成功");
        let mut perms = fs::metadata(&script_path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms).unwrap();

        let clash_dir = dir.path().join("clash_box").join("clash");
        let run_dir = dir.path().join("run");
        fs::create_dir_all(&clash_dir).unwrap();
        fs::write(clash_dir.join("config.yaml"), "mixed-port: 7890\n").unwrap();

        let mut cfg = HelmdConfig::default();
        cfg.paths.box_path = dir.path().join("clash_box").to_string_lossy().into_owned();
        cfg.paths.bin_path = script_path.to_string_lossy().into_owned();
        cfg.paths.run_path = run_dir.to_string_lossy().into_owned();
        cfg.paths.pid_file = run_dir.join("clash.pid").to_string_lossy().into_owned();
        cfg.ipc.core_controller_unix = run_dir.join("core.sock").to_string_lossy().into_owned();

        // 1. 默认配置应注入 GOGC=35、GOMEMLIMIT=96MiB，且不得注入 madvdontneed
        let mut core = MihomoCore::new(cfg.clone())
            .with_port_check(false)
            .with_startup_timeout(Duration::from_secs(3));
        core.start().expect("启动模拟核心应成功");
        core.stop().expect("停止模拟核心应成功");

        let dumped = fs::read_to_string(&env_dump).expect("应写出环境变量快照");
        assert!(dumped.contains("GOGC=35\n"), "实际输出: {dumped}");
        assert!(dumped.contains("GOMEMLIMIT=96MiB\n"), "实际输出: {dumped}");
        assert!(
            !dumped.contains("madvdontneed"),
            "不得注入 madvdontneed: {dumped}"
        );

        // 2. 配置为 0 时不应注入 GOGC / GOMEMLIMIT
        let _ = fs::remove_file(&env_dump);
        cfg.core.mihomo_gogc = 0;
        cfg.core.mihomo_memlimit_mib = 0;
        let mut core_disabled = MihomoCore::new(cfg)
            .with_port_check(false)
            .with_startup_timeout(Duration::from_secs(3));
        core_disabled.start().expect("禁用注入时启动模拟核心应成功");
        core_disabled.stop().expect("停止模拟核心应成功");

        let dumped_disabled = fs::read_to_string(&env_dump).expect("应写出环境变量快照");
        assert!(
            !dumped_disabled.contains("GOGC=35\n"),
            "禁用时不应注入 GOGC=35: {dumped_disabled}"
        );
        assert!(
            !dumped_disabled.contains("GOMEMLIMIT=96MiB\n"),
            "禁用时不应注入 GOMEMLIMIT=96MiB: {dumped_disabled}"
        );
    }

    #[test]
    fn cleanup_oversized_cache_db_removes_only_when_exceeding_limit() {
        let dir = tempdir().expect("创建临时目录应成功");
        let cache_path = dir.path().join("cache.db");

        // 不存在时返回 false
        assert!(!cleanup_oversized_cache_db(dir.path(), 128));

        // 等于阈值时保留
        fs::write(&cache_path, vec![0u8; 128]).unwrap();
        assert!(!cleanup_oversized_cache_db(dir.path(), 128));
        assert!(cache_path.exists());

        // 超过阈值时删除
        fs::write(&cache_path, vec![0u8; 129]).unwrap();
        assert!(cleanup_oversized_cache_db(dir.path(), 128));
        assert!(!cache_path.exists());
    }

    #[test]
    fn meow_engine_starts_with_double_dash_flag_translated_config_and_fixed_work_dir() {
        let dir = tempdir().expect("创建临时目录应成功");
        let args_dump = dir.path().join("meow_args.txt");
        let script_path = dir.path().join("meow");
        let script = format!(
            r#"#!/usr/bin/env python3
import os, signal, socket, sys, time

args = sys.argv[1:]
if len(args) > 0 and args[0] == "-t":
    sys.exit(0)

with open("{dump}", "w", encoding="utf-8") as fh:
    fh.write(f"ARGS={{' '.join(args)}}\n")
    fh.write(f"GOGC={{os.environ.get('GOGC', '<unset>')}}\n")
    fh.write(f"GOMEMLIMIT={{os.environ.get('GOMEMLIMIT', '<unset>')}}\n")

sock_path = ""
i = 0
while i < len(args):
    if args[i] == "--ext-ctl-unix" and i + 1 < len(args):
        sock_path = args[i + 1]
        i += 2
    else:
        i += 1

srv = None
if sock_path:
    if os.path.exists(sock_path):
        os.unlink(sock_path)
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(sock_path)
    srv.listen(8)

signal.signal(signal.SIGTERM, lambda _s, _f: sys.exit(0))
signal.signal(signal.SIGINT, lambda _s, _f: sys.exit(0))
time.sleep(30)
"#,
            dump = args_dump.display()
        );
        fs::write(&script_path, script).unwrap();
        let mut perms = fs::metadata(&script_path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms).unwrap();

        let clash_dir = dir.path().join("clash_box").join("clash");
        let run_dir = dir.path().join("run");
        fs::create_dir_all(&clash_dir).unwrap();
        let orig_yaml = "mixed-port: 7890\ntproxy-port: 1536\nfind-process-mode: always\n";
        fs::write(clash_dir.join("config.yaml"), orig_yaml).unwrap();

        let mut cfg = HelmdConfig::default();
        cfg.core.engine = CoreEngine::Meow;
        cfg.core.meow_bin_path = script_path.to_string_lossy().into_owned();
        cfg.paths.box_path = dir.path().join("clash_box").to_string_lossy().into_owned();
        cfg.paths.run_path = run_dir.to_string_lossy().into_owned();
        cfg.paths.pid_file = run_dir.join("clash.pid").to_string_lossy().into_owned();
        cfg.ipc.core_controller_unix = run_dir.join("core.sock").to_string_lossy().into_owned();

        let mut core = MihomoCore::new(cfg)
            .with_port_check(false)
            .with_startup_timeout(Duration::from_secs(3));
        assert_eq!(core.work_dir(), clash_dir);
        let pid = core.start().expect("启动模拟 meow 应成功");
        assert!(pid > 0);
        core.stop().expect("停止模拟 meow 应成功");

        let dumped = fs::read_to_string(&args_dump).expect("应记录启动参数");
        assert!(
            dumped.contains("--ext-ctl-unix"),
            "必须使用双短横线: {dumped}"
        );
        assert!(
            dumped.contains("meow.runtime.yaml"),
            "必须消费派生配置: {dumped}"
        );
        assert!(
            !dumped.contains("GOGC=35\n"),
            "meow 不应注入 Go GOGC: {dumped}"
        );
        assert!(
            !dumped.contains("GOMEMLIMIT=96MiB\n"),
            "meow 不应注入 Go GOMEMLIMIT: {dumped}"
        );

        // 原 config.yaml 零修改，派生 meow.runtime.yaml 含 udp: true
        assert_eq!(
            fs::read_to_string(clash_dir.join("config.yaml")).unwrap(),
            orig_yaml
        );
        let runtime_yaml = fs::read_to_string(run_dir.join("meow.runtime.yaml")).unwrap();
        assert!(runtime_yaml.contains("name: helm-tproxy"));
        assert!(runtime_yaml.contains("udp: true"));
        assert!(runtime_yaml.contains("global-client-fingerprint: chrome"));
    }

    #[test]
    fn meow_validator_falls_back_to_stripping_reject_when_unpatched() {
        let dir = tempdir().expect("创建临时目录应成功");
        let script_path = dir.path().join("meow");
        let script = r#"#!/bin/sh
cfg=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-f" ]; then
    cfg="$2"
    shift 2
  else
    shift
  fi
done
if grep -q "type: reject" "$cfg" 2>/dev/null; then
  echo "unsupported proxy type: reject" >&2
  exit 1
fi
exit 0
"#;
        fs::write(&script_path, script).unwrap();
        let mut perms = fs::metadata(&script_path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms).unwrap();

        let work_dir = dir.path().join("clash");
        fs::create_dir_all(&work_dir).unwrap();
        let cfg_file = work_dir.join("config.yaml");
        fs::write(
            &cfg_file,
            "mixed-port: 7890\nproxies:\n  - {name: ⛔️ 禁止·拒绝连接, type: reject}\n",
        )
        .unwrap();

        let validator = MihomoValidator::for_engine(CoreEngine::Meow, &script_path, &work_dir);
        let warnings = validator
            .validate(&cfg_file)
            .expect("未打补丁的 meow 应自动触发 reject 兜底并通过预检");
        assert!(warnings.iter().any(|w| w == MEOW_REJECT_FALLBACK_WARNING));
    }

    #[test]
    fn start_waits_for_controller_socket_listen_and_hardens_to_0600() {
        let dir = tempdir().expect("创建临时目录应成功");
        let early_sock = dir.path().join("unrelated.sock");
        let script_path = dir.path().join("clash");
        let script = format!(
            r#"#!/usr/bin/env python3
import os, signal, socket, sys, time

args = sys.argv[1:]
if len(args) > 0 and args[0] == "-t":
    sys.exit(0)

sock_path = ""
i = 0
while i < len(args):
    if args[i] == "-ext-ctl-unix" and i + 1 < len(args):
        sock_path = args[i + 1]
        i += 2
    else:
        i += 1

# 1. 启动之初先开一个无关监听 socket（模拟核心早期 DNS/代理端口，不得触发就绪短路）
early = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
early.bind("{early}")
early.listen(4)
time.sleep(0.20)

# 2. 仅 bind ctl_sock 尚未 listen，且权限故意设为 0660（不得提前就绪）
if os.path.exists(sock_path):
    os.unlink(sock_path)
ctl = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
ctl.bind(sock_path)
os.chmod(sock_path, 0o660)
time.sleep(0.15)

# 3. 正式 listen 后才允许 start() 返回，并由 helmd 收紧至 0600
ctl.listen(8)
signal.signal(signal.SIGTERM, lambda _s, _f: sys.exit(0))
signal.signal(signal.SIGINT, lambda _s, _f: sys.exit(0))
time.sleep(30)
"#,
            early = early_sock.display()
        );
        fs::write(&script_path, script).unwrap();
        let mut perms = fs::metadata(&script_path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms).unwrap();

        let clash_dir = dir.path().join("clash_box").join("clash");
        let run_dir = dir.path().join("run");
        fs::create_dir_all(&clash_dir).unwrap();
        fs::write(clash_dir.join("config.yaml"), "mixed-port: 7890\n").unwrap();

        let mut cfg = HelmdConfig::default();
        cfg.paths.box_path = dir.path().join("clash_box").to_string_lossy().into_owned();
        cfg.paths.bin_path = script_path.to_string_lossy().into_owned();
        cfg.paths.run_path = run_dir.to_string_lossy().into_owned();
        cfg.paths.pid_file = run_dir.join("clash.pid").to_string_lossy().into_owned();
        cfg.ipc.core_controller_unix = run_dir.join("core.sock").to_string_lossy().into_owned();

        let mut core = MihomoCore::new(cfg)
            .with_port_check(false)
            .with_startup_timeout(Duration::from_secs(3));
        let started_at = Instant::now();
        let pid = core.start().expect("等待控制面 UDS 就绪应成功");
        let elapsed = started_at.elapsed();

        assert!(pid > 0);
        assert!(
            elapsed >= Duration::from_millis(300),
            "不得被早期无关 socket 或未 listen 状态短路，实际耗时 {:?}",
            elapsed
        );
        let ctl_sock = core.controller_socket_path();
        assert!(ctl_sock.exists());
        assert!(
            UnixStream::connect(&ctl_sock).is_ok(),
            "返回时控制面 UDS 必须已可连通"
        );
        let mode = fs::metadata(&ctl_sock).unwrap().permissions().mode() & 0o7777;
        assert_eq!(
            mode, 0o600,
            "core.sock 必须统一收紧为 0600 以兼容 meow-rs 强校验，实际为 {mode:04o}"
        );

        core.stop().expect("停止模拟核心应成功");
    }

    #[test]
    fn start_prevalidated_skips_validation_and_preserves_strip_reject() {
        let dir = tempdir().expect("创建临时目录应成功");
        let script_path = dir.path().join("mock_meow_prevalidated.py");
        let script = r#"#!/usr/bin/env python3
import os, signal, socket, sys, time

args = sys.argv[1:]
if "-t" in args:
    sys.stderr.write("should not run -t during start_prevalidated\n")
    sys.exit(1)

sock_path = ""
i = 0
while i < len(args):
    if args[i] == "--ext-ctl-unix" and i + 1 < len(args):
        sock_path = args[i + 1]
        i += 2
    else:
        i += 1

if os.path.exists(sock_path):
    os.unlink(sock_path)
ctl = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
ctl.bind(sock_path)
ctl.listen(8)
signal.signal(signal.SIGTERM, lambda _s, _f: sys.exit(0))
signal.signal(signal.SIGINT, lambda _s, _f: sys.exit(0))
time.sleep(30)
"#;
        fs::write(&script_path, script).unwrap();
        let mut perms = fs::metadata(&script_path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&script_path, perms).unwrap();

        let clash_dir = dir.path().join("box").join("clash");
        let run_dir = dir.path().join("run");
        fs::create_dir_all(&clash_dir).unwrap();
        fs::write(
            clash_dir.join("config.yaml"),
            "\
mixed-port: 7890
proxies:
  - {name: Block, type: reject}
proxy-groups:
  - name: G
    type: select
    proxies:
      - Block
rules:
  - MATCH,Block
",
        )
        .unwrap();

        let mut cfg = HelmdConfig::default();
        cfg.core.engine = CoreEngine::Meow;
        cfg.paths.box_path = dir.path().join("box").to_string_lossy().into_owned();
        cfg.core.meow_bin_path = script_path.to_string_lossy().into_owned();
        cfg.paths.run_path = run_dir.to_string_lossy().into_owned();
        cfg.paths.pid_file = run_dir.join("clash.pid").to_string_lossy().into_owned();
        cfg.ipc.core_controller_unix = run_dir.join("core.sock").to_string_lossy().into_owned();

        let mut core = MihomoCore::new(cfg)
            .with_port_check(false)
            .with_startup_timeout(Duration::from_secs(3));

        // 常规 start() 会走 -t 预检并失败
        assert!(matches!(core.start(), Err(ProcError::ConfigCheckFailed(_))));

        // start_prevalidated(true) 必须跳过 -t 预检，并保留 strip_reject=true 写入 meow.runtime.yaml
        let pid = core
            .start_prevalidated(true)
            .expect("start_prevalidated 应跳过 -t 并成功启动");
        assert!(pid > 0);
        let runtime_yaml = fs::read_to_string(core.meow_runtime_yaml_path()).unwrap();
        assert!(!runtime_yaml.contains("type: reject"));
        assert!(runtime_yaml.contains("- REJECT"));
        assert!(runtime_yaml.contains("MATCH,REJECT"));

        core.stop().expect("停止模拟核心应成功");
    }
}
