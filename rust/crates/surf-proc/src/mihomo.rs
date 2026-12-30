//! `ProxyCore` 抽象、`MihomoCore` 进程生命周期监督、`MihomoValidator`（`-t` 预检）与退避监督器。

use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use rustix::process::{getuid, kill_process, setrlimit, Pid, Resource, Rlimit, Signal};
use surf_config::{ConfigValidator, SurfdConfig};
use surf_proto::CoreState;
use thiserror::Error;

use crate::api_client::{MihomoApiClient, MihomoEndpoint};
use crate::log_rotator::RotatingLog;
use crate::proc_scan::{
    classify_port_occupier, find_core_pids, process_has_socket_fd, read_proc_comm, read_proc_info,
    resolve_user_group, scan_port_occupiers, PortAction, ALLOWED_CORE_COMMS,
};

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

/// 实现 [`surf_config::ConfigValidator`] 的 `mihomo -t` 预检器，可直接注入 `ConfigTxManager`。
#[derive(Debug, Clone)]
pub struct MihomoValidator {
    bin_path: PathBuf,
    work_dir: PathBuf,
}

impl MihomoValidator {
    pub fn new(bin_path: impl Into<PathBuf>, work_dir: impl Into<PathBuf>) -> Self {
        Self {
            bin_path: bin_path.into(),
            work_dir: work_dir.into(),
        }
    }

    pub fn from_config(cfg: &SurfdConfig) -> Self {
        let work_dir = PathBuf::from(&cfg.paths.box_path).join(&cfg.core.bin_name);
        Self::new(&cfg.paths.bin_path, work_dir)
    }
}

impl ConfigValidator for MihomoValidator {
    fn validate(&self, staged_path: &Path) -> Result<Vec<String>, String> {
        if !self.bin_path.exists() {
            return Err(format!("核心二进制不存在：{}", self.bin_path.display()));
        }
        let output = Command::new(&self.bin_path)
            .arg("-t")
            .arg("-d")
            .arg(&self.work_dir)
            .arg("-f")
            .arg(staged_path)
            .output()
            .map_err(|e| format!("执行 `{}` -t 失败：{e}", self.bin_path.display()))?;

        if output.status.success() {
            return Ok(Vec::new());
        }

        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        let detail = [stderr.trim(), stdout.trim()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join(" | ");
        Err(if detail.is_empty() {
            format!("mihomo -t 返回非零退出码：{}", output.status)
        } else {
            detail
        })
    }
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

/// `mihomo` / `clash` 代理核心生产管理器。
#[derive(Debug)]
pub struct MihomoCore {
    cfg: SurfdConfig,
    child: Option<Child>,
    proc_root: PathBuf,
    startup_timeout: Duration,
    check_ports_before_start: bool,
}

impl MihomoCore {
    pub fn new(cfg: SurfdConfig) -> Self {
        Self {
            cfg,
            child: None,
            proc_root: PathBuf::from("/proc"),
            startup_timeout: Duration::from_secs(8),
            check_ports_before_start: true,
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

    /// 热更新核心管理器持有的 `SurfdConfig` 副本，确保配置提交或回滚后与守护状态同步。
    pub fn update_config(&mut self, cfg: SurfdConfig) {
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

    pub fn config_yaml_path(&self) -> PathBuf {
        self.work_dir().join("config.yaml")
    }

    pub fn controller_socket_path(&self) -> PathBuf {
        PathBuf::from(&self.cfg.ipc.mihomo_controller_unix)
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

    fn active_pid(&self) -> Option<u32> {
        if let Some(child) = &self.child {
            return Some(child.id());
        }
        if let Ok(raw) = fs::read_to_string(&self.cfg.paths.pid_file) {
            if let Ok(pid) = raw.trim().parse::<u32>() {
                if let Some(comm) = read_proc_comm(&self.proc_root, pid) {
                    if comm == self.cfg.core.bin_name {
                        return Some(pid);
                    }
                }
            }
        }
        find_core_pids(&self.proc_root, &self.cfg.core.bin_name)
            .into_iter()
            .next()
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
        if self.cfg.core.bin_name != "clash" && self.cfg.core.bin_name != "mihomo" {
            return Err(ProcError::UnsupportedCore(self.cfg.core.bin_name.clone()));
        }

        let bin_path = PathBuf::from(&self.cfg.paths.bin_path);
        if !bin_path.exists() {
            return Err(ProcError::BinaryNotFound(bin_path));
        }

        // 若已有受管进程仍在运行则直接返回其 PID
        if let Some(child) = self.child.as_mut() {
            if child.try_wait()?.is_none() {
                return Ok(child.id());
            }
            self.child = None;
        }

        // 1. 启动前预检 config.yaml
        let cfg_yaml = self.config_yaml_path();
        self.validate_config(&cfg_yaml)?;

        // 2. 安全端口冲突检查（绝不盲杀未知进程）
        self.ensure_ports_free()?;

        // 3. 准备运行目录、UDS 目录与日志输出文件
        let run_dir = PathBuf::from(&self.cfg.paths.run_path);
        fs::create_dir_all(&run_dir)?;
        surf_config::harden_dir_permissions(&run_dir, 0o750, Some(surf_config::NET_ADMIN_GID));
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

        let stdout_log_path = run_dir.join(format!("{}.log", self.cfg.core.bin_name));
        let stderr_log_path = run_dir.join(format!("error_{}.log", self.cfg.core.bin_name));
        let max_log_bytes = self.cfg.logging.max_file_bytes.max(64 * 1024);
        let max_log_files = self.cfg.logging.max_files.max(1);

        let mut cmd = Command::new(&bin_path);
        cmd.arg("-d")
            .arg(self.work_dir())
            .arg("-ext-ctl-unix")
            .arg(&ctl_sock)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        // 仅在当前进程具备 root 权限时降权至配置的 uid:gid（safe CommandExt）
        if getuid().is_root() {
            cmd.uid(uid).gid(gid);
        }

        let mut child = cmd.spawn()?;
        if let Some(stdout_pipe) = child.stdout.take() {
            spawn_pipe_to_rotating_log(stdout_pipe, stdout_log_path, max_log_bytes, max_log_files);
        }
        if let Some(stderr_pipe) = child.stderr.take() {
            spawn_pipe_to_rotating_log(stderr_pipe, stderr_log_path, max_log_bytes, max_log_files);
        }
        let pid = child.id();
        let _ = fs::write(&self.cfg.paths.pid_file, format!("{pid}\n"));

        // 4. 等待 UDS 就绪或 /proc/<pid>/fd 出现 socket，期间检测是否早退
        let deadline = Instant::now() + self.startup_timeout;
        let ready = loop {
            if let Some(exit_status) = child.try_wait()? {
                let _ = fs::remove_file(&self.cfg.paths.pid_file);
                return Err(ProcError::ExitedEarly(exit_status.to_string()));
            }
            if ctl_sock.exists() || process_has_socket_fd(&self.proc_root, pid) {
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

        // 收紧 mihomo 内部控制 UDS 权限为 0660（root:net_admin），禁止第三方 App 绕过 surfd 直连
        if ctl_sock.exists() {
            let _ = fs::set_permissions(&ctl_sock, fs::Permissions::from_mode(0o660));
        }

        self.child = Some(child);
        Ok(pid)
    }

    fn stop(&mut self) -> Result<(), ProcError> {
        if let Some(mut child) = self.child.take() {
            let pid = child.id();
            if let Some(raw_pid) = Pid::from_raw(pid as i32) {
                let _ = kill_process(raw_pid, Signal::TERM);
            }
            let deadline = Instant::now() + Duration::from_secs(2);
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
            terminate_pid_gracefully(&self.proc_root, pid, Duration::from_secs(2))?;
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

/// 将子进程管道输出按行转发至定长轮转日志（2 MB × 3），子进程退出管道 EOF 后线程自动结束。
fn spawn_pipe_to_rotating_log<R: std::io::Read + Send + 'static>(
    pipe: R,
    log_path: PathBuf,
    max_file_bytes: u64,
    max_files: usize,
) {
    let _ = thread::Builder::new()
        .name("surf-core-log".to_string())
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

fn terminate_pid_gracefully(proc_root: &Path, pid: u32, grace: Duration) -> Result<(), ProcError> {
    let Some(raw_pid) = Pid::from_raw(pid as i32) else {
        return Ok(());
    };
    let _ = kill_process(raw_pid, Signal::TERM);
    let deadline = Instant::now() + grace;
    while proc_root.join(pid.to_string()).exists() {
        if Instant::now() >= deadline {
            let _ = kill_process(raw_pid, Signal::KILL);
            thread::sleep(Duration::from_millis(100));
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    if proc_root.join(pid.to_string()).exists() {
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

    use surf_config::{ConfigTxManager, TxApplyOptions, TxError, DEFAULT_MAX_SNAPSHOTS};
    use tempfile::tempdir;

    use super::*;

    fn write_mock_mihomo_script(dir: &Path) -> PathBuf {
        let script_path = dir.join("clash");
        let script = r#"#!/bin/sh
if [ "$1" = "-t" ]; then
  # 读取 -f 后面的配置路径
  shift
  cfg=""
  while [ "$#" -gt 0 ]; do
    if [ "$1" = "-f" ]; then
      cfg="$2"
      shift 2
    else
      shift
    fi
  done
  if grep -q "INVALID_YAML" "$cfg" 2>/dev/null; then
    echo "line 1: invalid config syntax" >&2
    exit 1
  fi
  echo "configuration file test is successful"
  exit 0
fi

# 模拟常驻运行：创建 -ext-ctl-unix 指定文件并休眠
sock=""
while [ "$#" -gt 0 ]; do
  if [ "$1" = "-ext-ctl-unix" ]; then
    sock="$2"
    shift 2
  else
    shift
  fi
done
[ -n "$sock" ] && touch "$sock"
trap 'exit 0' TERM INT
sleep 30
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

        let mut cfg = SurfdConfig::default();
        cfg.paths.box_path = dir.path().join("clash_box").to_string_lossy().into_owned();
        cfg.paths.bin_path = bin.to_string_lossy().into_owned();
        cfg.paths.run_path = run_dir.to_string_lossy().into_owned();
        cfg.paths.pid_file = run_dir.join("clash.pid").to_string_lossy().into_owned();
        cfg.ipc.mihomo_controller_unix = run_dir.join("mihomo.sock").to_string_lossy().into_owned();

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
}
