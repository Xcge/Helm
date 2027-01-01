//! `helmd` 共享运行状态与全量 IPC（UDS / `rpc-stdio`）请求分发器。

use std::collections::VecDeque;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use helm_config::{
    audit_clash_config, ensure_dynamic_rules_in_clash_yaml, extract_subscription_block,
    harden_dir_permissions, matches_connection, normalize_clash_config, restore_subscription_block,
    sha256_hex, sync_tun_in_clash_yaml, ConfigTxManager, CoreEngine, DynamicAction,
    DynamicApplyRequest, DynamicAuditEntry, DynamicMatchType, DynamicRuleStore, HelmdConfig,
    HelmdTomlValidator, NoopValidator, ProxyMethod, ProxyMode, TxApplyOptions,
    DEFAULT_MAX_SNAPSHOTS, DYNAMIC_DIRECT_PROVIDER, DYNAMIC_PROXY_PROVIDER, NET_ADMIN_GID,
    PERMANENT_DIRECT_PROVIDER, PERMANENT_PROXY_PROVIDER,
};
use helm_net::{
    discover_active_users, parse_block_list, read_neighbors, AndroidSysOps, EnableOutcome,
    FirewallEngine, FirewallRuntimeContext, IptablesRestoreBackend, NetError, PackageUidCache,
    SysNetOps,
};
use helm_proc::{
    core_bin_path, is_executable_file, MihomoApiClient, MihomoCore, MihomoValidator,
    MihomoWsStream, ProxyCore, RestartSupervisor, RotatingLog, WsFrame,
    MEOW_REJECT_FALLBACK_WARNING,
};
use helm_proto::{
    caps, read_frame, write_frame, AppUidEntry, AppsListUidsParams, ConfigAuditResult,
    ConfigAuditWarning, ConfigGetParams, ConfigGetResult, ConfigRollbackParams, ConfigSnapshotInfo,
    ConfigSubGetResult, ConfigSubSetParams, ConfigTarget, ConfigTxApplyParams, ConfigTxApplyResult,
    ConfigTxStatus, CoreEngineInfo, CoreEnginesResult, CoreState, CoreSwitchParams,
    CoreSwitchResult, DaemonEventPayload, DynamicRuleAction, DynamicRuleApplyParams,
    DynamicRuleApplyResult, DynamicRuleListResult, DynamicRuleMatchType, DynamicRulePromoteParams,
    DynamicRulePromoteResult, DynamicRuleRecord, DynamicRuleResetParams, DynamicRuleResetResult,
    DynamicRuleUndoParams, DynamicRuleUndoResult, Event, FirewallCheckResult, FirewallPhase,
    FirewallRepairResult, GateState, HelloParams, HelloResult, LogChannel, LogTailChannel,
    LogsTailParams, LogsTailResult, MihomoProxyHttpParams, MihomoProxyWsParams,
    MihomoProxyWsStopParams, NetworkNeighborsResult, Request, Response, RpcError, RpcErrorCode,
    ServerMessage, SetBlockListParams, SetProxyFilterParams, StatusSnapshot, SubscribeEventsParams,
    WifiStatusResult, PROTO_VERSION,
};
use helm_watch::probe_wifi_status;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};

use crate::apk_cert::ApkCertCache;
use crate::auth::{authorize_peer, PeerIdentity};

const DAEMON_VERSION: &str = env!("CARGO_PKG_VERSION");
/// `meow` 核心不支持 Android TUN 时的统一错误文案。
pub const MEOW_TUN_UNSUPPORTED_MSG: &str =
    "meow 核心暂不支持 Android TUN，使用 MIXED / TUN 请先切换至 mihomo 核心";
const DEFAULT_LOG_TAIL_LINES: usize = 200;

/// 判断当前代理配置是否依赖核心创建 Android TUN 网卡（`MIXED` 或 `proxy.mode = "core"`）。
pub fn config_requires_tun(cfg: &HelmdConfig) -> bool {
    cfg.proxy.mode == ProxyMode::Core || cfg.proxy.method == ProxyMethod::Mixed
}

/// 若系统存在 `/dev/tun` 但缺少 `/dev/net/tun`，尝试补建软链以兼容标准 Linux TUN 路径。
fn ensure_dev_net_tun_symlink() {
    let dev_tun = Path::new("/dev/tun");
    let dev_net_tun = Path::new("/dev/net/tun");
    if dev_tun.exists() && !dev_net_tun.exists() {
        let _ = fs::create_dir_all("/dev/net");
        let _ = std::os::unix::fs::symlink("../tun", dev_net_tun);
    }
}
const MAX_LOG_TAIL_LINES: usize = 2000;
const MAX_LOG_TAIL_BYTES: u64 = 512 * 1024;
const WRITER_CHANNEL_CAPACITY: usize = 256;
const MAX_INFLIGHT_PROXY_HTTP: usize = 6;
const LONG_PROXY_HTTP_TIMEOUT_SECS: u64 = 30;

fn is_long_mihomo_http_path(path: &str) -> bool {
    path.contains("/delay") || path.contains("/providers/")
}

struct InflightGuard(Arc<AtomicUsize>);

impl Drop for InflightGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct EventSubscriber {
    conn_id: u64,
    filter: SubscribeEventsParams,
    tx: SyncSender<ServerMessage>,
}

/// 单条 RPC 分发完成后需在会话层执行的副作用（实时事件订阅或 WS 转发线程管理）。
pub enum DispatchSideEffect {
    None,
    SubscribeEvents(SubscribeEventsParams),
    UnsubscribeEvents,
    SpawnMihomoWs {
        stream_id: String,
        path: String,
        interval_ms: Option<u64>,
        ws: MihomoWsStream,
    },
    StopMihomoWs {
        stream_id: String,
    },
}

/// 双核切换后的 60s 观察期监督上下文。
#[derive(Debug, Clone)]
pub struct SwitchObservation {
    pub active_engine: CoreEngine,
    pub fallback_engine: CoreEngine,
    pub started_at: Instant,
    pub duration: Duration,
    pub crash_count: u32,
    pub probe_fail_count: u32,
}

/// `helmd` 核心共享状态（由 UDS 会话线程、事件监听线程与监督线程共享）。
pub struct DaemonState {
    pub config: HelmdConfig,
    pub config_path: PathBuf,
    pub module_dir: PathBuf,
    pub packages_list_path: PathBuf,
    pub data_app_root: PathBuf,
    pub user_data_root: PathBuf,
    pub started_at: Instant,
    pub firewall: FirewallEngine<IptablesRestoreBackend, AndroidSysOps>,
    pub core: MihomoCore,
    pub core_version: Option<String>,
    pub core_switch_state: String,
    pub switch_in_progress: bool,
    pub observation_window: Option<SwitchObservation>,
    pub pkg_cache: PackageUidCache,
    pub cert_cache: ApkCertCache,
    pub supervisor: RestartSupervisor,
    pub log: Option<RotatingLog>,
    pub wifi_bypassed: bool,
    pub desired_running: bool,
    pub offline_mode: bool,
    /// 最近产生的事件环形缓冲（供订阅客户端与诊断接口拉取）。
    pub recent_events: Vec<Event>,
    event_subscribers: Vec<EventSubscriber>,
    next_conn_id: u64,
    next_ws_id: u64,
    shutdown_flag: Arc<AtomicBool>,
}

impl DaemonState {
    pub fn new(config: HelmdConfig, config_path: PathBuf) -> Self {
        let packages_list_path = PathBuf::from("/data/system/packages.list");
        let data_app_root = PathBuf::from("/data/app");
        let pkg_cache =
            PackageUidCache::load_from_path_with_data_app(&packages_list_path, &data_app_root)
                .unwrap_or_default();
        let run_dir = PathBuf::from(&config.paths.run_path);
        let _ = fs::create_dir_all(&run_dir);
        harden_dir_permissions(&run_dir, 0o750, Some(NET_ADMIN_GID));
        let log_path = run_dir.join("helmd.log");
        let log = RotatingLog::open(
            log_path,
            config.logging.max_file_bytes,
            config.logging.max_files,
        )
        .ok();
        let core = MihomoCore::new(config.clone());

        Self {
            config,
            config_path,
            module_dir: PathBuf::from("/data/adb/modules/Helm"),
            packages_list_path,
            data_app_root,
            user_data_root: PathBuf::from("/data/user"),
            started_at: Instant::now(),
            firewall: FirewallEngine::new(IptablesRestoreBackend, AndroidSysOps),
            core,
            core_version: None,
            core_switch_state: "idle".to_string(),
            switch_in_progress: false,
            observation_window: None,
            pkg_cache,
            cert_cache: ApkCertCache::new(),
            supervisor: RestartSupervisor::new(3),
            log,
            wifi_bypassed: false,
            desired_running: false,
            offline_mode: false,
            recent_events: Vec::new(),
            event_subscribers: Vec::new(),
            next_conn_id: 1,
            next_ws_id: 1,
            shutdown_flag: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn shutdown_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.shutdown_flag)
    }

    pub fn request_shutdown(&self) {
        self.shutdown_flag.store(true, Ordering::Release);
    }

    pub fn alloc_conn_id(&mut self) -> u64 {
        let id = self.next_conn_id;
        self.next_conn_id = self.next_conn_id.saturating_add(1);
        id
    }

    fn alloc_ws_stream_id(&mut self) -> String {
        let id = self.next_ws_id;
        self.next_ws_id = self.next_ws_id.saturating_add(1);
        format!("ws_{id}")
    }

    /// 注册或覆盖指定连接的实时事件订阅，并返回当前环形缓冲中匹配的事件快照。
    fn register_subscriber(
        &mut self,
        conn_id: u64,
        filter: SubscribeEventsParams,
        tx: SyncSender<ServerMessage>,
    ) -> Vec<Event> {
        self.event_subscribers.retain(|s| s.conn_id != conn_id);
        let backlog: Vec<Event> = self
            .recent_events
            .iter()
            .filter(|ev| matches_subscription(ev, &filter))
            .cloned()
            .collect();
        self.event_subscribers.push(EventSubscriber {
            conn_id,
            filter,
            tx,
        });
        backlog
    }

    /// 注销指定连接的实时事件订阅。
    fn unregister_subscriber(&mut self, conn_id: u64) {
        self.event_subscribers.retain(|s| s.conn_id != conn_id);
    }

    /// 写入定长轮转日志并广播日志事件。
    pub fn record_log(&mut self, channel: LogChannel, level: &str, msg: impl Into<String>) {
        let line = msg.into();
        let ch_name = match channel {
            LogChannel::Helmd => "helmd",
            LogChannel::Mihomo => "mihomo",
            LogChannel::Firewall => "firewall",
            LogChannel::Watch => "watch",
        };
        if let Some(log) = self.log.as_mut() {
            let _ = log.write_entry(level, ch_name, &line);
        }
        self.push_event(
            "log.line",
            DaemonEventPayload::LogLine {
                channel,
                level: level.to_string(),
                line,
            },
        );
    }

    /// 发射代理核心运行态变更事件。
    pub fn emit_core_state(&mut self, state: CoreState, pid: Option<u32>) {
        self.push_event(
            "core.state",
            DaemonEventPayload::CoreStateChanged { state, pid },
        );
    }

    /// 发射双核自动回滚事件。
    pub fn emit_core_rolled_back(
        &mut self,
        from: CoreEngine,
        to: CoreEngine,
        reason: impl Into<String>,
    ) {
        self.push_event(
            "core.rolled_back",
            DaemonEventPayload::CoreRolledBack {
                from: from.as_str().to_string(),
                to: to.as_str().to_string(),
                reason: reason.into(),
            },
        );
    }

    /// 扫描磁盘可执行状态返回当前可用引擎清单。
    pub fn available_engines(&self) -> Vec<String> {
        [CoreEngine::Mihomo, CoreEngine::Meow]
            .into_iter()
            .filter(|&engine| is_executable_file(&core_bin_path(&self.config, engine)))
            .map(|e| e.as_str().to_string())
            .collect()
    }

    /// 将指定 `core.engine`（及当前内存中的 `proxy.method`/`proxy.mode`）原子持久化至 `helmd.toml`。
    pub fn persist_core_engine(&self, engine: CoreEngine) -> Result<(), String> {
        let mut cfg_to_save = if self.config_path.exists() {
            fs::read_to_string(&self.config_path)
                .ok()
                .and_then(|raw| HelmdConfig::from_toml_str(&raw).ok())
                .map(|(c, _)| c)
                .unwrap_or_else(|| self.config.clone())
        } else {
            self.config.clone()
        };
        cfg_to_save.core.engine = engine;
        cfg_to_save.proxy.method = self.config.proxy.method;
        cfg_to_save.proxy.mode = self.config.proxy.mode;
        let toml_text = cfg_to_save
            .to_toml_string()
            .map_err(|e| format!("序列化 helmd.toml 失败：{e}"))?;
        let tx = self.tx_manager_for(ConfigTarget::Helmd);
        tx.apply(
            &toml_text,
            &HelmdTomlValidator,
            TxApplyOptions {
                dry_run: false,
                expected_sha256: None,
                reason: Some(format!("切换代理核心至 {}", engine.as_str())),
            },
        )
        .map(|_| ())
        .map_err(|e| format!("持久化 helmd.toml 失败：{e}"))
    }

    /// 准备有效配置路径（`Meow` 模式下自动重新转译 `run/meow.runtime.yaml`）并通知活动核心热重载。
    pub fn reload_active_core_config(&self) -> Result<(), String> {
        let effective = self
            .core
            .prepare_effective_config()
            .map_err(|e| format!("生成核心运行时配置失败：{e}"))?;
        self.core
            .api_client()
            .reload_config(&effective.to_string_lossy(), true)
            .map_err(|e| format!("热重载失败：{e}"))
    }

    /// 联动核心 `clash/config.yaml` 中的 `tun.enable` / `tun.device` 以匹配当前代理方式：
    /// - `TUN (proxy.mode = "core")` 或 `MIXED`：确保 `tun.enable: true` 且 `tun_device` 已就绪；
    /// - `TPROXY` / `REDIRECT`：确保 `tun.enable: false` 且残留 TUN 网卡已释放。
    ///
    /// 返回 `Ok(changed)` 表示本次是否原子修改了 `clash/config.yaml`。
    pub fn sync_core_tun_for_firewall(&mut self) -> Result<bool, String> {
        let needs_tun = config_requires_tun(&self.config);
        if needs_tun && self.config.core.engine == CoreEngine::Meow {
            return Err(MEOW_TUN_UNSUPPORTED_MSG.to_string());
        }
        if needs_tun {
            ensure_dev_net_tun_symlink();
        }
        let tun_dev = self.config.core.tun_device.clone();
        let clash_path = self.target_path(ConfigTarget::Clash);
        let raw_yaml = fs::read_to_string(&clash_path)
            .map_err(|e| format!("读取 `{}` 失败：{e}", clash_path.display()))?;

        let (next_yaml, changed) = sync_tun_in_clash_yaml(&raw_yaml, needs_tun, &tun_dev);
        let core_running = self.core.is_healthy();
        let mut snap_id: Option<String> = None;

        if changed {
            let tx = self.tx_manager_for(ConfigTarget::Clash);
            let validator = MihomoValidator::from_config(&self.config);
            let reason = if needs_tun {
                format!("启用 TUN（{}）适配 MIXED/TUN 代理方式", tun_dev)
            } else {
                "关闭 TUN 适配 TPROXY/REDIRECT 代理方式".to_string()
            };
            let res = tx
                .apply(
                    &next_yaml,
                    &validator,
                    TxApplyOptions {
                        dry_run: false,
                        expected_sha256: None,
                        reason: Some(reason),
                    },
                )
                .map_err(|e| format!("同步核心 TUN 配置失败：{e}"))?;
            snap_id = res.backup_snapshot_id;

            if core_running {
                if let Err(err) = self.reload_active_core_config() {
                    self.record_log(
                        LogChannel::Firewall,
                        "WARN",
                        format!("同步 TUN 后热重载核心失败（将尝试重启核心）：{err}"),
                    );
                }
            }
        }

        if needs_tun && core_running {
            if !self.wait_for_tun_device(&tun_dev, true, Duration::from_millis(1500)) {
                self.record_log(
                    LogChannel::Firewall,
                    "INFO",
                    format!(
                        "热重载后未检测到 TUN 网卡 `{tun_dev}`，正在平滑重启 {} 核心...",
                        self.config.core.engine.as_str()
                    ),
                );
                if let Err(restart_err) = self.core.restart() {
                    self.rollback_clash_tun_on_failure(changed, snap_id.as_deref());
                    return Err(format!(
                        "为启用 TUN 重启 {} 核心失败：{restart_err}",
                        self.config.core.engine.as_str()
                    ));
                }
                if !self.wait_for_tun_device(&tun_dev, true, Duration::from_millis(3000)) {
                    self.rollback_clash_tun_on_failure(changed, snap_id.as_deref());
                    return Err(format!(
                        "核心（{}）已开启 tun.enable 但未创建虚拟网卡 `{tun_dev}`，已回滚配置",
                        self.config.core.engine.as_str()
                    ));
                }
            }
        } else if !needs_tun && changed && core_running {
            // 若热重载未能立即销毁残留 TUN 网卡，平滑重启核心释放 TUN 与 auto-route 路由
            if !self.wait_for_tun_device(&tun_dev, false, Duration::from_millis(800)) {
                self.record_log(
                    LogChannel::Firewall,
                    "INFO",
                    format!("关闭 TUN 后网卡 `{tun_dev}` 仍存在，平滑重启核心以释放"),
                );
                let _ = self.core.restart();
            }
        }

        Ok(changed)
    }

    fn wait_for_tun_device(&self, tun_dev: &str, expect_present: bool, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if self.firewall.sys().tun_device_exists(tun_dev) == expect_present {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    fn rollback_clash_tun_on_failure(&mut self, changed: bool, snap_id: Option<&str>) {
        if !changed {
            return;
        }
        let tx = self.tx_manager_for(ConfigTarget::Clash);
        if tx.rollback(snap_id).is_ok() && self.core.is_healthy() {
            let _ = self.reload_active_core_config();
        }
    }

    /// 重建防火墙并保留重建前的 `Disarmed` 门控状态与 `wifi_bypassed` 旁路状态。
    pub(crate) fn rebuild_firewall_preserving_gate_and_bypass(
        &mut self,
    ) -> Result<EnableOutcome, NetError> {
        let ctx = self.build_runtime_ctx();
        let cfg = self.config.clone();
        rebuild_firewall_preserving_gate_and_bypass_with(
            &mut self.firewall,
            &mut self.wifi_bypassed,
            &cfg,
            &ctx,
        )
    }

    /// 幂等确保 `clash/config.yaml` 已挂载 `动态直连/动态代理/永久直连/永久代理` rule-providers 与 rules。
    fn ensure_permanent_rules_in_config(&mut self) -> Result<bool, String> {
        let _ = self.dynamic_rule_store().ensure_rule_files_exist();
        let clash_path = self.target_path(ConfigTarget::Clash);
        let raw_yaml = fs::read_to_string(&clash_path)
            .map_err(|e| format!("读取 `{}` 失败：{e}", clash_path.display()))?;
        let out = ensure_dynamic_rules_in_clash_yaml(&raw_yaml);
        if !out.dynamic_rules_injected {
            return Ok(false);
        }
        let tx = self.tx_manager_for(ConfigTarget::Clash);
        let validator = MihomoValidator::from_config(&self.config);
        tx.apply(
            &out.yaml,
            &validator,
            TxApplyOptions {
                dry_run: false,
                expected_sha256: None,
                reason: Some("自动挂载永久直连/永久代理规则集".to_string()),
            },
        )
        .map_err(|e| format!("写入永久规则集配置失败：{e}"))?;
        if self.core.is_healthy() {
            let _ = self.reload_active_core_config();
        }
        Ok(true)
    }

    /// 发射防火墙阶段与门控状态变更事件。
    pub fn emit_firewall_phase(&mut self) {
        self.push_event(
            "firewall.phase",
            DaemonEventPayload::FirewallPhaseChanged {
                phase: self.firewall.phase(),
                gate: self.firewall.gate_state(),
            },
        );
    }

    pub fn push_event(&mut self, name: &str, payload: DaemonEventPayload) {
        let ev = Event::new(name, now_unix_ms(), payload);
        self.recent_events.push(ev.clone());
        if self.recent_events.len() > 128 {
            let overflow = self.recent_events.len() - 128;
            self.recent_events.drain(..overflow);
        }

        // 实时广播给全部活跃订阅者；断开者自动清理，慢消费者丢弃避免阻塞守护主循环
        self.event_subscribers.retain(|sub| {
            if !matches_subscription(&ev, &sub.filter) {
                return true;
            }
            match sub.tx.try_send(ServerMessage::Event(ev.clone())) {
                Ok(()) | Err(TrySendError::Full(_)) => true,
                Err(TrySendError::Disconnected(_)) => false,
            }
        });
    }

    pub fn reload_pkg_cache(&mut self) {
        if let Ok(cache) = PackageUidCache::load_from_path_with_data_app(
            &self.packages_list_path,
            &self.data_app_root,
        ) {
            self.pkg_cache = cache;
        }
        self.cert_cache.clear();
    }

    pub fn dynamic_rule_store(&self) -> DynamicRuleStore {
        let clash_dir = PathBuf::from(&self.config.paths.box_path).join(&self.config.core.bin_name);
        let run_dir = PathBuf::from(&self.config.paths.run_path);
        DynamicRuleStore::from_dirs(&clash_dir, &run_dir)
    }

    pub fn is_manual_mode(&self) -> bool {
        PathBuf::from(&self.config.paths.box_path)
            .join("manual")
            .exists()
    }

    pub fn is_module_disabled(&self) -> bool {
        self.module_dir.join("disable").exists()
    }

    pub fn build_runtime_ctx(&self) -> FirewallRuntimeContext {
        let core_st = self.core.status();
        let proxy_uids = self
            .pkg_cache
            .resolve_user_packages(&self.config.proxy.user_packages_list)
            .uids;

        let block_path = self.target_path(ConfigTarget::BlockList);
        let block_pkgs = fs::read_to_string(&block_path)
            .map(|s| parse_block_list(&s))
            .unwrap_or_default();
        let mut active_users = discover_active_users(&self.user_data_root);
        if !active_users.contains(&999) {
            active_users.push(999);
        }
        let block_uids = self
            .pkg_cache
            .resolve_block_packages(&block_pkgs, &active_users)
            .uids;

        let (local_ipv4s, local_ipv6s) = self.firewall.sys().list_local_ips();
        let tun_device_present = self
            .firewall
            .sys()
            .tun_device_exists(&self.config.core.tun_device);

        FirewallRuntimeContext {
            core_uid_gid: core_st.uid_gid,
            proxy_uids,
            block_uids,
            local_ipv4s,
            local_ipv6s,
            tun_device_present,
        }
    }

    pub fn target_path(&self, target: ConfigTarget) -> PathBuf {
        let box_dir = PathBuf::from(&self.config.paths.box_path);
        match target {
            ConfigTarget::Helmd => self.config_path.clone(),
            ConfigTarget::Clash => box_dir.join(&self.config.core.bin_name).join("config.yaml"),
            ConfigTarget::BlockList => box_dir.join("block.list"),
            ConfigTarget::Hosts => box_dir.join("clash/etc/hosts"),
        }
    }

    pub fn tx_manager_for(&self, target: ConfigTarget) -> ConfigTxManager {
        let path = self.target_path(target);
        let tag = match target {
            ConfigTarget::Helmd => "helmd",
            ConfigTarget::Clash => "clash",
            ConfigTarget::BlockList => "block_list",
            ConfigTarget::Hosts => "hosts",
        };
        let snap_dir = PathBuf::from(&self.config.paths.box_path)
            .join(".snapshots")
            .join(tag);
        let mgr = ConfigTxManager::new(path, snap_dir, DEFAULT_MAX_SNAPSHOTS);
        match target {
            ConfigTarget::Helmd | ConfigTarget::Clash => {
                mgr.with_permissions(0o640, Some(NET_ADMIN_GID))
            }
            ConfigTarget::BlockList | ConfigTarget::Hosts => mgr,
        }
    }

    pub fn status_snapshot(&self) -> StatusSnapshot {
        let core_st = self.core.status();
        let method = self
            .firewall
            .effective_method()
            .map(|m| m.as_str().to_string())
            .unwrap_or_else(|| self.config.proxy.method.as_str().to_string());

        StatusSnapshot {
            daemon_ver: DAEMON_VERSION.to_string(),
            daemon_pid: std::process::id(),
            uptime_secs: self.started_at.elapsed().as_secs(),
            core_state: core_st.state,
            core_pid: core_st.pid,
            core_rss_kb: core_st.rss_kb,
            firewall_phase: self.firewall.phase(),
            gate_state: self.firewall.gate_state(),
            proxy_method: method,
            proxy_mode: self.config.proxy.mode.as_str().to_string(),
            ipv6_enabled: self.config.routing.ipv6,
            wifi_bypassed: self.wifi_bypassed,
            manual_mode: self.is_manual_mode(),
            module_disabled: self.is_module_disabled(),
            core_engine: self.config.core.engine.as_str().to_string(),
            core_version: self.core_version.clone(),
            available_engines: self.available_engines(),
            core_switch_state: self.core_switch_state.clone(),
        }
    }
}

/// 供 `rebuild_firewall_preserving_gate_and_bypass_with` 复用的最小防火墙抽象（便于单测无外部依赖验证状态保留）。
trait FirewallRebuildTarget {
    fn gate_state(&self) -> GateState;
    fn enable_rules(
        &mut self,
        cfg: &HelmdConfig,
        ctx: &FirewallRuntimeContext,
    ) -> Result<EnableOutcome, NetError>;
    fn disarm_gate(&mut self) -> Result<(), NetError>;
    fn enable_wifi_bypass(&mut self) -> Result<(), NetError>;
}

impl<B: helm_net::FirewallBackend, S: SysNetOps> FirewallRebuildTarget for FirewallEngine<B, S> {
    fn gate_state(&self) -> GateState {
        FirewallEngine::gate_state(self)
    }

    fn enable_rules(
        &mut self,
        cfg: &HelmdConfig,
        ctx: &FirewallRuntimeContext,
    ) -> Result<EnableOutcome, NetError> {
        FirewallEngine::enable(self, cfg, ctx)
    }

    fn disarm_gate(&mut self) -> Result<(), NetError> {
        FirewallEngine::disarm(self)
    }

    fn enable_wifi_bypass(&mut self) -> Result<(), NetError> {
        FirewallEngine::bypass_enable(self)
    }
}

/// 重建防火墙并保留重建前的 `Disarmed` 门控状态与 `wifi_bypassed` 旁路状态。
fn rebuild_firewall_preserving_gate_and_bypass_with<T: FirewallRebuildTarget>(
    firewall: &mut T,
    wifi_bypassed: &mut bool,
    cfg: &HelmdConfig,
    ctx: &FirewallRuntimeContext,
) -> Result<EnableOutcome, NetError> {
    let was_disarmed = firewall.gate_state() == GateState::Disarmed;
    let was_wifi_bypassed = *wifi_bypassed;
    let mut out = firewall.enable_rules(cfg, ctx)?;
    if was_disarmed && firewall.gate_state() == GateState::Armed {
        match firewall.disarm_gate() {
            Ok(()) => {
                out.gate_state = firewall.gate_state();
            }
            Err(e) => {
                out.warnings
                    .push(format!("重建防火墙后恢复暂停直连（Disarmed）状态失败：{e}"));
            }
        }
    }
    if was_wifi_bypassed {
        if let Err(e) = firewall.enable_wifi_bypass() {
            *wifi_bypassed = false;
            out.warnings.push(format!(
                "重建防火墙后恢复 Wi-Fi 旁路失败，已同步复位状态：{e}"
            ));
        }
    }
    Ok(out)
}

/// 连接入口前置鉴权：在分配 writer 线程或读取对端任意字节前核验 `SO_PEERCRED` + 白名单包名/证书。
pub fn authorize_peer_connection(
    state: &Arc<Mutex<DaemonState>>,
    peer: &PeerIdentity,
) -> Result<(), String> {
    if peer.uid == 0 {
        return Ok(());
    }
    let mut guard = state.lock().map_err(|_| "守护状态锁已中毒".to_string())?;
    let st = &mut *guard;
    authorize_peer(peer, &st.config.ipc, &st.pkg_cache, &mut st.cert_cache)
}

type WsStopRegistry = Arc<Mutex<VecDeque<(String, Arc<AtomicBool>)>>>;

/// 在同步读写流（UDS 或 stdio）上运行完整帧会话循环，支持单连接并发实时事件推送、WS 转发与锁外长耗时 I/O。
pub fn serve_stream<R: Read, W: Write + Send + 'static>(
    mut reader: R,
    mut writer: W,
    peer: PeerIdentity,
    state: Arc<Mutex<DaemonState>>,
) {
    let conn_id = state
        .lock()
        .map(|mut g| g.alloc_conn_id())
        .unwrap_or_default();
    let (writer_tx, writer_rx) = mpsc::sync_channel::<ServerMessage>(WRITER_CHANNEL_CAPACITY);

    let writer_handle = thread::spawn(move || {
        while let Ok(msg) = writer_rx.recv() {
            if write_frame(&mut writer, &msg).is_err() {
                break;
            }
        }
    });

    let ws_stops: WsStopRegistry = Arc::new(Mutex::new(VecDeque::new()));
    let mut is_subscribed = false;
    let inflight_http = Arc::new(AtomicUsize::new(0));

    loop {
        let req: Request = match read_frame(&mut reader) {
            Ok(Some(r)) => r,
            Ok(None) => break,
            Err(helm_proto::FrameError::Io(ref io_err))
                if matches!(
                    io_err.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                // 存在活跃事件订阅、WS 流或在途并发测速时保持长连接；纯空闲未订阅连接超时断开释放线程
                let has_active_ws = ws_stops.lock().map(|g| !g.is_empty()).unwrap_or(false);
                if is_subscribed || has_active_ws || inflight_http.load(Ordering::Acquire) > 0 {
                    continue;
                }
                break;
            }
            Err(e) => {
                let err_resp = Response::err(
                    0,
                    RpcError::new(RpcErrorCode::EInvalidRequest, format!("帧解析失败：{e}")),
                );
                let _ = writer_tx.send(ServerMessage::Response(err_resp));
                break;
            }
        };

        // 对锁外长耗时 `mihomo.proxy_http` 启用单连接受限并发分发（最多 6 路），避免多组并发测速串行排队超时
        if req.method == "mihomo.proxy_http" {
            let acquired = loop {
                let cur = inflight_http.load(Ordering::Acquire);
                if cur >= MAX_INFLIGHT_PROXY_HTTP {
                    break false;
                }
                if inflight_http
                    .compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    break true;
                }
            };
            if acquired {
                let guard = InflightGuard(Arc::clone(&inflight_http));
                let state_clone = Arc::clone(&state);
                let peer_clone = peer;
                let tx_clone = writer_tx.clone();
                thread::spawn(move || {
                    let _guard = guard;
                    let (resp, _) = dispatch_request_unlocked_aware(&state_clone, &peer_clone, req);
                    let _ = tx_clone.send(ServerMessage::Response(resp));
                });
                continue;
            }
        }

        let (resp, side_effect) = dispatch_request_unlocked_aware(&state, &peer, req);

        if writer_tx.send(ServerMessage::Response(resp)).is_err() {
            break;
        }

        match side_effect {
            DispatchSideEffect::None => {}
            DispatchSideEffect::SubscribeEvents(sub) => {
                is_subscribed = true;
                let backlog = state
                    .lock()
                    .map(|mut g| g.register_subscriber(conn_id, sub, writer_tx.clone()))
                    .unwrap_or_default();
                for ev in backlog {
                    if let Err(TrySendError::Disconnected(_)) =
                        writer_tx.try_send(ServerMessage::Event(ev))
                    {
                        break;
                    }
                }
            }
            DispatchSideEffect::UnsubscribeEvents => {
                is_subscribed = false;
                if let Ok(mut g) = state.lock() {
                    g.unregister_subscriber(conn_id);
                }
            }
            DispatchSideEffect::SpawnMihomoWs {
                stream_id,
                path,
                interval_ms,
                ws,
            } => {
                let stop_flag = Arc::new(AtomicBool::new(false));
                if let Ok(mut stops) = ws_stops.lock() {
                    // 若存在同 stream_id 旧条目先停用移除
                    if let Some(pos) = stops.iter().position(|(id, _)| id == &stream_id) {
                        if let Some((_, old_flag)) = stops.remove(pos) {
                            old_flag.store(true, Ordering::Relaxed);
                        }
                    }
                    // 保序限制单连接活跃 WS 流数量（上限 8），超限时淘汰最早插入的流防止线程膨胀
                    while stops.len() >= 8 {
                        if let Some((_, oldest_stop)) = stops.pop_front() {
                            oldest_stop.store(true, Ordering::Relaxed);
                        }
                    }
                    stops.push_back((stream_id.clone(), Arc::clone(&stop_flag)));
                }
                spawn_ws_forwarder(
                    stream_id,
                    path,
                    interval_ms,
                    ws,
                    writer_tx.clone(),
                    stop_flag,
                    Arc::clone(&ws_stops),
                );
            }
            DispatchSideEffect::StopMihomoWs { stream_id } => {
                if let Ok(mut stops) = ws_stops.lock() {
                    if let Some(pos) = stops.iter().position(|(id, _)| id == &stream_id) {
                        if let Some((_, flag)) = stops.remove(pos) {
                            flag.store(true, Ordering::Relaxed);
                        }
                    }
                }
            }
        }
    }

    // 清理本连接注册的实时事件订阅与全部 WS 转发线程，避免任何资源泄漏
    if let Ok(mut g) = state.lock() {
        g.unregister_subscriber(conn_id);
    }
    if let Ok(mut stops) = ws_stops.lock() {
        for (_, flag) in stops.drain(..) {
            flag.store(true, Ordering::Relaxed);
        }
    }
    drop(writer_tx);
    let _ = writer_handle.join();
}

fn spawn_ws_forwarder(
    stream_id: String,
    path: String,
    interval_ms: Option<u64>,
    mut ws: MihomoWsStream,
    writer_tx: SyncSender<ServerMessage>,
    stop_flag: Arc<AtomicBool>,
    ws_stops: WsStopRegistry,
) {
    let min_interval = interval_ms.filter(|&ms| ms > 0).map(Duration::from_millis);
    let _ = ws.set_read_timeout(Some(Duration::from_millis(500)));

    thread::spawn(move || {
        let mut last_sent: Option<Instant> = None;
        while !stop_flag.load(Ordering::Relaxed) {
            match ws.read_text_frame() {
                Ok(WsFrame::Text(payload)) => {
                    if let Some(gap) = min_interval {
                        if last_sent.is_some_and(|t| t.elapsed() < gap) {
                            continue;
                        }
                    }
                    let ev = Event::new(
                        "mihomo.ws",
                        now_unix_ms(),
                        DaemonEventPayload::MihomoStream {
                            stream_id: stream_id.clone(),
                            path: path.clone(),
                            payload,
                        },
                    );
                    match writer_tx.try_send(ServerMessage::Event(ev)) {
                        Ok(()) => last_sent = Some(Instant::now()),
                        Err(TrySendError::Full(_)) => {}
                        Err(TrySendError::Disconnected(_)) => break,
                    }
                }
                Ok(WsFrame::Timeout) => {}
                Ok(WsFrame::Closed) | Err(_) => break,
            }
        }
        // 线程自然退出或出错退出时同步摘除自身的死条目，防止占用并发上限并阻断空闲连接回收
        if let Ok(mut stops) = ws_stops.lock() {
            if let Some(pos) = stops
                .iter()
                .position(|(id, flag)| id == &stream_id && Arc::ptr_eq(flag, &stop_flag))
            {
                stops.remove(pos);
            }
        }
    });
}

/// 将长阻塞 I/O（`mihomo.proxy_http`、`mihomo.proxy_ws`、`network.wifi_status`）移出全局 `DaemonState` 锁执行，
/// 避免并发节点测速或 `dumpsys wifi` 阻塞 `status.get`、`firewall.disarm` 与事件流。
fn dispatch_request_unlocked_aware(
    state: &Arc<Mutex<DaemonState>>,
    peer: &PeerIdentity,
    req: Request,
) -> (Response, DispatchSideEffect) {
    if req.v != PROTO_VERSION {
        return (
            Response::err(
                req.id,
                RpcError::new(
                    RpcErrorCode::EUnsupportedVersion,
                    format!(
                        "不支持的协议版本 {}，服务端仅支持 v{}",
                        req.v, PROTO_VERSION
                    ),
                ),
            ),
            DispatchSideEffect::None,
        );
    }

    match req.method.as_str() {
        "mihomo.proxy_http" => {
            let id = req.id;
            let p: MihomoProxyHttpParams = match parse_params(req.params) {
                Ok(p) => p,
                Err(err) => return (Response::err(id, err), DispatchSideEffect::None),
            };
            let api_client = {
                let mut guard = match state.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        return (
                            Response::err(
                                id,
                                RpcError::new(RpcErrorCode::EInternal, "守护状态锁已中毒"),
                            ),
                            DispatchSideEffect::None,
                        );
                    }
                };
                let st = &mut *guard;
                if let Err(reason) =
                    authorize_peer(peer, &st.config.ipc, &st.pkg_cache, &mut st.cert_cache)
                {
                    return (
                        Response::err(id, RpcError::new(RpcErrorCode::EUnauthorized, reason)),
                        DispatchSideEffect::None,
                    );
                }
                st.core.api_client()
            };
            let api_client = if is_long_mihomo_http_path(&p.path) {
                api_client.with_timeout(Duration::from_secs(LONG_PROXY_HTTP_TIMEOUT_SECS))
            } else {
                api_client
            };
            // 锁外执行 HTTP 代理请求（长耗时测速/订阅刷新自动放宽至 12s，避免与 Mihomo 5s 测速整点撞车）
            match api_client.proxy_http(&p) {
                Ok(res) => (ok_json(id, res), DispatchSideEffect::None),
                Err(e) => (
                    Response::err(
                        id,
                        RpcError::new(RpcErrorCode::ECoreUnavailable, e.to_string()),
                    ),
                    DispatchSideEffect::None,
                ),
            }
        }
        "mihomo.proxy_ws" => {
            let id = req.id;
            let p: MihomoProxyWsParams = match parse_params(req.params) {
                Ok(p) => p,
                Err(err) => return (Response::err(id, err), DispatchSideEffect::None),
            };
            let (api_client, stream_id) = {
                let mut guard = match state.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        return (
                            Response::err(
                                id,
                                RpcError::new(RpcErrorCode::EInternal, "守护状态锁已中毒"),
                            ),
                            DispatchSideEffect::None,
                        );
                    }
                };
                let st = &mut *guard;
                if let Err(reason) =
                    authorize_peer(peer, &st.config.ipc, &st.pkg_cache, &mut st.cert_cache)
                {
                    return (
                        Response::err(id, RpcError::new(RpcErrorCode::EUnauthorized, reason)),
                        DispatchSideEffect::None,
                    );
                }
                (
                    st.core.api_client().with_timeout(Duration::from_secs(3)),
                    st.alloc_ws_stream_id(),
                )
            };
            // 锁外执行 WebSocket 握手
            match api_client.connect_ws(&p.path) {
                Ok(ws) => (
                    Response::ok(
                        id,
                        json!({
                            "stream_id": stream_id,
                            "path": p.path,
                        }),
                    ),
                    DispatchSideEffect::SpawnMihomoWs {
                        stream_id,
                        path: p.path,
                        interval_ms: p.interval_ms,
                        ws,
                    },
                ),
                Err(e) => (
                    Response::err(
                        id,
                        RpcError::new(RpcErrorCode::ECoreUnavailable, e.to_string()),
                    ),
                    DispatchSideEffect::None,
                ),
            }
        }
        "network.wifi_status" => {
            let id = req.id;
            let (net_cfg, wifi_bypassed) = {
                let mut guard = match state.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        return (
                            Response::err(
                                id,
                                RpcError::new(RpcErrorCode::EInternal, "守护状态锁已中毒"),
                            ),
                            DispatchSideEffect::None,
                        );
                    }
                };
                let st = &mut *guard;
                if let Err(reason) =
                    authorize_peer(peer, &st.config.ipc, &st.pkg_cache, &mut st.cert_cache)
                {
                    return (
                        Response::err(id, RpcError::new(RpcErrorCode::EUnauthorized, reason)),
                        DispatchSideEffect::None,
                    );
                }
                (st.config.network_control.clone(), st.wifi_bypassed)
            };
            // 锁外执行 cmd wifi status / dumpsys wifi
            let snap = probe_wifi_status();
            (
                ok_json(
                    id,
                    WifiStatusResult {
                        connected: snap.connected,
                        ssid: snap.ssid,
                        bssid: snap.bssid,
                        wifi_bypassed,
                        network_control_enabled: net_cfg.enable,
                    },
                ),
                DispatchSideEffect::None,
            )
        }
        "network.neighbors" => {
            let id = req.id;
            {
                let mut guard = match state.lock() {
                    Ok(g) => g,
                    Err(_) => {
                        return (
                            Response::err(
                                id,
                                RpcError::new(RpcErrorCode::EInternal, "守护状态锁已中毒"),
                            ),
                            DispatchSideEffect::None,
                        );
                    }
                };
                let st = &mut *guard;
                if let Err(reason) =
                    authorize_peer(peer, &st.config.ipc, &st.pkg_cache, &mut st.cert_cache)
                {
                    return (
                        Response::err(id, RpcError::new(RpcErrorCode::EUnauthorized, reason)),
                        DispatchSideEffect::None,
                    );
                }
            }
            // 锁外读取 /proc/net/arp 与带 2s 缓存的 ip -6 neigh 邻居表
            let entries = read_neighbors();
            (
                ok_json(id, NetworkNeighborsResult { entries }),
                DispatchSideEffect::None,
            )
        }
        "core.engines" => handle_core_engines_unlocked(state, peer, req.id),
        "core.switch" => handle_core_switch_unlocked(state, peer, req.id, req.params),
        "rules.dynamic_apply" => {
            handle_rules_dynamic_apply_unlocked(state, peer, req.id, req.params)
        }
        "rules.dynamic_undo" => handle_rules_dynamic_undo_unlocked(state, peer, req.id, req.params),
        "rules.dynamic_reset" => {
            handle_rules_dynamic_reset_unlocked(state, peer, req.id, req.params)
        }
        "rules.dynamic_promote" => {
            handle_rules_dynamic_promote_unlocked(state, peer, req.id, req.params)
        }
        _ => {
            let mut guard = match state.lock() {
                Ok(g) => g,
                Err(_) => {
                    return (
                        Response::err(
                            req.id,
                            RpcError::new(RpcErrorCode::EInternal, "守护状态锁已中毒"),
                        ),
                        DispatchSideEffect::None,
                    );
                }
            };
            dispatch_request(&mut guard, peer, req)
        }
    }
}

/// 分发并处理单条 RPC 请求。
pub fn dispatch_request(
    state: &mut DaemonState,
    peer: &PeerIdentity,
    req: Request,
) -> (Response, DispatchSideEffect) {
    if req.v != PROTO_VERSION {
        return (
            Response::err(
                req.id,
                RpcError::new(
                    RpcErrorCode::EUnsupportedVersion,
                    format!(
                        "不支持的协议版本 {}，服务端仅支持 v{}",
                        req.v, PROTO_VERSION
                    ),
                ),
            ),
            DispatchSideEffect::None,
        );
    }

    if let Err(reason) = authorize_peer(
        peer,
        &state.config.ipc,
        &state.pkg_cache,
        &mut state.cert_cache,
    ) {
        return (
            Response::err(req.id, RpcError::new(RpcErrorCode::EUnauthorized, reason)),
            DispatchSideEffect::None,
        );
    }

    let id = req.id;
    let is_switch_mutating_method = matches!(
        req.method.as_str(),
        "service.start"
            | "service.stop"
            | "service.restart"
            | "firewall.enable"
            | "firewall.renew"
            | "firewall.disable"
            | "firewall.repair"
            | "config.tx_apply"
            | "config.rollback"
            | "config.sub_set"
            | "apps.set_proxy_filter"
            | "apps.set_block_list"
    );
    if state.switch_in_progress && is_switch_mutating_method {
        return (
            Response::err(
                id,
                RpcError::new(RpcErrorCode::ELockBusy, "双核切换正在进行中，请稍后重试"),
            ),
            DispatchSideEffect::None,
        );
    }
    match req.method.as_str() {
        "hello" => {
            let _params: Option<HelloParams> =
                req.params.and_then(|v| serde_json::from_value(v).ok());
            let mut caps_list = vec![
                caps::TX_CONFIG.to_string(),
                caps::MIHOMO_PROXY.to_string(),
                caps::UID_BLOCK.to_string(),
                caps::WIFI_FILTER.to_string(),
                caps::EVENTS_STREAM.to_string(),
                caps::FIREWALL_GATE.to_string(),
                caps::DYNAMIC_RULES.to_string(),
                caps::GROUP_COMPAT.to_string(),
                caps::UID_SYSTEM_FLAG.to_string(),
                caps::CORE_SWITCH.to_string(),
            ];
            if state.offline_mode {
                caps_list.push("offline_fallback".to_string());
            }
            let res = HelloResult {
                proto_ver: PROTO_VERSION,
                daemon_ver: DAEMON_VERSION.to_string(),
                caps: caps_list,
            };
            (ok_json(id, res), DispatchSideEffect::None)
        }
        "status.get" => (
            ok_json(id, state.status_snapshot()),
            DispatchSideEffect::None,
        ),
        "events.subscribe" => {
            let sub: SubscribeEventsParams = req
                .params
                .and_then(|v| serde_json::from_value(v).ok())
                .unwrap_or(SubscribeEventsParams {
                    topics: Vec::new(),
                    log_channels: Vec::new(),
                });
            (
                Response::ok(id, json!({ "subscribed": true })),
                DispatchSideEffect::SubscribeEvents(sub),
            )
        }
        "events.unsubscribe" => (
            Response::ok(id, json!({ "unsubscribed": true })),
            DispatchSideEffect::UnsubscribeEvents,
        ),
        "daemon.shutdown" => {
            state.request_shutdown();
            let sock = state.config.ipc.socket_path.clone();
            // 异步轻触 UDS 唤醒阻塞在 listener.incoming() 的主循环以执行优雅清理
            let _ = thread::spawn(move || {
                thread::sleep(Duration::from_millis(20));
                let _ = std::os::unix::net::UnixStream::connect(&sock);
            });
            (
                Response::ok(id, json!({ "shutting_down": true })),
                DispatchSideEffect::None,
            )
        }
        "logs.tail" => handle_logs_tail(state, id, req.params),
        "service.start" => match state.core.start() {
            Ok(pid) => {
                state.desired_running = true;
                state.supervisor.record_healthy();
                state.emit_core_state(CoreState::Running, Some(pid));
                state.record_log(
                    LogChannel::Mihomo,
                    "INFO",
                    format!("核心启动成功 PID={pid}"),
                );
                (
                    Response::ok(id, json!({ "pid": pid })),
                    DispatchSideEffect::None,
                )
            }
            Err(e) => (
                Response::err(
                    id,
                    RpcError::new(RpcErrorCode::ECoreUnavailable, e.to_string()),
                ),
                DispatchSideEffect::None,
            ),
        },
        "service.stop" => match state.core.stop() {
            Ok(()) => {
                state.desired_running = false;
                state.emit_core_state(CoreState::Stopped, None);
                state.record_log(LogChannel::Mihomo, "INFO", "核心已停止");
                (
                    Response::ok(id, json!({ "stopped": true })),
                    DispatchSideEffect::None,
                )
            }
            Err(e) => (
                Response::err(id, RpcError::new(RpcErrorCode::EInternal, e.to_string())),
                DispatchSideEffect::None,
            ),
        },
        "service.restart" => match state.core.restart() {
            Ok(pid) => {
                state.desired_running = true;
                state.supervisor.record_healthy();
                state.emit_core_state(CoreState::Running, Some(pid));
                state.record_log(
                    LogChannel::Mihomo,
                    "INFO",
                    format!("核心重启成功 PID={pid}"),
                );
                (
                    Response::ok(id, json!({ "pid": pid })),
                    DispatchSideEffect::None,
                )
            }
            Err(e) => (
                Response::err(
                    id,
                    RpcError::new(RpcErrorCode::ECoreUnavailable, e.to_string()),
                ),
                DispatchSideEffect::None,
            ),
        },
        "firewall.enable" | "firewall.renew" => {
            let is_renew = req.method == "firewall.renew";
            let tun_changed = match state.sync_core_tun_for_firewall() {
                Ok(changed) => changed,
                Err(err) => {
                    state.record_log(
                        LogChannel::Firewall,
                        "ERROR",
                        format!("防火墙启用/重建前联动核心 TUN 失败：{err}"),
                    );
                    state.emit_firewall_phase();
                    return (
                        Response::err(id, RpcError::new(RpcErrorCode::EFirewallFailed, err)),
                        DispatchSideEffect::None,
                    );
                }
            };
            let enable_res = if is_renew {
                state.rebuild_firewall_preserving_gate_and_bypass()
            } else {
                let ctx = state.build_runtime_ctx();
                let cfg = state.config.clone();
                state.firewall.enable(&cfg, &ctx)
            };
            let mode_str = state.config.proxy.mode.as_str();
            match enable_res {
                Ok(out) => {
                    state.emit_firewall_phase();
                    for warn in &out.warnings {
                        state.record_log(LogChannel::Firewall, "WARN", warn.clone());
                    }
                    state.record_log(
                        LogChannel::Firewall,
                        "INFO",
                        format!(
                            "防火墙已启用 method={} mode={}",
                            out.effective_method.as_str(),
                            mode_str
                        ),
                    );
                    (
                        Response::ok(
                            id,
                            json!({
                                "method": out.effective_method.as_str(),
                                "gate": out.gate_state,
                                "warnings": out.warnings,
                            }),
                        ),
                        DispatchSideEffect::None,
                    )
                }
                Err(e) => {
                    state.record_log(
                        LogChannel::Firewall,
                        "ERROR",
                        format!("防火墙启用/重建失败（已自动回滚）：{e}"),
                    );
                    state.rollback_clash_tun_on_failure(tun_changed, None);
                    state.emit_firewall_phase();
                    (
                        Response::err(
                            id,
                            RpcError::new(RpcErrorCode::EFirewallFailed, e.to_string()),
                        ),
                        DispatchSideEffect::None,
                    )
                }
            }
        }
        "firewall.disable" => {
            let cfg = state.config.clone();
            match state.firewall.disable(&cfg) {
                Ok(rep) => {
                    state.wifi_bypassed = false;
                    state.emit_firewall_phase();
                    (
                        Response::ok(id, json!({ "ok": rep.ok, "issues": rep.issues })),
                        DispatchSideEffect::None,
                    )
                }
                Err(e) => {
                    state.emit_firewall_phase();
                    (
                        Response::err(
                            id,
                            RpcError::new(RpcErrorCode::EFirewallFailed, e.to_string()),
                        ),
                        DispatchSideEffect::None,
                    )
                }
            }
        }
        "firewall.arm" => match state.firewall.arm() {
            Ok(()) => {
                state.emit_firewall_phase();
                (
                    Response::ok(id, json!({ "gate": "armed" })),
                    DispatchSideEffect::None,
                )
            }
            Err(e) => (
                Response::err(
                    id,
                    RpcError::new(RpcErrorCode::EFirewallFailed, e.to_string()),
                ),
                DispatchSideEffect::None,
            ),
        },
        "firewall.disarm" => match state.firewall.disarm() {
            Ok(()) => {
                state.emit_firewall_phase();
                (
                    Response::ok(id, json!({ "gate": "disarmed" })),
                    DispatchSideEffect::None,
                )
            }
            Err(e) => (
                Response::err(
                    id,
                    RpcError::new(RpcErrorCode::EFirewallFailed, e.to_string()),
                ),
                DispatchSideEffect::None,
            ),
        },
        "firewall.check" | "firewall.check_fast" => {
            let t0 = Instant::now();
            match state.firewall.check(&state.config) {
                Ok(rep) => (
                    ok_json(
                        id,
                        FirewallCheckResult {
                            ok: rep.ok,
                            phase: state.firewall.phase(),
                            gate: state.firewall.gate_state(),
                            issues: rep.issues,
                            elapsed_ms: t0.elapsed().as_millis() as u64,
                        },
                    ),
                    DispatchSideEffect::None,
                ),
                Err(e) => (
                    Response::err(
                        id,
                        RpcError::new(RpcErrorCode::EFirewallFailed, e.to_string()),
                    ),
                    DispatchSideEffect::None,
                ),
            }
        }
        "firewall.check_clean" => {
            let t0 = Instant::now();
            match state.firewall.check_is_clean(&state.config) {
                Ok(rep) => (
                    ok_json(
                        id,
                        FirewallCheckResult {
                            ok: rep.ok,
                            phase: state.firewall.phase(),
                            gate: state.firewall.gate_state(),
                            issues: rep.issues,
                            elapsed_ms: t0.elapsed().as_millis() as u64,
                        },
                    ),
                    DispatchSideEffect::None,
                ),
                Err(e) => (
                    Response::err(
                        id,
                        RpcError::new(RpcErrorCode::EFirewallFailed, e.to_string()),
                    ),
                    DispatchSideEffect::None,
                ),
            }
        }
        "firewall.repair" => {
            let t0 = Instant::now();
            let ctx = state.build_runtime_ctx();
            let cfg = state.config.clone();
            match state.firewall.repair(&cfg, &ctx) {
                Ok(out) => {
                    for warn in &out.warnings {
                        state.record_log(LogChannel::Firewall, "WARN", warn.clone());
                    }
                    if out.repaired {
                        state.emit_firewall_phase();
                        state.record_log(
                            LogChannel::Firewall,
                            "WARN",
                            format!(
                                "防火墙巡检发现 {} 项异常，已自动重建恢复",
                                out.issues_before.len()
                            ),
                        );
                    }
                    (
                        ok_json(
                            id,
                            FirewallRepairResult {
                                repaired: out.repaired,
                                ok: true,
                                phase: state.firewall.phase(),
                                gate: out.gate_state,
                                method: out.effective_method.map(|m| m.as_str().to_string()),
                                issues_before: out.issues_before,
                                warnings: out.warnings,
                                elapsed_ms: t0.elapsed().as_millis() as u64,
                            },
                        ),
                        DispatchSideEffect::None,
                    )
                }
                Err(e) => {
                    state.emit_firewall_phase();
                    (
                        Response::err(
                            id,
                            RpcError::new(RpcErrorCode::EFirewallFailed, e.to_string()),
                        ),
                        DispatchSideEffect::None,
                    )
                }
            }
        }
        "firewall.sync_local_ips" => {
            let (v4, v6) = state.firewall.sys().list_local_ips();
            match state.firewall.sync_local_ips(&v4, &v6, true) {
                Ok(updated) => (
                    Response::ok(id, json!({ "updated": updated })),
                    DispatchSideEffect::None,
                ),
                Err(e) => (
                    Response::err(
                        id,
                        RpcError::new(RpcErrorCode::EFirewallFailed, e.to_string()),
                    ),
                    DispatchSideEffect::None,
                ),
            }
        }
        "firewall.bypass_enable" => match state.firewall.bypass_enable() {
            Ok(()) => {
                state.wifi_bypassed = true;
                (
                    Response::ok(id, json!({ "wifi_bypassed": true })),
                    DispatchSideEffect::None,
                )
            }
            Err(e) => (
                Response::err(
                    id,
                    RpcError::new(RpcErrorCode::EFirewallFailed, e.to_string()),
                ),
                DispatchSideEffect::None,
            ),
        },
        "firewall.bypass_disable" => {
            state.firewall.bypass_disable();
            state.wifi_bypassed = false;
            (
                Response::ok(id, json!({ "wifi_bypassed": false })),
                DispatchSideEffect::None,
            )
        }
        "firewall.emergency_clean" => {
            let cfg = state.config.clone();
            match state.firewall.emergency_clean(&cfg) {
                Ok(rep) => {
                    state.wifi_bypassed = false;
                    state.emit_firewall_phase();
                    (
                        Response::ok(id, json!({ "ok": rep.ok, "issues": rep.issues })),
                        DispatchSideEffect::None,
                    )
                }
                Err(e) => {
                    state.emit_firewall_phase();
                    (
                        Response::err(
                            id,
                            RpcError::new(RpcErrorCode::EFirewallFailed, e.to_string()),
                        ),
                        DispatchSideEffect::None,
                    )
                }
            }
        }
        "network.wifi_status" => handle_network_wifi_status(state, id),
        "network.neighbors" => (
            ok_json(
                id,
                NetworkNeighborsResult {
                    entries: read_neighbors(),
                },
            ),
            DispatchSideEffect::None,
        ),
        "rules.dynamic_list" => handle_rules_dynamic_list(state, id),
        "rules.dynamic_apply" => handle_rules_dynamic_apply(state, id, req.params),
        "rules.dynamic_undo" => handle_rules_dynamic_undo(state, id, req.params),
        "rules.dynamic_reset" => handle_rules_dynamic_reset(state, id, req.params),
        "rules.dynamic_promote" => handle_rules_dynamic_promote(state, id, req.params),
        "config.get" => handle_config_get(state, id, req.params),
        "config.tx_apply" => handle_config_tx_apply(state, id, req.params),
        "config.rollback" => handle_config_rollback(state, id, req.params),
        "config.snapshots" => handle_config_snapshots(state, id, req.params),
        "config.audit" => handle_config_audit(state, id),
        "config.sub_get" => handle_config_sub_get(state, id),
        "config.sub_set" => handle_config_sub_set(state, id, req.params),
        "apps.list_uids" => handle_apps_list_uids(state, id, req.params),
        "apps.set_proxy_filter" => handle_apps_set_proxy_filter(state, id, req.params),
        "apps.set_block_list" => handle_apps_set_block_list(state, id, req.params),
        "mihomo.proxy_http" => handle_mihomo_proxy_http(state, id, req.params),
        "mihomo.proxy_ws" => handle_mihomo_proxy_ws(state, id, req.params),
        "mihomo.proxy_ws_stop" => handle_mihomo_proxy_ws_stop(id, req.params),
        "core.engines" => (
            ok_json(
                id,
                build_core_engines_result(
                    &state.config,
                    &state.core_switch_state,
                    state.core_version.as_deref(),
                ),
            ),
            DispatchSideEffect::None,
        ),
        other => (
            Response::err(
                id,
                RpcError::new(
                    RpcErrorCode::EMethodNotFound,
                    format!("未知 RPC 方法：`{other}`"),
                ),
            ),
            DispatchSideEffect::None,
        ),
    }
}

fn handle_logs_tail(
    state: &DaemonState,
    id: u64,
    params: Option<Value>,
) -> (Response, DispatchSideEffect) {
    let p: LogsTailParams = match parse_params(params) {
        Ok(p) => p,
        Err(err) => return (Response::err(id, err), DispatchSideEffect::None),
    };
    let limit = p
        .max_lines
        .unwrap_or(DEFAULT_LOG_TAIL_LINES)
        .min(MAX_LOG_TAIL_LINES);

    let run_dir = PathBuf::from(&state.config.paths.run_path);
    let (lines, truncated) = match p.channel {
        LogTailChannel::Helmd => {
            if let Some(log) = &state.log {
                match log.tail_lines(limit.saturating_add(1)) {
                    Ok(mut v) => {
                        let truncated = v.len() > limit;
                        if truncated {
                            let drop_n = v.len() - limit;
                            v.drain(..drop_n);
                        }
                        (v, truncated)
                    }
                    Err(e) => {
                        return (
                            Response::err(
                                id,
                                RpcError::new(
                                    RpcErrorCode::EInternal,
                                    format!("读取 helmd 日志失败：{e}"),
                                ),
                            ),
                            DispatchSideEffect::None,
                        );
                    }
                }
            } else {
                match read_file_tail_lines(&run_dir.join("helmd.log"), limit, MAX_LOG_TAIL_BYTES) {
                    Ok(res) => res,
                    Err(e) => {
                        return (
                            Response::err(
                                id,
                                RpcError::new(
                                    RpcErrorCode::EInternal,
                                    format!("读取 helmd.log 失败：{e}"),
                                ),
                            ),
                            DispatchSideEffect::None,
                        );
                    }
                }
            }
        }
        LogTailChannel::Mihomo => {
            let log_path = state.core.stdout_log_path();
            match read_file_tail_lines(&log_path, limit, MAX_LOG_TAIL_BYTES) {
                Ok(res) => res,
                Err(e) => {
                    return (
                        Response::err(
                            id,
                            RpcError::new(
                                RpcErrorCode::EInternal,
                                format!("读取 `{}` 失败：{e}", log_path.display()),
                            ),
                        ),
                        DispatchSideEffect::None,
                    );
                }
            }
        }
        LogTailChannel::MihomoError => {
            let log_path = state.core.stderr_log_path();
            match read_file_tail_lines(&log_path, limit, MAX_LOG_TAIL_BYTES) {
                Ok(res) => res,
                Err(e) => {
                    return (
                        Response::err(
                            id,
                            RpcError::new(
                                RpcErrorCode::EInternal,
                                format!("读取 `{}` 失败：{e}", log_path.display()),
                            ),
                        ),
                        DispatchSideEffect::None,
                    );
                }
            }
        }
    };

    (
        ok_json(
            id,
            LogsTailResult {
                channel: p.channel,
                lines,
                truncated,
            },
        ),
        DispatchSideEffect::None,
    )
}

fn read_file_tail_lines(
    path: &Path,
    max_lines: usize,
    max_bytes: u64,
) -> Result<(Vec<String>, bool), std::io::Error> {
    if max_lines == 0 || !path.exists() {
        return Ok((Vec::new(), false));
    }
    let mut file = File::open(path)?;
    let len = file.metadata()?.len();
    let truncated_by_bytes = len > max_bytes;
    if truncated_by_bytes {
        file.seek(SeekFrom::End(-(max_bytes as i64)))?;
    }
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);

    let mut all_lines: Vec<String> = text.lines().map(str::to_string).collect();
    if truncated_by_bytes && !all_lines.is_empty() {
        // 截断读入时丢弃首行可能不完整的残行
        all_lines.remove(0);
    }

    let truncated_by_lines = all_lines.len() > max_lines;
    if truncated_by_lines {
        let start = all_lines.len() - max_lines;
        all_lines = all_lines.split_off(start);
    }
    Ok((all_lines, truncated_by_bytes || truncated_by_lines))
}

fn handle_network_wifi_status(state: &DaemonState, id: u64) -> (Response, DispatchSideEffect) {
    let wifi = probe_wifi_status();
    (
        ok_json(
            id,
            WifiStatusResult {
                connected: wifi.connected,
                ssid: wifi.ssid,
                bssid: wifi.bssid,
                wifi_bypassed: state.wifi_bypassed,
                network_control_enabled: state.config.network_control.enable,
            },
        ),
        DispatchSideEffect::None,
    )
}

fn handle_config_audit(state: &DaemonState, id: u64) -> (Response, DispatchSideEffect) {
    let helmd_warnings: Vec<ConfigAuditWarning> = state
        .config
        .validate()
        .unwrap_or_default()
        .into_iter()
        .map(|w| ConfigAuditWarning {
            code: w.code,
            message: w.message,
        })
        .collect();

    let clash_path = state.target_path(ConfigTarget::Clash);
    let result = match fs::read_to_string(&clash_path) {
        Ok(yaml) => {
            let report = audit_clash_config(&yaml);
            let port_mismatches = report.check_port_consistency(&state.config);
            let ok = report.findings.is_empty() && port_mismatches.is_empty();
            ConfigAuditResult {
                ok,
                helmd_warnings,
                clash_findings: report.findings,
                port_mismatches,
                has_external_ui: report.has_external_ui,
                insecure_controller_listen: report.insecure_controller_listen,
                empty_secret: report.empty_secret,
                external_controller: report.external_controller,
            }
        }
        Err(e) => ConfigAuditResult {
            ok: false,
            helmd_warnings,
            clash_findings: vec![format!("读取 `{}` 失败：{e}", clash_path.display())],
            port_mismatches: Vec::new(),
            has_external_ui: false,
            insecure_controller_listen: false,
            empty_secret: true,
            external_controller: None,
        },
    };

    (ok_json(id, result), DispatchSideEffect::None)
}

fn handle_config_sub_get(state: &DaemonState, id: u64) -> (Response, DispatchSideEffect) {
    let clash_path = state.target_path(ConfigTarget::Clash);
    let yaml = match fs::read_to_string(&clash_path) {
        Ok(y) => y,
        Err(e) => {
            return (
                Response::err(
                    id,
                    RpcError::new(
                        RpcErrorCode::EInternal,
                        format!("读取 `{}` 失败：{e}", clash_path.display()),
                    ),
                ),
                DispatchSideEffect::None,
            );
        }
    };
    let clash_sha256 = helm_config::sha256_hex(yaml.as_bytes());
    let block = extract_subscription_block(&yaml);
    (
        ok_json(
            id,
            ConfigSubGetResult {
                found: block.is_some(),
                block,
                clash_sha256,
            },
        ),
        DispatchSideEffect::None,
    )
}

fn handle_config_sub_set(
    state: &mut DaemonState,
    id: u64,
    params: Option<Value>,
) -> (Response, DispatchSideEffect) {
    let p: ConfigSubSetParams = match parse_params(params) {
        Ok(p) => p,
        Err(err) => return (Response::err(id, err), DispatchSideEffect::None),
    };
    let clash_path = state.target_path(ConfigTarget::Clash);
    let current_yaml = match fs::read_to_string(&clash_path) {
        Ok(y) => y,
        Err(e) => {
            return (
                Response::err(
                    id,
                    RpcError::new(
                        RpcErrorCode::EInternal,
                        format!("读取 `{}` 失败：{e}", clash_path.display()),
                    ),
                ),
                DispatchSideEffect::None,
            );
        }
    };

    if let Some(expected) = p.expected_sha256.as_deref() {
        let actual = helm_config::sha256_hex(current_yaml.as_bytes());
        if actual != expected {
            return (
                Response::err(
                    id,
                    RpcError::new(
                        RpcErrorCode::EConfigValidationFailed,
                        format!("乐观锁 SHA-256 冲突：期望 {expected}，实际 {actual}"),
                    ),
                ),
                DispatchSideEffect::None,
            );
        }
    }

    let merged_yaml = match restore_subscription_block(&current_yaml, &p.block) {
        Ok(merged) => merged,
        Err(e) => {
            return (
                Response::err(
                    id,
                    RpcError::new(RpcErrorCode::EConfigValidationFailed, e.to_string()),
                ),
                DispatchSideEffect::None,
            );
        }
    };

    apply_config_tx(
        state,
        id,
        ConfigTxApplyParams {
            target: ConfigTarget::Clash,
            content: merged_yaml,
            dry_run: p.dry_run,
            expected_sha256: p.expected_sha256,
            reason: p.reason.or_else(|| Some("更新订阅配置块".to_string())),
            normalize_groups: true,
        },
    )
}

fn handle_config_get(
    state: &DaemonState,
    id: u64,
    params: Option<Value>,
) -> (Response, DispatchSideEffect) {
    let p: ConfigGetParams = match parse_params(params) {
        Ok(p) => p,
        Err(err) => return (Response::err(id, err), DispatchSideEffect::None),
    };
    let path = state.target_path(p.target);
    let content = match fs::read_to_string(&path) {
        Ok(c) => c,
        Err(e) => {
            return (
                Response::err(
                    id,
                    RpcError::new(
                        RpcErrorCode::EInternal,
                        format!("读取 `{}` 失败：{e}", path.display()),
                    ),
                ),
                DispatchSideEffect::None,
            );
        }
    };
    let tx = state.tx_manager_for(p.target);
    let latest_snap = tx
        .list_snapshots()
        .ok()
        .and_then(|v| v.into_iter().next())
        .map(|m| m.snapshot_id);
    let sha256 = helm_config::sha256_hex(content.as_bytes());

    (
        ok_json(
            id,
            ConfigGetResult {
                target: p.target,
                content,
                sha256,
                active_snapshot_id: latest_snap,
            },
        ),
        DispatchSideEffect::None,
    )
}

fn handle_config_tx_apply(
    state: &mut DaemonState,
    id: u64,
    params: Option<Value>,
) -> (Response, DispatchSideEffect) {
    let p: ConfigTxApplyParams = match parse_params(params) {
        Ok(p) => p,
        Err(err) => return (Response::err(id, err), DispatchSideEffect::None),
    };
    apply_config_tx(state, id, p)
}

fn apply_config_tx(
    state: &mut DaemonState,
    id: u64,
    p: ConfigTxApplyParams,
) -> (Response, DispatchSideEffect) {
    let tx = state.tx_manager_for(p.target);
    let mut effective_content = p.content.clone();
    let mut extra_warnings: Vec<String> = Vec::new();
    let mut effective_reason = p.reason.clone();

    if p.target == ConfigTarget::Clash && p.normalize_groups {
        let _ = state.dynamic_rule_store().ensure_rule_files_exist();
        let normalized = normalize_clash_config(&p.content);
        if !normalized.wrapped_groups.is_empty() {
            let count = normalized.wrapped_groups.len();
            extra_warnings.push(format!(
                "已自动包壳 {count} 个 url-test 策略组：{}",
                normalized.wrapped_groups.join("、")
            ));
            let suffix = format!("（已自动包壳 {count} 个 url-test 组）");
            effective_reason = Some(match effective_reason {
                Some(r) if !r.trim().is_empty() => format!("{r}{suffix}"),
                _ => format!("更新 Clash 配置{suffix}"),
            });
        }
        extra_warnings.extend(normalized.warnings);
        effective_content = normalized.yaml;
    }

    let opts = TxApplyOptions {
        dry_run: p.dry_run,
        expected_sha256: p.expected_sha256.clone(),
        reason: effective_reason,
    };

    let core_was_healthy = p.target == ConfigTarget::Clash && state.core.is_healthy();
    if p.target == ConfigTarget::Helmd {
        if let Ok((next_cfg, _)) = HelmdConfig::from_toml_str(&effective_content) {
            if let Err(err) = validate_helmd_runtime_guards(state, &next_cfg) {
                return (Response::err(id, err), DispatchSideEffect::None);
            }
        }
    }
    let outcome = match p.target {
        ConfigTarget::Helmd => tx.apply(&effective_content, &HelmdTomlValidator, opts),
        ConfigTarget::Clash => {
            let validator = MihomoValidator::from_config(&state.config);
            let run_clash_tx = |content: &str, tx_opts: TxApplyOptions| {
                if core_was_healthy && !tx_opts.dry_run {
                    let api_client = state.core.api_client();
                    tx.apply_with_health_check(content, &validator, tx_opts, |_path| {
                        let effective = state
                            .core
                            .prepare_effective_config()
                            .map_err(|e| format!("生成核心运行时配置失败：{e}"))?;
                        api_client
                            .reload_config(&effective.to_string_lossy(), true)
                            .map_err(|e| format!("热重载失败：{e}"))?;
                        api_client
                            .get_version()
                            .map(|_| ())
                            .map_err(|e| format!("热重载后探活失败：{e}"))
                    })
                } else {
                    tx.apply(content, &validator, tx_opts)
                }
            };

            let first = run_clash_tx(&effective_content, opts.clone());
            // 极端兜底：若自动包壳后预检失败但原始内容不同，退回原样透传重试，绝不阻塞合法第三方订阅导入
            if matches!(first, Err(helm_config::TxError::ValidationFailed(_)))
                && effective_content != p.content
            {
                let fallback_opts = TxApplyOptions {
                    dry_run: p.dry_run,
                    expected_sha256: p.expected_sha256,
                    reason: p.reason,
                };
                match run_clash_tx(&p.content, fallback_opts) {
                    Ok(ok_res) => {
                        extra_warnings
                            .push("通用策略组兼容转换预检未通过，已回退原样透传配置".to_string());
                        Ok(ok_res)
                    }
                    Err(_) => first,
                }
            } else {
                first
            }
        }
        ConfigTarget::BlockList | ConfigTarget::Hosts => {
            tx.apply(&effective_content, &NoopValidator, opts)
        }
    };

    match outcome {
        Ok(res) => {
            // 若提交了新 helmd.toml，同步刷新守护与核心管理器内存配置
            if !res.dry_run && p.target == ConfigTarget::Helmd {
                if let Ok((new_cfg, _)) = HelmdConfig::from_toml_str(&effective_content) {
                    state.core.update_config(new_cfg.clone());
                    state.config = new_cfg;
                }
            }
            let mut warnings = res.warnings;
            warnings.extend(extra_warnings);
            (
                ok_json(
                    id,
                    ConfigTxApplyResult {
                        tx_id: res.tx_id,
                        status: if res.dry_run {
                            ConfigTxStatus::Validated
                        } else {
                            ConfigTxStatus::Committed
                        },
                        snapshot_id: res.backup_snapshot_id,
                        warnings,
                    },
                ),
                DispatchSideEffect::None,
            )
        }
        Err(e) => {
            // 若 Clash 探活失败已自动回滚文件，补充重载核心内存配置以保持运行时一致
            if core_was_healthy
                && matches!(e, helm_config::TxError::HealthCheckFailedRolledBack { .. })
            {
                let _ = state.reload_active_core_config();
            }
            let code = match e {
                helm_config::TxError::ValidationFailed(_) => RpcErrorCode::EConfigValidationFailed,
                helm_config::TxError::HealthCheckFailedRolledBack { .. } => {
                    RpcErrorCode::EConfigRolledBack
                }
                helm_config::TxError::HealthCheckAndRollbackFailed { .. } => {
                    RpcErrorCode::EConfigRollbackFailed
                }
                _ => RpcErrorCode::EInternal,
            };
            (
                Response::err(id, RpcError::new(code, e.to_string())),
                DispatchSideEffect::None,
            )
        }
    }
}

fn validate_helmd_runtime_guards(
    state: &DaemonState,
    next_cfg: &HelmdConfig,
) -> Result<(), RpcError> {
    if next_cfg.core.engine == CoreEngine::Meow && config_requires_tun(next_cfg) {
        return Err(RpcError::new(
            RpcErrorCode::EConfigValidationFailed,
            MEOW_TUN_UNSUPPORTED_MSG,
        ));
    }
    let core_active = state.desired_running || state.core.status().state == CoreState::Running;
    if core_active && next_cfg.core.engine != state.config.core.engine {
        return Err(RpcError::new(
            RpcErrorCode::EConfigValidationFailed,
            format!(
                "核心运行期间禁止通过配置文件静默变更 core.engine（{} -> {}），请使用 core.switch 执行双核热切换",
                state.config.core.engine.as_str(),
                next_cfg.core.engine.as_str()
            ),
        ));
    }
    Ok(())
}

fn handle_config_rollback(
    state: &mut DaemonState,
    id: u64,
    params: Option<Value>,
) -> (Response, DispatchSideEffect) {
    let p: ConfigRollbackParams = match parse_params(params) {
        Ok(p) => p,
        Err(err) => return (Response::err(id, err), DispatchSideEffect::None),
    };
    let tx = state.tx_manager_for(p.target);
    if p.target == ConfigTarget::Helmd {
        let target_snap_id = match p.snapshot_id.as_deref() {
            Some(sid)
                if !sid.is_empty()
                    && sid
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') =>
            {
                Some(sid.to_string())
            }
            Some(_) => None,
            None => tx
                .list_snapshots()
                .ok()
                .and_then(|list| list.into_iter().next().map(|m| m.snapshot_id)),
        };
        if let Some(sid) = target_snap_id {
            let snap_path = tx.snapshot_dir().join(format!("{sid}.bak"));
            if let Ok(raw) = fs::read_to_string(&snap_path) {
                if let Ok((next_cfg, _)) = HelmdConfig::from_toml_str(&raw) {
                    if let Err(err) = validate_helmd_runtime_guards(state, &next_cfg) {
                        return (Response::err(id, err), DispatchSideEffect::None);
                    }
                }
            }
        }
    }
    match tx.rollback(p.snapshot_id.as_deref()) {
        Ok(rb) => {
            match p.target {
                ConfigTarget::Helmd => {
                    if let Ok(raw) = fs::read_to_string(state.target_path(ConfigTarget::Helmd)) {
                        if let Ok((cfg, _)) = HelmdConfig::from_toml_str(&raw) {
                            state.core.update_config(cfg.clone());
                            state.config = cfg;
                        }
                    }
                }
                ConfigTarget::Clash => {
                    if state.core.is_healthy() {
                        let _ = state.reload_active_core_config();
                    }
                }
                ConfigTarget::Hosts => {
                    let hosts_path = state.target_path(ConfigTarget::Hosts);
                    if hosts_path.exists() {
                        let _ = std::process::Command::new("/system/bin/umount")
                            .args(["-l", "/system/etc/hosts"])
                            .status();
                        let _ = std::process::Command::new("/system/bin/mount")
                            .args([
                                "-o",
                                "bind",
                                &hosts_path.to_string_lossy(),
                                "/system/etc/hosts",
                            ])
                            .status();
                    }
                }
                ConfigTarget::BlockList => {}
            }
            (
                Response::ok(
                    id,
                    json!({
                        "restored_snapshot_id": rb.restored_snapshot_id,
                        "restored_sha256": rb.restored_sha256,
                    }),
                ),
                DispatchSideEffect::None,
            )
        }
        Err(e) => (
            Response::err(
                id,
                RpcError::new(RpcErrorCode::EConfigRollbackFailed, e.to_string()),
            ),
            DispatchSideEffect::None,
        ),
    }
}

fn handle_config_snapshots(
    state: &DaemonState,
    id: u64,
    params: Option<Value>,
) -> (Response, DispatchSideEffect) {
    let p: ConfigGetParams = match parse_params(params) {
        Ok(p) => p,
        Err(err) => return (Response::err(id, err), DispatchSideEffect::None),
    };
    let tx = state.tx_manager_for(p.target);
    match tx.list_snapshots() {
        Ok(list) => {
            let items: Vec<ConfigSnapshotInfo> = list
                .into_iter()
                .map(|m| ConfigSnapshotInfo {
                    snapshot_id: m.snapshot_id,
                    target: p.target,
                    created_ts_ms: m.created_ts_ms,
                    size_bytes: m.size_bytes,
                    reason: m.reason,
                })
                .collect();
            (ok_json(id, items), DispatchSideEffect::None)
        }
        Err(e) => (
            Response::err(id, RpcError::new(RpcErrorCode::EInternal, e.to_string())),
            DispatchSideEffect::None,
        ),
    }
}

fn handle_apps_list_uids(
    state: &mut DaemonState,
    id: u64,
    params: Option<Value>,
) -> (Response, DispatchSideEffect) {
    let filter: AppsListUidsParams = match params {
        Some(v) => match serde_json::from_value(v) {
            Ok(p) => p,
            Err(e) => {
                return (
                    Response::err(
                        id,
                        RpcError::new(RpcErrorCode::EInvalidParam, format!("参数解析失败：{e}")),
                    ),
                    DispatchSideEffect::None,
                );
            }
        },
        None => AppsListUidsParams::default(),
    };

    state.reload_pkg_cache();
    let users = if filter.users.is_empty() {
        discover_active_users(&state.user_data_root)
    } else {
        filter.users
    };

    let mut entries = Vec::new();
    for user_id in users {
        let user_dir = state.user_data_root.join(user_id.to_string());
        for (pkg, app_id, is_system) in state.pkg_cache.iter_with_system() {
            // 主空间 0 返回全部包；双开/工作空间（如 999）仅返回在该空间确实存在数据目录的包
            if user_id != 0 && !user_dir.join(pkg).exists() {
                continue;
            }
            if let Some(effective_uid) = user_id
                .checked_mul(helm_net::uid::ANDROID_PER_USER_RANGE)
                .and_then(|base| base.checked_add(app_id))
            {
                entries.push(AppUidEntry {
                    package_name: pkg.to_string(),
                    app_id,
                    user_id,
                    effective_uid,
                    is_system: Some(is_system),
                });
            }
        }
    }

    (ok_json(id, entries), DispatchSideEffect::None)
}

fn handle_apps_set_proxy_filter(
    state: &mut DaemonState,
    id: u64,
    params: Option<Value>,
) -> (Response, DispatchSideEffect) {
    let p: SetProxyFilterParams = match parse_params(params) {
        Ok(p) => p,
        Err(err) => return (Response::err(id, err), DispatchSideEffect::None),
    };
    let mode = match p.proxy_mode.to_ascii_lowercase().as_str() {
        "blacklist" => ProxyMode::Blacklist,
        "whitelist" => ProxyMode::Whitelist,
        "core" => ProxyMode::Core,
        other => {
            return (
                Response::err(
                    id,
                    RpcError::new(
                        RpcErrorCode::EInvalidParam,
                        format!("非法 proxy_mode：`{other}`"),
                    ),
                ),
                DispatchSideEffect::None,
            );
        }
    };

    let mut next_cfg = state.config.clone();
    next_cfg.proxy.mode = mode;
    next_cfg.proxy.user_packages_list = p.user_packages_list;
    next_cfg.proxy.gid_list = p.gid_list;

    if let Err(err) = validate_helmd_runtime_guards(state, &next_cfg) {
        return (Response::err(id, err), DispatchSideEffect::None);
    }

    let rendered = match next_cfg.to_toml_string() {
        Ok(t) => t,
        Err(e) => {
            return (
                Response::err(id, RpcError::new(RpcErrorCode::EInternal, e.to_string())),
                DispatchSideEffect::None,
            );
        }
    };

    let prev_cfg = state.config.clone();
    let tx = state.tx_manager_for(ConfigTarget::Helmd);
    match tx.apply(
        &rendered,
        &HelmdTomlValidator,
        TxApplyOptions {
            reason: Some("更新应用分流名单".to_string()),
            ..Default::default()
        },
    ) {
        Ok(apply_res) => {
            state.core.update_config(next_cfg.clone());
            state.config = next_cfg;
            let mut applied = false;
            if p.apply_now && state.firewall.phase() == FirewallPhase::Ready {
                let tun_changed = match state.sync_core_tun_for_firewall() {
                    Ok(changed) => changed,
                    Err(err) => {
                        if let Some(ref snap_id) = apply_res.backup_snapshot_id {
                            let _ = tx.rollback(Some(snap_id));
                        }
                        state.core.update_config(prev_cfg.clone());
                        state.config = prev_cfg;
                        state.record_log(
                            LogChannel::Firewall,
                            "ERROR",
                            format!("更新分流名单联动核心 TUN 失败（已回滚）：{err}"),
                        );
                        state.emit_firewall_phase();
                        return (
                            Response::err(
                                id,
                                RpcError::new(
                                    RpcErrorCode::EFirewallFailed,
                                    format!("分流名单联动核心 TUN 失败（已回滚）：{err}"),
                                ),
                            ),
                            DispatchSideEffect::None,
                        );
                    }
                };
                match state.rebuild_firewall_preserving_gate_and_bypass() {
                    Ok(out) => {
                        for warn in &out.warnings {
                            state.record_log(LogChannel::Firewall, "WARN", warn.clone());
                        }
                        state.emit_firewall_phase();
                        applied = true;
                    }
                    Err(e) => {
                        state.rollback_clash_tun_on_failure(tun_changed, None);
                        if let Some(ref snap_id) = apply_res.backup_snapshot_id {
                            let _ = tx.rollback(Some(snap_id));
                        }
                        state.core.update_config(prev_cfg.clone());
                        state.config = prev_cfg;
                        state.emit_firewall_phase();
                        return (
                            Response::err(
                                id,
                                RpcError::new(
                                    RpcErrorCode::EFirewallFailed,
                                    format!("分流名单重建防火墙规则失败（已回滚）：{e}"),
                                ),
                            ),
                            DispatchSideEffect::None,
                        );
                    }
                }
            }
            (
                Response::ok(id, json!({ "updated": true, "applied": applied })),
                DispatchSideEffect::None,
            )
        }
        Err(e) => (
            Response::err(
                id,
                RpcError::new(RpcErrorCode::EConfigValidationFailed, e.to_string()),
            ),
            DispatchSideEffect::None,
        ),
    }
}

fn handle_apps_set_block_list(
    state: &mut DaemonState,
    id: u64,
    params: Option<Value>,
) -> (Response, DispatchSideEffect) {
    let p: SetBlockListParams = match parse_params(params) {
        Ok(p) => p,
        Err(err) => return (Response::err(id, err), DispatchSideEffect::None),
    };
    let mut content = p.packages.join("\n");
    if !content.is_empty() {
        content.push('\n');
    }
    let tx = state.tx_manager_for(ConfigTarget::BlockList);
    match tx.apply(
        &content,
        &NoopValidator,
        TxApplyOptions {
            reason: Some("更新 UID 断网名单".to_string()),
            ..Default::default()
        },
    ) {
        Ok(res) => {
            let mut applied = false;
            if p.apply_now && state.firewall.phase() == FirewallPhase::Ready {
                match state.rebuild_firewall_preserving_gate_and_bypass() {
                    Ok(out) => {
                        for warn in &out.warnings {
                            state.record_log(LogChannel::Firewall, "WARN", warn.clone());
                        }
                        state.emit_firewall_phase();
                        applied = true;
                    }
                    Err(e) => {
                        state.emit_firewall_phase();
                        return (
                            Response::err(
                                id,
                                RpcError::new(
                                    RpcErrorCode::EFirewallFailed,
                                    format!("断网名单已写入，但重建防火墙规则失败：{e}"),
                                ),
                            ),
                            DispatchSideEffect::None,
                        );
                    }
                }
            }
            (
                Response::ok(
                    id,
                    json!({
                        "updated": true,
                        "applied": applied,
                        "tx_id": res.tx_id,
                        "count": p.packages.len(),
                    }),
                ),
                DispatchSideEffect::None,
            )
        }
        Err(e) => (
            Response::err(id, RpcError::new(RpcErrorCode::EInternal, e.to_string())),
            DispatchSideEffect::None,
        ),
    }
}

fn handle_rules_dynamic_list(state: &DaemonState, id: u64) -> (Response, DispatchSideEffect) {
    let store = state.dynamic_rule_store();
    match store.list() {
        Ok(snap) => (
            ok_json(
                id,
                DynamicRuleListResult {
                    entries: snap.entries.into_iter().map(audit_to_proto).collect(),
                    direct_count: snap.direct_count,
                    proxy_count: snap.proxy_count,
                },
            ),
            DispatchSideEffect::None,
        ),
        Err(e) => (
            Response::err(id, RpcError::new(RpcErrorCode::EInternal, e.to_string())),
            DispatchSideEffect::None,
        ),
    }
}

fn handle_rules_dynamic_apply(
    state: &mut DaemonState,
    id: u64,
    params: Option<Value>,
) -> (Response, DispatchSideEffect) {
    let p: DynamicRuleApplyParams = match parse_params(params) {
        Ok(p) => p,
        Err(err) => return (Response::err(id, err), DispatchSideEffect::None),
    };
    let _ = state.ensure_permanent_rules_in_config();
    let store = state.dynamic_rule_store();
    let req = DynamicApplyRequest {
        match_type: proto_to_match_type(p.match_type),
        target: p.target,
        action: proto_to_action(p.action),
        source_label: p.source_label,
        prev_action: p.prev_action,
        prev_rule: p.prev_rule,
    };
    let entry = match store.apply(req) {
        Ok(e) => e,
        Err(helm_config::DynamicRuleError::InvalidTarget(msg)) => {
            return (
                Response::err(id, RpcError::new(RpcErrorCode::EInvalidParam, msg)),
                DispatchSideEffect::None,
            );
        }
        Err(e) => {
            return (
                Response::err(id, RpcError::new(RpcErrorCode::EInternal, e.to_string())),
                DispatchSideEffect::None,
            );
        }
    };

    let targets = [(entry.match_type, entry.target.clone())];
    let (reloaded, closed_conns) =
        reload_dynamic_rules_and_close_conns(state, &targets, p.close_matching_conns, false);

    state.record_log(
        LogChannel::Helmd,
        "INFO",
        format!(
            "动态规则已生效：{} ({:?}, reloaded={}, closed_conns={})",
            entry.rule_line, entry.new_action, reloaded, closed_conns
        ),
    );

    (
        ok_json(
            id,
            DynamicRuleApplyResult {
                record: audit_to_proto(entry),
                reloaded,
                closed_conns,
            },
        ),
        DispatchSideEffect::None,
    )
}

fn handle_rules_dynamic_undo(
    state: &mut DaemonState,
    id: u64,
    params: Option<Value>,
) -> (Response, DispatchSideEffect) {
    let p: DynamicRuleUndoParams = match parse_params(params) {
        Ok(p) => p,
        Err(err) => return (Response::err(id, err), DispatchSideEffect::None),
    };
    let store = state.dynamic_rule_store();
    let undone = match store.undo(&p.record_id) {
        Ok(u) => u.undone,
        Err(helm_config::DynamicRuleError::NotFound(msg)) => {
            return (
                Response::err(id, RpcError::new(RpcErrorCode::EInvalidParam, msg)),
                DispatchSideEffect::None,
            );
        }
        Err(e) => {
            return (
                Response::err(id, RpcError::new(RpcErrorCode::EInternal, e.to_string())),
                DispatchSideEffect::None,
            );
        }
    };

    let targets = [(undone.match_type, undone.target.clone())];
    let (reloaded, closed_conns) =
        reload_dynamic_rules_and_close_conns(state, &targets, p.close_matching_conns, false);

    state.record_log(
        LogChannel::Helmd,
        "INFO",
        format!(
            "动态规则已撤销：{} (reloaded={}, closed_conns={})",
            undone.rule_line, reloaded, closed_conns
        ),
    );

    (
        ok_json(
            id,
            DynamicRuleUndoResult {
                undone_id: undone.id,
                reloaded,
                closed_conns,
            },
        ),
        DispatchSideEffect::None,
    )
}

fn handle_rules_dynamic_reset(
    state: &mut DaemonState,
    id: u64,
    params: Option<Value>,
) -> (Response, DispatchSideEffect) {
    let p: DynamicRuleResetParams = match params {
        Some(v) => match serde_json::from_value(v) {
            Ok(parsed) => parsed,
            Err(e) => {
                return (
                    Response::err(
                        id,
                        RpcError::new(RpcErrorCode::EInvalidParam, format!("参数解析失败：{e}")),
                    ),
                    DispatchSideEffect::None,
                );
            }
        },
        None => DynamicRuleResetParams::default(),
    };

    let store = state.dynamic_rule_store();
    let outcome = match store.reset() {
        Ok(o) => o,
        Err(e) => {
            return (
                Response::err(id, RpcError::new(RpcErrorCode::EInternal, e.to_string())),
                DispatchSideEffect::None,
            );
        }
    };

    let targets: Vec<(DynamicMatchType, String)> = outcome
        .cleared_entries
        .into_iter()
        .map(|e| (e.match_type, e.target))
        .collect();
    let (reloaded, closed_conns) =
        reload_dynamic_rules_and_close_conns(state, &targets, p.close_matching_conns, false);

    state.record_log(
        LogChannel::Helmd,
        "INFO",
        format!(
            "动态规则已一键恢复（清除 {} 条, reloaded={}, closed_conns={}）",
            outcome.cleared_count, reloaded, closed_conns
        ),
    );

    (
        ok_json(
            id,
            DynamicRuleResetResult {
                cleared_count: outcome.cleared_count,
                reloaded,
                closed_conns,
            },
        ),
        DispatchSideEffect::None,
    )
}

fn handle_rules_dynamic_promote(
    state: &mut DaemonState,
    id: u64,
    params: Option<Value>,
) -> (Response, DispatchSideEffect) {
    let p: DynamicRulePromoteParams = match parse_params(params) {
        Ok(p) => p,
        Err(err) => return (Response::err(id, err), DispatchSideEffect::None),
    };

    if let Err(err) = state.ensure_permanent_rules_in_config() {
        return (
            Response::err(id, RpcError::new(RpcErrorCode::EInternal, err)),
            DispatchSideEffect::None,
        );
    }

    let store = state.dynamic_rule_store();
    let outcome = match store.promote_to_permanent(&p.record_id) {
        Ok(o) => o,
        Err(helm_config::DynamicRuleError::NotFound(msg)) => {
            return (
                Response::err(id, RpcError::new(RpcErrorCode::EInvalidParam, msg)),
                DispatchSideEffect::None,
            );
        }
        Err(e) => {
            return (
                Response::err(id, RpcError::new(RpcErrorCode::EInternal, e.to_string())),
                DispatchSideEffect::None,
            );
        }
    };

    let targets = [(outcome.record.match_type, outcome.record.target.clone())];
    let (reloaded, closed_conns) =
        reload_dynamic_rules_and_close_conns(state, &targets, p.close_matching_conns, true);

    state.record_log(
        LogChannel::Helmd,
        "INFO",
        format!(
            "临时变更已永久保存：{} -> {} (reloaded={}, closed_conns={})",
            outcome.record.rule_line, outcome.target_file, reloaded, closed_conns
        ),
    );

    (
        ok_json(
            id,
            DynamicRulePromoteResult {
                promoted_id: outcome.record.id,
                rule_line: outcome.record.rule_line,
                action: action_to_proto(outcome.record.new_action),
                target_file: outcome.target_file,
                reloaded,
                closed_conns,
            },
        ),
        DispatchSideEffect::None,
    )
}

fn handle_rules_dynamic_apply_unlocked(
    state: &Arc<Mutex<DaemonState>>,
    peer: &PeerIdentity,
    id: u64,
    params: Option<Value>,
) -> (Response, DispatchSideEffect) {
    let p: DynamicRuleApplyParams = match parse_params(params) {
        Ok(p) => p,
        Err(err) => return (Response::err(id, err), DispatchSideEffect::None),
    };
    let (entry, api) = {
        let mut guard = match state.lock() {
            Ok(g) => g,
            Err(_) => {
                return (
                    Response::err(
                        id,
                        RpcError::new(RpcErrorCode::EInternal, "守护状态锁已中毒"),
                    ),
                    DispatchSideEffect::None,
                );
            }
        };
        let st = &mut *guard;
        if let Err(reason) = authorize_peer(peer, &st.config.ipc, &st.pkg_cache, &mut st.cert_cache)
        {
            return (
                Response::err(id, RpcError::new(RpcErrorCode::EUnauthorized, reason)),
                DispatchSideEffect::None,
            );
        }
        let _ = st.ensure_permanent_rules_in_config();
        let store = st.dynamic_rule_store();
        let req = DynamicApplyRequest {
            match_type: proto_to_match_type(p.match_type),
            target: p.target,
            action: proto_to_action(p.action),
            source_label: p.source_label,
            prev_action: p.prev_action,
            prev_rule: p.prev_rule,
        };
        let entry = match store.apply(req) {
            Ok(e) => e,
            Err(helm_config::DynamicRuleError::InvalidTarget(msg)) => {
                return (
                    Response::err(id, RpcError::new(RpcErrorCode::EInvalidParam, msg)),
                    DispatchSideEffect::None,
                );
            }
            Err(e) => {
                return (
                    Response::err(id, RpcError::new(RpcErrorCode::EInternal, e.to_string())),
                    DispatchSideEffect::None,
                );
            }
        };
        let api = st.core.api_client().with_timeout(Duration::from_secs(3));
        (entry, api)
    };

    let targets = [(entry.match_type, entry.target.clone())];
    let (reloaded, closed_conns) = reload_dynamic_rules_and_close_conns_unlocked(
        &api,
        || {
            state
                .lock()
                .ok()
                .and_then(|st| st.core.prepare_effective_config().ok())
        },
        &targets,
        p.close_matching_conns,
        false,
    );

    if let Ok(mut st) = state.lock() {
        st.record_log(
            LogChannel::Helmd,
            "INFO",
            format!(
                "动态规则已生效：{} ({:?}, reloaded={}, closed_conns={})",
                entry.rule_line, entry.new_action, reloaded, closed_conns
            ),
        );
    }

    (
        ok_json(
            id,
            DynamicRuleApplyResult {
                record: audit_to_proto(entry),
                reloaded,
                closed_conns,
            },
        ),
        DispatchSideEffect::None,
    )
}

fn handle_rules_dynamic_undo_unlocked(
    state: &Arc<Mutex<DaemonState>>,
    peer: &PeerIdentity,
    id: u64,
    params: Option<Value>,
) -> (Response, DispatchSideEffect) {
    let p: DynamicRuleUndoParams = match parse_params(params) {
        Ok(p) => p,
        Err(err) => return (Response::err(id, err), DispatchSideEffect::None),
    };
    let (undone, api) = {
        let mut guard = match state.lock() {
            Ok(g) => g,
            Err(_) => {
                return (
                    Response::err(
                        id,
                        RpcError::new(RpcErrorCode::EInternal, "守护状态锁已中毒"),
                    ),
                    DispatchSideEffect::None,
                );
            }
        };
        let st = &mut *guard;
        if let Err(reason) = authorize_peer(peer, &st.config.ipc, &st.pkg_cache, &mut st.cert_cache)
        {
            return (
                Response::err(id, RpcError::new(RpcErrorCode::EUnauthorized, reason)),
                DispatchSideEffect::None,
            );
        }
        let store = st.dynamic_rule_store();
        let undone = match store.undo(&p.record_id) {
            Ok(u) => u.undone,
            Err(helm_config::DynamicRuleError::NotFound(msg)) => {
                return (
                    Response::err(id, RpcError::new(RpcErrorCode::EInvalidParam, msg)),
                    DispatchSideEffect::None,
                );
            }
            Err(e) => {
                return (
                    Response::err(id, RpcError::new(RpcErrorCode::EInternal, e.to_string())),
                    DispatchSideEffect::None,
                );
            }
        };
        let api = st.core.api_client().with_timeout(Duration::from_secs(3));
        (undone, api)
    };

    let targets = [(undone.match_type, undone.target.clone())];
    let (reloaded, closed_conns) = reload_dynamic_rules_and_close_conns_unlocked(
        &api,
        || {
            state
                .lock()
                .ok()
                .and_then(|st| st.core.prepare_effective_config().ok())
        },
        &targets,
        p.close_matching_conns,
        false,
    );

    if let Ok(mut st) = state.lock() {
        st.record_log(
            LogChannel::Helmd,
            "INFO",
            format!(
                "动态规则已撤销：{} (reloaded={}, closed_conns={})",
                undone.rule_line, reloaded, closed_conns
            ),
        );
    }

    (
        ok_json(
            id,
            DynamicRuleUndoResult {
                undone_id: undone.id,
                reloaded,
                closed_conns,
            },
        ),
        DispatchSideEffect::None,
    )
}

fn handle_rules_dynamic_reset_unlocked(
    state: &Arc<Mutex<DaemonState>>,
    peer: &PeerIdentity,
    id: u64,
    params: Option<Value>,
) -> (Response, DispatchSideEffect) {
    let p: DynamicRuleResetParams = match params {
        Some(v) => match serde_json::from_value(v) {
            Ok(parsed) => parsed,
            Err(e) => {
                return (
                    Response::err(
                        id,
                        RpcError::new(RpcErrorCode::EInvalidParam, format!("参数解析失败：{e}")),
                    ),
                    DispatchSideEffect::None,
                );
            }
        },
        None => DynamicRuleResetParams::default(),
    };

    let (outcome, api) = {
        let mut guard = match state.lock() {
            Ok(g) => g,
            Err(_) => {
                return (
                    Response::err(
                        id,
                        RpcError::new(RpcErrorCode::EInternal, "守护状态锁已中毒"),
                    ),
                    DispatchSideEffect::None,
                );
            }
        };
        let st = &mut *guard;
        if let Err(reason) = authorize_peer(peer, &st.config.ipc, &st.pkg_cache, &mut st.cert_cache)
        {
            return (
                Response::err(id, RpcError::new(RpcErrorCode::EUnauthorized, reason)),
                DispatchSideEffect::None,
            );
        }
        let store = st.dynamic_rule_store();
        let outcome = match store.reset() {
            Ok(o) => o,
            Err(e) => {
                return (
                    Response::err(id, RpcError::new(RpcErrorCode::EInternal, e.to_string())),
                    DispatchSideEffect::None,
                );
            }
        };
        let api = st.core.api_client().with_timeout(Duration::from_secs(3));
        (outcome, api)
    };

    let targets: Vec<(DynamicMatchType, String)> = outcome
        .cleared_entries
        .into_iter()
        .map(|e| (e.match_type, e.target))
        .collect();
    let (reloaded, closed_conns) = reload_dynamic_rules_and_close_conns_unlocked(
        &api,
        || {
            state
                .lock()
                .ok()
                .and_then(|st| st.core.prepare_effective_config().ok())
        },
        &targets,
        p.close_matching_conns,
        false,
    );

    if let Ok(mut st) = state.lock() {
        st.record_log(
            LogChannel::Helmd,
            "INFO",
            format!(
                "动态规则已一键恢复（清除 {} 条, reloaded={}, closed_conns={}）",
                outcome.cleared_count, reloaded, closed_conns
            ),
        );
    }

    (
        ok_json(
            id,
            DynamicRuleResetResult {
                cleared_count: outcome.cleared_count,
                reloaded,
                closed_conns,
            },
        ),
        DispatchSideEffect::None,
    )
}

fn handle_rules_dynamic_promote_unlocked(
    state: &Arc<Mutex<DaemonState>>,
    peer: &PeerIdentity,
    id: u64,
    params: Option<Value>,
) -> (Response, DispatchSideEffect) {
    let p: DynamicRulePromoteParams = match parse_params(params) {
        Ok(p) => p,
        Err(err) => return (Response::err(id, err), DispatchSideEffect::None),
    };

    let (outcome, api) = {
        let mut guard = match state.lock() {
            Ok(g) => g,
            Err(_) => {
                return (
                    Response::err(
                        id,
                        RpcError::new(RpcErrorCode::EInternal, "守护状态锁已中毒"),
                    ),
                    DispatchSideEffect::None,
                );
            }
        };
        let st = &mut *guard;
        if let Err(reason) = authorize_peer(peer, &st.config.ipc, &st.pkg_cache, &mut st.cert_cache)
        {
            return (
                Response::err(id, RpcError::new(RpcErrorCode::EUnauthorized, reason)),
                DispatchSideEffect::None,
            );
        }
        if let Err(err) = st.ensure_permanent_rules_in_config() {
            return (
                Response::err(id, RpcError::new(RpcErrorCode::EInternal, err)),
                DispatchSideEffect::None,
            );
        }
        let store = st.dynamic_rule_store();
        let outcome = match store.promote_to_permanent(&p.record_id) {
            Ok(o) => o,
            Err(helm_config::DynamicRuleError::NotFound(msg)) => {
                return (
                    Response::err(id, RpcError::new(RpcErrorCode::EInvalidParam, msg)),
                    DispatchSideEffect::None,
                );
            }
            Err(e) => {
                return (
                    Response::err(id, RpcError::new(RpcErrorCode::EInternal, e.to_string())),
                    DispatchSideEffect::None,
                );
            }
        };
        let api = st.core.api_client().with_timeout(Duration::from_secs(3));
        (outcome, api)
    };

    let targets = [(outcome.record.match_type, outcome.record.target.clone())];
    let (reloaded, closed_conns) = reload_dynamic_rules_and_close_conns_unlocked(
        &api,
        || {
            state
                .lock()
                .ok()
                .and_then(|st| st.core.prepare_effective_config().ok())
        },
        &targets,
        p.close_matching_conns,
        true,
    );

    if let Ok(mut st) = state.lock() {
        st.record_log(
            LogChannel::Helmd,
            "INFO",
            format!(
                "临时变更已永久保存：{} -> {} (reloaded={}, closed_conns={})",
                outcome.record.rule_line, outcome.target_file, reloaded, closed_conns
            ),
        );
    }

    (
        ok_json(
            id,
            DynamicRulePromoteResult {
                promoted_id: outcome.record.id,
                rule_line: outcome.record.rule_line,
                action: action_to_proto(outcome.record.new_action),
                target_file: outcome.target_file,
                reloaded,
                closed_conns,
            },
        ),
        DispatchSideEffect::None,
    )
}

/// 刷新 Mihomo 动态/永久规则集（优先局部 `PUT /providers/rules/...`，失败降级轻量重载配置）并精准断开匹配旧连接。
fn reload_dynamic_rules_and_close_conns(
    state: &DaemonState,
    targets: &[(DynamicMatchType, String)],
    close_matching_conns: bool,
    include_permanent: bool,
) -> (bool, u32) {
    let api = state.core.api_client().with_timeout(Duration::from_secs(3));
    reload_dynamic_rules_and_close_conns_unlocked(
        &api,
        || state.core.prepare_effective_config().ok(),
        targets,
        close_matching_conns,
        include_permanent,
    )
}

fn reload_dynamic_rules_and_close_conns_unlocked(
    api: &MihomoApiClient,
    fallback_effective_cfg: impl FnOnce() -> Option<PathBuf>,
    targets: &[(DynamicMatchType, String)],
    close_matching_conns: bool,
    include_permanent: bool,
) -> (bool, u32) {
    if api.get_version().is_err() {
        return (false, 0);
    }

    let direct_ok = api.reload_rule_provider(DYNAMIC_DIRECT_PROVIDER).is_ok();
    let proxy_ok = api.reload_rule_provider(DYNAMIC_PROXY_PROVIDER).is_ok();
    let perm_ok = if include_permanent {
        api.reload_rule_provider(PERMANENT_DIRECT_PROVIDER).is_ok()
            && api.reload_rule_provider(PERMANENT_PROXY_PROVIDER).is_ok()
    } else {
        true
    };
    let reloaded = if direct_ok && proxy_ok && perm_ok {
        true
    } else {
        fallback_effective_cfg()
            .is_some_and(|p| api.reload_config(&p.to_string_lossy(), true).is_ok())
    };

    let mut closed_conns = 0u32;
    if close_matching_conns && !targets.is_empty() {
        if let Ok(val) = api.get_connections() {
            if let Some(arr) = val.get("connections").and_then(Value::as_array) {
                for conn in arr {
                    let Some(conn_id) = conn.get("id").and_then(Value::as_str) else {
                        continue;
                    };
                    let meta = conn.get("metadata");
                    let host = meta
                        .and_then(|m| m.get("host"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let dest_ip = meta
                        .and_then(|m| m.get("destinationIP"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let process_path = meta
                        .and_then(|m| m.get("processPath"))
                        .and_then(Value::as_str)
                        .filter(|s| !s.is_empty())
                        .or_else(|| meta.and_then(|m| m.get("process")).and_then(Value::as_str))
                        .unwrap_or("");

                    let matched = targets
                        .iter()
                        .any(|(mt, tgt)| matches_connection(*mt, tgt, host, dest_ip, process_path));
                    if matched && api.close_connection(conn_id).is_ok() {
                        closed_conns = closed_conns.saturating_add(1);
                    }
                }
            }
        }
    }

    (reloaded, closed_conns)
}

fn proto_to_match_type(mt: DynamicRuleMatchType) -> DynamicMatchType {
    match mt {
        DynamicRuleMatchType::Domain => DynamicMatchType::Domain,
        DynamicRuleMatchType::DomainSuffix => DynamicMatchType::DomainSuffix,
        DynamicRuleMatchType::IpCidr => DynamicMatchType::IpCidr,
        DynamicRuleMatchType::ProcessName => DynamicMatchType::ProcessName,
    }
}

fn match_type_to_proto(mt: DynamicMatchType) -> DynamicRuleMatchType {
    match mt {
        DynamicMatchType::Domain => DynamicRuleMatchType::Domain,
        DynamicMatchType::DomainSuffix => DynamicRuleMatchType::DomainSuffix,
        DynamicMatchType::IpCidr => DynamicRuleMatchType::IpCidr,
        DynamicMatchType::ProcessName => DynamicRuleMatchType::ProcessName,
    }
}

fn proto_to_action(a: DynamicRuleAction) -> DynamicAction {
    match a {
        DynamicRuleAction::Direct => DynamicAction::Direct,
        DynamicRuleAction::Proxy => DynamicAction::Proxy,
    }
}

fn action_to_proto(a: DynamicAction) -> DynamicRuleAction {
    match a {
        DynamicAction::Direct => DynamicRuleAction::Direct,
        DynamicAction::Proxy => DynamicRuleAction::Proxy,
    }
}

fn audit_to_proto(entry: DynamicAuditEntry) -> DynamicRuleRecord {
    DynamicRuleRecord {
        id: entry.id,
        ts_ms: entry.ts_ms,
        active: entry.active,
        source_label: entry.source_label,
        match_type: match_type_to_proto(entry.match_type),
        target: entry.target,
        prev_action: entry.prev_action,
        new_action: action_to_proto(entry.new_action),
        prev_rule: entry.prev_rule,
        rule_line: entry.rule_line,
    }
}

fn handle_mihomo_proxy_http(
    state: &DaemonState,
    id: u64,
    params: Option<Value>,
) -> (Response, DispatchSideEffect) {
    let p: MihomoProxyHttpParams = match parse_params(params) {
        Ok(p) => p,
        Err(err) => return (Response::err(id, err), DispatchSideEffect::None),
    };
    match state.core.api_client().proxy_http(&p) {
        Ok(res) => (ok_json(id, res), DispatchSideEffect::None),
        Err(e) => (
            Response::err(
                id,
                RpcError::new(RpcErrorCode::ECoreUnavailable, e.to_string()),
            ),
            DispatchSideEffect::None,
        ),
    }
}

fn handle_mihomo_proxy_ws(
    state: &mut DaemonState,
    id: u64,
    params: Option<Value>,
) -> (Response, DispatchSideEffect) {
    let p: MihomoProxyWsParams = match parse_params(params) {
        Ok(p) => p,
        Err(err) => return (Response::err(id, err), DispatchSideEffect::None),
    };
    let client = state.core.api_client().with_timeout(Duration::from_secs(3));
    match client.connect_ws(&p.path) {
        Ok(ws) => {
            let stream_id = state.alloc_ws_stream_id();
            (
                Response::ok(
                    id,
                    json!({
                        "stream_id": stream_id,
                        "path": p.path,
                    }),
                ),
                DispatchSideEffect::SpawnMihomoWs {
                    stream_id,
                    path: p.path,
                    interval_ms: p.interval_ms,
                    ws,
                },
            )
        }
        Err(e) => {
            let code = match e {
                helm_proc::ApiError::InvalidRequest(_) => RpcErrorCode::EInvalidParam,
                _ => RpcErrorCode::ECoreUnavailable,
            };
            (
                Response::err(id, RpcError::new(code, e.to_string())),
                DispatchSideEffect::None,
            )
        }
    }
}

fn handle_mihomo_proxy_ws_stop(id: u64, params: Option<Value>) -> (Response, DispatchSideEffect) {
    let p: MihomoProxyWsStopParams = match parse_params(params) {
        Ok(p) => p,
        Err(err) => return (Response::err(id, err), DispatchSideEffect::None),
    };
    (
        Response::ok(id, json!({ "stopped": true, "stream_id": p.stream_id })),
        DispatchSideEffect::StopMihomoWs {
            stream_id: p.stream_id,
        },
    )
}

fn parse_params<T: DeserializeOwned>(params: Option<Value>) -> Result<T, RpcError> {
    let val = params.ok_or_else(|| RpcError::new(RpcErrorCode::EInvalidParam, "缺少 params"))?;
    serde_json::from_value(val)
        .map_err(|e| RpcError::new(RpcErrorCode::EInvalidParam, format!("参数解析失败：{e}")))
}

fn ok_json<T: serde::Serialize>(id: u64, value: T) -> Response {
    match serde_json::to_value(value) {
        Ok(v) => Response::ok(id, v),
        Err(e) => Response::err(id, RpcError::new(RpcErrorCode::EInternal, e.to_string())),
    }
}

struct SwitchSlotGuard {
    state: Arc<Mutex<DaemonState>>,
    finalized: bool,
}

impl SwitchSlotGuard {
    fn new(state: Arc<Mutex<DaemonState>>) -> Self {
        Self {
            state,
            finalized: false,
        }
    }

    fn mark_finalized(&mut self) {
        self.finalized = true;
    }
}

impl Drop for SwitchSlotGuard {
    fn drop(&mut self) {
        if let Ok(mut st) = self.state.lock() {
            st.switch_in_progress = false;
            if !self.finalized && st.core_switch_state == "switching" {
                st.core_switch_state = "idle".to_string();
            }
        }
    }
}

fn build_core_engines_result(
    cfg: &HelmdConfig,
    switch_state: &str,
    active_version: Option<&str>,
) -> CoreEnginesResult {
    let mut engines = Vec::with_capacity(2);
    for engine in [CoreEngine::Mihomo, CoreEngine::Meow] {
        let bin_path = core_bin_path(cfg, engine);
        let available = is_executable_file(&bin_path);
        let active = cfg.core.engine == engine;
        let (size_bytes, sha256) = if bin_path.is_file() {
            match fs::read(&bin_path) {
                Ok(bytes) => (Some(bytes.len() as u64), Some(sha256_hex(&bytes))),
                Err(_) => (None, None),
            }
        } else {
            (None, None)
        };
        engines.push(CoreEngineInfo {
            engine: engine.as_str().to_string(),
            bin_path: bin_path.to_string_lossy().into_owned(),
            available,
            active,
            sha256,
            size_bytes,
            version: if active {
                active_version.map(str::to_string)
            } else {
                None
            },
        });
    }
    CoreEnginesResult {
        active_engine: cfg.core.engine.as_str().to_string(),
        switch_state: switch_state.to_string(),
        engines,
    }
}

fn handle_core_engines_unlocked(
    state: &Arc<Mutex<DaemonState>>,
    peer: &PeerIdentity,
    id: u64,
) -> (Response, DispatchSideEffect) {
    let (cfg, switch_state, core_version) = {
        let mut guard = match state.lock() {
            Ok(g) => g,
            Err(_) => {
                return (
                    Response::err(
                        id,
                        RpcError::new(RpcErrorCode::EInternal, "守护状态锁已中毒"),
                    ),
                    DispatchSideEffect::None,
                );
            }
        };
        let st = &mut *guard;
        if let Err(reason) = authorize_peer(peer, &st.config.ipc, &st.pkg_cache, &mut st.cert_cache)
        {
            return (
                Response::err(id, RpcError::new(RpcErrorCode::EUnauthorized, reason)),
                DispatchSideEffect::None,
            );
        }
        (
            st.config.clone(),
            st.core_switch_state.clone(),
            st.core_version.clone(),
        )
    };

    // 锁外计算二进制体积与 SHA-256，避免阻塞 status.get
    let result = build_core_engines_result(&cfg, &switch_state, core_version.as_deref());
    (ok_json(id, result), DispatchSideEffect::None)
}

fn probe_core_health(api: &MihomoApiClient, deadline: Instant) -> Result<String, String> {
    // 阶段 A：等待控制面 /version 返回有效版本号
    let version = {
        let mut last_err = "等待核心控制面就绪超时".to_string();
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(last_err);
            }
            let remaining = deadline.saturating_duration_since(now);
            let req_timeout = remaining
                .min(Duration::from_millis(1000))
                .max(Duration::from_millis(100));
            let client = api.clone().with_timeout(req_timeout);
            match client.get_version() {
                Ok(ver_json) => {
                    if let Some(ver) = ver_json
                        .get("version")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string)
                    {
                        break ver;
                    }
                    last_err = "GET /version 缺少有效 version 字段".to_string();
                }
                Err(e) => {
                    last_err = format!("GET /version 探针失败：{e}");
                }
            }
            if Instant::now() >= deadline {
                return Err(last_err);
            }
            thread::sleep(Duration::from_millis(100));
        }
    };

    // 阶段 B：等待策略组列表 /proxies 加载非空
    {
        let mut last_err = "等待 /proxies 就绪超时".to_string();
        loop {
            let now = Instant::now();
            if now >= deadline {
                return Err(last_err);
            }
            let remaining = deadline.saturating_duration_since(now);
            let req_timeout = remaining
                .min(Duration::from_millis(1500))
                .max(Duration::from_millis(100));
            let client = api.clone().with_timeout(req_timeout);
            match client.get_proxies() {
                Ok(proxies_json) => {
                    let non_empty = proxies_json
                        .get("proxies")
                        .and_then(Value::as_object)
                        .is_some_and(|m| !m.is_empty());
                    if non_empty {
                        break;
                    }
                    last_err = "GET /proxies 返回空策略组列表".to_string();
                }
                Err(e) => {
                    last_err = format!("GET /proxies 探针失败：{e}");
                }
            }
            if Instant::now() >= deadline {
                return Err(last_err);
            }
            thread::sleep(Duration::from_millis(100));
        }
    }

    // 阶段 C：内置 DNS 探针（优先国内直连友好域名，失败再兜底境外域名；单次超时放宽至 4s，避免 1.5s 提前断连取消 mihomo 解析）
    const DNS_PROBE_DOMAINS: [&str; 2] = ["www.baidu.com", "www.gstatic.com"];
    let mut last_err = "等待内置 DNS 探针就绪超时".to_string();
    loop {
        if Instant::now() >= deadline {
            return Err(last_err);
        }
        for domain in DNS_PROBE_DOMAINS {
            let now = Instant::now();
            if now >= deadline {
                return Err(last_err);
            }
            let remaining = deadline.saturating_duration_since(now);
            let req_timeout = remaining
                .min(Duration::from_millis(4000))
                .max(Duration::from_millis(100));
            let client = api.clone().with_timeout(req_timeout);
            match client.dns_query(domain, "A") {
                Ok(_) => return Ok(version),
                Err(e) => {
                    last_err = format!("内置 DNS 探针失败：{e}");
                }
            }
        }
        if Instant::now() >= deadline {
            return Err(last_err);
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn handle_core_switch_unlocked(
    state: &Arc<Mutex<DaemonState>>,
    peer: &PeerIdentity,
    id: u64,
    params: Option<Value>,
) -> (Response, DispatchSideEffect) {
    let t0 = Instant::now();
    let p: CoreSwitchParams = match parse_params(params) {
        Ok(p) => p,
        Err(err) => return (Response::err(id, err), DispatchSideEffect::None),
    };
    let Some(target_engine) = CoreEngine::parse_str(&p.target_engine) else {
        return (
            Response::err(
                id,
                RpcError::new(
                    RpcErrorCode::EInvalidParam,
                    format!(
                        "不支持的目标核心引擎 `{}`（仅支持 `mihomo` / `meow`）",
                        p.target_engine
                    ),
                ),
            ),
            DispatchSideEffect::None,
        );
    };
    let verify_timeout =
        Duration::from_millis(p.verify_timeout_ms.unwrap_or(10_000).clamp(500, 30_000));
    let auto_rollback = p.auto_rollback.unwrap_or(true);

    // 阶段 0：鉴权与占用切换槽
    let (prev_engine, cfg_snapshot, clash_yaml, old_api) = {
        let mut guard = match state.lock() {
            Ok(g) => g,
            Err(_) => {
                return (
                    Response::err(
                        id,
                        RpcError::new(RpcErrorCode::EInternal, "守护状态锁已中毒"),
                    ),
                    DispatchSideEffect::None,
                );
            }
        };
        let st = &mut *guard;
        if let Err(reason) = authorize_peer(peer, &st.config.ipc, &st.pkg_cache, &mut st.cert_cache)
        {
            return (
                Response::err(id, RpcError::new(RpcErrorCode::EUnauthorized, reason)),
                DispatchSideEffect::None,
            );
        }
        if st.switch_in_progress {
            return (
                Response::err(
                    id,
                    RpcError::new(RpcErrorCode::ELockBusy, "双核切换正在进行中，请稍后重试"),
                ),
                DispatchSideEffect::None,
            );
        }

        let prev = st.config.core.engine;
        let status = st.core.status();
        if target_engine == prev && status.state == CoreState::Running {
            if let Some(pid) = status.pid {
                return (
                    ok_json(
                        id,
                        CoreSwitchResult {
                            active_engine: prev.as_str().to_string(),
                            previous_engine: prev.as_str().to_string(),
                            core_pid: pid,
                            elapsed_ms: t0.elapsed().as_millis() as u64,
                            rolled_back: false,
                            reason: None,
                        },
                    ),
                    DispatchSideEffect::None,
                );
            }
        }

        st.switch_in_progress = true;
        st.core_switch_state = "switching".to_string();
        (
            prev,
            st.config.clone(),
            st.target_path(ConfigTarget::Clash),
            st.core.api_client(),
        )
    };

    let mut switch_guard = SwitchSlotGuard::new(Arc::clone(state));
    let fallback_tun_to_tproxy =
        target_engine == CoreEngine::Meow && config_requires_tun(&cfg_snapshot);

    // 阶段 1：[PREFLIGHT_CHECK]（锁外离线预检，失败零断流）
    let target_bin = core_bin_path(&cfg_snapshot, target_engine);
    if !is_executable_file(&target_bin) {
        let msg = format!(
            "目标核心 `{}` 二进制不存在或不可执行：{}",
            target_engine.as_str(),
            target_bin.display()
        );
        if let Ok(mut st) = state.lock() {
            st.record_log(LogChannel::Mihomo, "WARN", msg.clone());
        }
        return (
            Response::err(
                id,
                RpcError::new(RpcErrorCode::EConfigValidationFailed, msg),
            ),
            DispatchSideEffect::None,
        );
    }

    let validator = MihomoValidator::from_config_for_engine(&cfg_snapshot, target_engine);
    let preflight_warnings =
        match validator.validate_with_timeout(&clash_yaml, Some(Duration::from_secs(5))) {
            Ok(w) => w,
            Err(reason) => {
                let msg = format!(
                    "目标核心 `{}` 离线预检失败（已保持原核心不断流）：{reason}",
                    target_engine.as_str()
                );
                if let Ok(mut st) = state.lock() {
                    st.record_log(LogChannel::Mihomo, "WARN", msg.clone());
                }
                return (
                    Response::err(
                        id,
                        RpcError::new(RpcErrorCode::EConfigValidationFailed, msg),
                    ),
                    DispatchSideEffect::None,
                );
            }
        };
    let strip_reject = preflight_warnings
        .iter()
        .any(|w| w == MEOW_REJECT_FALLBACK_WARNING);

    // 阶段 2：[DRAIN_AND_STOP_OLD]（先锁外优雅断开活跃连接，再停旧核；防火墙规则保持 Armed 不动）
    let _ = old_api
        .with_timeout(Duration::from_secs(1))
        .close_all_connections();
    let mut tun_disable_snap_id: Option<String> = None;
    let stage2_res: Result<(), String> = {
        let Ok(mut st) = state.lock() else {
            return (
                Response::err(
                    id,
                    RpcError::new(RpcErrorCode::EInternal, "守护状态锁已中毒"),
                ),
                DispatchSideEffect::None,
            );
        };
        let _ = st.core.stop();
        st.observation_window = None;

        // 从 mihomo 的 MIXED / TUN 切至 meow 时，先关闭 clash/config.yaml 的 tun.enable 并回落为 TPROXY
        if fallback_tun_to_tproxy {
            let tun_dev = st.config.core.tun_device.clone();
            match fs::read_to_string(&clash_yaml) {
                Ok(raw_yaml) => {
                    let (next_yaml, changed) = sync_tun_in_clash_yaml(&raw_yaml, false, &tun_dev);
                    let apply_res = if changed {
                        let tx = st.tx_manager_for(ConfigTarget::Clash);
                        let validator =
                            MihomoValidator::from_config_for_engine(&st.config, target_engine);
                        tx.apply(
                            &next_yaml,
                            &validator,
                            TxApplyOptions {
                                dry_run: false,
                                expected_sha256: None,
                                reason: Some("切换至 meow 核心时自动关闭 TUN".to_string()),
                            },
                        )
                        .map(|res| {
                            tun_disable_snap_id = res.backup_snapshot_id;
                        })
                        .map_err(|e| format!("切换至 meow 前关闭 clash/config.yaml TUN 失败：{e}"))
                    } else {
                        Ok(())
                    };
                    if let Err(err) = apply_res {
                        st.record_log(LogChannel::Firewall, "ERROR", err.clone());
                        Err(err)
                    } else {
                        st.config.proxy.method = ProxyMethod::Tproxy;
                        if st.config.proxy.mode == ProxyMode::Core {
                            st.config.proxy.mode = ProxyMode::Blacklist;
                        }
                        Ok(())
                    }
                }
                Err(e) => {
                    let err = format!(
                        "切换至 meow 前读取 `{}` 关闭 TUN 失败：{e}",
                        clash_yaml.display()
                    );
                    st.record_log(LogChannel::Firewall, "ERROR", err.clone());
                    Err(err)
                }
            }
        } else {
            Ok(())
        }
    };

    // 阶段 3：[SPAWN_NEW_AND_PROBE]
    let spawn_res: Result<(u32, MihomoApiClient), String> = match stage2_res {
        Ok(()) => {
            let Ok(mut st) = state.lock() else {
                return (
                    Response::err(
                        id,
                        RpcError::new(RpcErrorCode::EInternal, "守护状态锁已中毒"),
                    ),
                    DispatchSideEffect::None,
                );
            };
            let mut next_cfg = st.config.clone();
            next_cfg.core.engine = target_engine;
            st.core.update_config(next_cfg);
            match st.core.start_prevalidated(strip_reject) {
                Ok(pid) => Ok((pid, st.core.api_client())),
                Err(e) => Err(format!("拉起 {} 失败：{e}", target_engine.as_str())),
            }
        }
        Err(err) => Err(err),
    };

    let probe_outcome: Result<(u32, String), String> = match spawn_res {
        Ok((pid, new_api)) => {
            let deadline = Instant::now() + verify_timeout;
            match probe_core_health(&new_api, deadline) {
                Ok(ver) => Ok((pid, ver)),
                Err(reason) => Err(reason),
            }
        }
        Err(reason) => Err(reason),
    };

    match probe_outcome {
        Ok((new_pid, version)) => {
            // 全部探针通过 -> [COMMITTED_OBSERVING (60s)]
            let (persist_err, fw_sync_err) = {
                let Ok(mut st) = state.lock() else {
                    return (
                        Response::err(
                            id,
                            RpcError::new(RpcErrorCode::EInternal, "守护状态锁已中毒"),
                        ),
                        DispatchSideEffect::None,
                    );
                };
                let persist = st.persist_core_engine(target_engine);
                st.config.core.engine = target_engine;
                st.core_version = Some(version.clone());
                st.desired_running = true;
                st.core_switch_state = "idle".to_string();
                st.supervisor.record_healthy();
                if target_engine != st.config.core.fallback_engine && auto_rollback {
                    st.observation_window = Some(SwitchObservation {
                        active_engine: target_engine,
                        fallback_engine: prev_engine,
                        started_at: Instant::now(),
                        duration: Duration::from_secs(60),
                        crash_count: 0,
                        probe_fail_count: 0,
                    });
                } else {
                    st.observation_window = None;
                }
                st.emit_core_state(CoreState::Running, Some(new_pid));
                if fallback_tun_to_tproxy {
                    st.record_log(
                        LogChannel::Firewall,
                        "INFO",
                        "切换至 meow 核心：已自动将代理方式从 MIXED/TUN 回落为 TPROXY",
                    );
                }
                let mut fw_sync_err: Option<String> = None;
                if (fallback_tun_to_tproxy || prev_engine != target_engine)
                    && st.firewall.phase() == FirewallPhase::Ready
                {
                    let ipv6_dns_port = helm_net::ipv6_dns_tproxy_port(&st.config);
                    match st.rebuild_firewall_preserving_gate_and_bypass() {
                        Ok(out) => {
                            for warn in &out.warnings {
                                st.record_log(LogChannel::Firewall, "WARN", warn.clone());
                            }
                            st.emit_firewall_phase();
                            st.record_log(
                                LogChannel::Firewall,
                                "INFO",
                                format!(
                                    "已按活跃核心 {} 同步重建防火墙规则（IPv6 DNS TPROXY -> {}）",
                                    target_engine.as_str(),
                                    ipv6_dns_port
                                ),
                            );
                        }
                        Err(e) => {
                            let msg = format!(
                                "切换至 {} 后重建防火墙规则失败：{e}",
                                target_engine.as_str()
                            );
                            st.emit_firewall_phase();
                            st.record_log(LogChannel::Firewall, "ERROR", msg.clone());
                            fw_sync_err = Some(msg);
                        }
                    }
                }
                st.record_log(
                    LogChannel::Mihomo,
                    "INFO",
                    format!(
                        "双核热切换成功：{} -> {}（PID={new_pid}, version={version}, elapsed={}ms）",
                        prev_engine.as_str(),
                        target_engine.as_str(),
                        t0.elapsed().as_millis()
                    ),
                );
                (persist.err(), fw_sync_err)
            };
            if let Some(warn) = persist_err {
                if let Ok(mut st) = state.lock() {
                    st.record_log(
                        LogChannel::Helmd,
                        "WARN",
                        format!("核心已切换，但持久化 helmd.toml 失败：{warn}"),
                    );
                }
            }
            switch_guard.mark_finalized();
            (
                ok_json(
                    id,
                    CoreSwitchResult {
                        active_engine: target_engine.as_str().to_string(),
                        previous_engine: prev_engine.as_str().to_string(),
                        core_pid: new_pid,
                        elapsed_ms: t0.elapsed().as_millis() as u64,
                        rolled_back: false,
                        reason: fw_sync_err,
                    },
                ),
                DispatchSideEffect::None,
            )
        }
        Err(fail_reason) => {
            if !auto_rollback {
                if let Ok(mut st) = state.lock() {
                    let _ = st.core.stop();
                    if fallback_tun_to_tproxy {
                        st.config.proxy.method = cfg_snapshot.proxy.method;
                        st.config.proxy.mode = cfg_snapshot.proxy.mode;
                        if let Some(ref snap_id) = tun_disable_snap_id {
                            let tx = st.tx_manager_for(ConfigTarget::Clash);
                            let _ = tx.rollback(Some(snap_id));
                        }
                    }
                    st.config.core.engine = prev_engine;
                    let restored = st.config.clone();
                    st.core.update_config(restored);
                    st.observation_window = None;
                    st.core_version = None;
                    st.desired_running = false;
                    st.core_switch_state = "idle".to_string();
                    st.emit_core_state(CoreState::Stopped, None);
                    if st.firewall.gate_state() == GateState::Armed {
                        if st.firewall.disarm().is_err() {
                            let cfg = st.config.clone();
                            st.firewall.rollback(&cfg);
                        }
                        st.emit_firewall_phase();
                    }
                }
                switch_guard.mark_finalized();
                return (
                    Response::err(
                        id,
                        RpcError::new(
                            RpcErrorCode::ECoreUnavailable,
                            format!(
                                "切换至 {} 失败（未开启自动回滚）：{fail_reason}",
                                target_engine.as_str()
                            ),
                        ),
                    ),
                    DispatchSideEffect::None,
                );
            }

            // [AUTO_ROLLBACK]：立即终止失败新核并原地恢复旧核
            let rollback_res: Result<u32, String> = {
                let Ok(mut st) = state.lock() else {
                    return (
                        Response::err(
                            id,
                            RpcError::new(RpcErrorCode::EInternal, "守护状态锁已中毒"),
                        ),
                        DispatchSideEffect::None,
                    );
                };
                let _ = st.core.stop();
                if fallback_tun_to_tproxy {
                    st.config.proxy.method = cfg_snapshot.proxy.method;
                    st.config.proxy.mode = cfg_snapshot.proxy.mode;
                    if let Some(ref snap_id) = tun_disable_snap_id {
                        let tx = st.tx_manager_for(ConfigTarget::Clash);
                        let _ = tx.rollback(Some(snap_id));
                    }
                }
                st.config.core.engine = prev_engine;
                let restored_cfg = st.config.clone();
                st.core.update_config(restored_cfg);
                st.observation_window = None;
                st.core_version = None;
                st.core_switch_state = "rolled_back".to_string();
                st.record_log(
                    LogChannel::Mihomo,
                    "ERROR",
                    format!(
                        "切换至 {} 失败（{fail_reason}），正在自动回滚至 {}",
                        target_engine.as_str(),
                        prev_engine.as_str()
                    ),
                );
                match st.core.start() {
                    Ok(rb_pid) => {
                        st.desired_running = true;
                        st.supervisor.record_healthy();
                        st.emit_core_state(CoreState::Running, Some(rb_pid));
                        st.emit_core_rolled_back(target_engine, prev_engine, fail_reason.clone());
                        Ok(rb_pid)
                    }
                    Err(rb_err) => {
                        st.desired_running = false;
                        st.emit_core_state(CoreState::Degraded, None);
                        if st.firewall.disarm().is_err() {
                            let cfg = st.config.clone();
                            st.firewall.rollback(&cfg);
                        }
                        st.emit_firewall_phase();
                        st.emit_core_rolled_back(
                            target_engine,
                            prev_engine,
                            format!("{fail_reason}；回滚拉起失败：{rb_err}"),
                        );
                        Err(format!(
                            "切换失败（{fail_reason}），且回滚拉起 {} 失败（已 disarm 放行直连）：{rb_err}",
                            prev_engine.as_str()
                        ))
                    }
                }
            };

            switch_guard.mark_finalized();
            match rollback_res {
                Ok(rollback_pid) => (
                    ok_json(
                        id,
                        CoreSwitchResult {
                            active_engine: prev_engine.as_str().to_string(),
                            previous_engine: prev_engine.as_str().to_string(),
                            core_pid: rollback_pid,
                            elapsed_ms: t0.elapsed().as_millis() as u64,
                            rolled_back: true,
                            reason: Some(fail_reason),
                        },
                    ),
                    DispatchSideEffect::None,
                ),
                Err(fatal) => (
                    Response::err(id, RpcError::new(RpcErrorCode::ECoreUnavailable, fatal)),
                    DispatchSideEffect::None,
                ),
            }
        }
    }
}

fn matches_subscription(ev: &Event, sub: &SubscribeEventsParams) -> bool {
    let topic_ok = sub.topics.is_empty() || sub.topics.iter().any(|t| t == &ev.event);
    if !topic_ok {
        return false;
    }
    if let DaemonEventPayload::LogLine { channel, .. } = &ev.payload {
        if !sub.log_channels.is_empty() && !sub.log_channels.contains(channel) {
            return false;
        }
    }
    true
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 便捷客户端函数：向指定路径的 UDS 发送单条 RPC 请求并读取响应。
pub fn call_uds_rpc(sock_path: &Path, req: &Request) -> Result<Response, String> {
    use std::os::unix::net::UnixStream;
    let mut stream = UnixStream::connect(sock_path)
        .map_err(|e| format!("连接守护进程 `{}` 失败：{e}", sock_path.display()))?;
    write_frame(&mut stream, req).map_err(|e| format!("发送 RPC 帧失败：{e}"))?;
    let resp: Response = read_frame(&mut stream)
        .map_err(|e| format!("读取 RPC 响应失败：{e}"))?
        .ok_or_else(|| "守护进程关闭了连接".to_string())?;
    Ok(resp)
}

#[cfg(test)]
mod tests {
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::thread;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn uds_rpc_end_to_end_hello_status_and_config_tx() {
        let dir = tempdir().expect("创建临时目录应成功");
        let sock_path = dir.path().join("helmd.sock");
        let cfg_path = dir.path().join("helmd.toml");

        let mut cfg = HelmdConfig::default();
        cfg.paths.box_path = dir.path().to_string_lossy().into_owned();
        cfg.paths.run_path = dir.path().join("run").to_string_lossy().into_owned();
        cfg.ipc.socket_path = sock_path.to_string_lossy().into_owned();
        fs::write(&cfg_path, cfg.to_toml_string().unwrap()).unwrap();

        let state = Arc::new(Mutex::new(DaemonState::new(cfg, cfg_path)));
        let listener = UnixListener::bind(&sock_path).expect("绑定 UDS 应成功");
        let state_srv = Arc::clone(&state);

        let srv = thread::spawn(move || {
            let (stream, _) = listener.accept().expect("accept 应成功");
            let reader = stream.try_clone().unwrap();
            serve_stream(reader, stream, PeerIdentity::local_root(), state_srv);
        });

        let mut client = UnixStream::connect(&sock_path).expect("连接 UDS 应成功");
        let hello = Request::new(
            1,
            "hello",
            Some(json!({ "client_name": "test", "client_ver": "2.0.0" })),
        );
        write_frame(&mut client, &hello).unwrap();
        let resp1: Response = read_frame(&mut client).unwrap().unwrap();
        assert!(resp1.error.is_none());
        assert_eq!(resp1.result.unwrap()["proto_ver"], PROTO_VERSION);

        let status_req = Request::new(2, "status.get", None);
        write_frame(&mut client, &status_req).unwrap();
        let resp2: Response = read_frame(&mut client).unwrap().unwrap();
        assert!(resp2.error.is_none());
        assert_eq!(resp2.result.unwrap()["proxy_method"], "TPROXY");

        // 事务化提交 block.list 再读回验证
        let set_block = Request::new(
            3,
            "apps.set_block_list",
            Some(json!({ "packages": ["com.mobiletools.systemhelper", "com.example.ad"] })),
        );
        write_frame(&mut client, &set_block).unwrap();
        let resp3: Response = read_frame(&mut client).unwrap().unwrap();
        assert_eq!(resp3.result.unwrap()["count"], 2);

        let get_block = Request::new(4, "config.get", Some(json!({ "target": "block_list" })));
        write_frame(&mut client, &get_block).unwrap();
        let resp4: Response = read_frame(&mut client).unwrap().unwrap();
        assert!(resp4.result.unwrap()["content"]
            .as_str()
            .unwrap()
            .contains("com.example.ad"));

        drop(client);
        srv.join().unwrap();
    }

    #[test]
    fn unauthorized_peer_is_rejected_by_dispatcher() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("helmd.toml");
        let cfg = HelmdConfig::default();
        let mut state = DaemonState::new(cfg, cfg_path);

        let rogue = PeerIdentity {
            pid: Some(999),
            uid: 10888,
            gid: 10888,
        };
        let (resp, _) = dispatch_request(&mut state, &rogue, Request::new(1, "status.get", None));
        assert_eq!(resp.error.unwrap().code, RpcErrorCode::EUnauthorized);
    }

    #[test]
    fn real_time_events_stream_and_logs_tail_work_end_to_end() {
        let dir = tempdir().unwrap();
        let sock_path = dir.path().join("helmd_ev.sock");
        let cfg_path = dir.path().join("helmd.toml");
        let run_dir = dir.path().join("run");
        fs::create_dir_all(&run_dir).unwrap();
        fs::write(run_dir.join("error_clash.log"), "err1\nerr2\nerr3\n").unwrap();

        let mut cfg = HelmdConfig::default();
        cfg.paths.box_path = dir.path().to_string_lossy().into_owned();
        cfg.paths.run_path = run_dir.to_string_lossy().into_owned();
        cfg.ipc.socket_path = sock_path.to_string_lossy().into_owned();
        fs::write(&cfg_path, cfg.to_toml_string().unwrap()).unwrap();

        let state = Arc::new(Mutex::new(DaemonState::new(cfg, cfg_path)));
        state
            .lock()
            .unwrap()
            .record_log(LogChannel::Helmd, "INFO", "boot-backlog");

        let listener = UnixListener::bind(&sock_path).unwrap();
        let state_srv = Arc::clone(&state);
        let srv = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let reader = stream.try_clone().unwrap();
            serve_stream(reader, stream, PeerIdentity::local_root(), state_srv);
        });

        let mut client = UnixStream::connect(&sock_path).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();

        // 1. logs.tail 读取 mihomo_error
        write_frame(
            &mut client,
            &Request::new(
                1,
                "logs.tail",
                Some(json!({ "channel": "mihomo_error", "max_lines": 2 })),
            ),
        )
        .unwrap();
        let resp: Response = read_frame(&mut client).unwrap().unwrap();
        let tail: LogsTailResult = serde_json::from_value(resp.result.unwrap()).unwrap();
        assert_eq!(tail.lines, vec!["err2", "err3"]);
        assert!(tail.truncated);

        // 2. events.subscribe 应先收 Response + backlog，随后实时收到新推送事件
        write_frame(
            &mut client,
            &Request::new(
                2,
                "events.subscribe",
                Some(json!({ "topics": ["log.line", "core.state"] })),
            ),
        )
        .unwrap();
        let msg_resp: ServerMessage = read_frame(&mut client).unwrap().unwrap();
        assert!(matches!(msg_resp, ServerMessage::Response(r) if r.id == 2));

        let msg_backlog: ServerMessage = read_frame(&mut client).unwrap().unwrap();
        assert!(matches!(
            msg_backlog,
            ServerMessage::Event(Event {
                payload: DaemonEventPayload::LogLine { ref line, .. },
                ..
            }) if line == "boot-backlog"
        ));

        // 后台实时触发新事件，客户端无需再次发请求即可立刻收到
        state
            .lock()
            .unwrap()
            .emit_core_state(CoreState::Running, Some(4321));
        let msg_live: ServerMessage = read_frame(&mut client).unwrap().unwrap();
        assert!(matches!(
            msg_live,
            ServerMessage::Event(Event {
                payload: DaemonEventPayload::CoreStateChanged {
                    state: CoreState::Running,
                    pid: Some(4321),
                },
                ..
            })
        ));

        drop(client);
        srv.join().unwrap();
    }

    #[test]
    fn apps_list_uids_enumerates_dual_space_999_and_config_audit_sub_work() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("helmd.toml");
        let clash_dir = dir.path().join("clash");
        let user_root = dir.path().join("users");
        fs::create_dir_all(&clash_dir).unwrap();
        fs::create_dir_all(user_root.join("0/com.tencent.mm")).unwrap();
        fs::create_dir_all(user_root.join("0/com.google.android.youtube")).unwrap();
        fs::create_dir_all(user_root.join("999/com.tencent.mm")).unwrap();

        let pkgs_file = dir.path().join("packages.list");
        fs::write(
            &pkgs_file,
            "com.tencent.mm 10200 0 /data/user/0/com.tencent.mm default none 0 1 1 @null\n\
             com.google.android.youtube 10201 0 /data/user/0/com.google.android.youtube default none 0 1 1 @null\n",
        )
        .unwrap();

        let sample_yaml = "\
redir-port: 7891
tproxy-port: 1536
external-controller: 127.0.0.1:9090
secret: \"token123\"
dns:
  listen: 0.0.0.0:1053
# 订阅地址相关
proxy-providers:
  sub1:
    url: \"https://old.example/sub\"
profile: # ↑
";
        fs::write(clash_dir.join("config.yaml"), sample_yaml).unwrap();

        let mut cfg = HelmdConfig::default();
        cfg.paths.box_path = dir.path().to_string_lossy().into_owned();
        cfg.paths.run_path = dir.path().join("run").to_string_lossy().into_owned();
        fs::write(&cfg_path, cfg.to_toml_string().unwrap()).unwrap();

        let mut state = DaemonState::new(cfg, cfg_path);
        state.packages_list_path = pkgs_file;
        state.user_data_root = user_root;

        // 1. apps.list_uids：主空间返回 2 个，双开 999 仅返回微信 1 个
        let (resp_uids, _) = dispatch_request(
            &mut state,
            &PeerIdentity::local_root(),
            Request::new(1, "apps.list_uids", None),
        );
        let entries: Vec<AppUidEntry> = serde_json::from_value(resp_uids.result.unwrap()).unwrap();
        assert_eq!(entries.len(), 3);
        assert!(entries.iter().any(|e| e.package_name == "com.tencent.mm"
            && e.user_id == 999
            && e.effective_uid == 99_910_200));
        assert!(!entries
            .iter()
            .any(|e| e.package_name == "com.google.android.youtube" && e.user_id == 999));

        // 2. config.audit 应全部通过
        let (resp_audit, _) = dispatch_request(
            &mut state,
            &PeerIdentity::local_root(),
            Request::new(2, "config.audit", None),
        );
        let audit: ConfigAuditResult = serde_json::from_value(resp_audit.result.unwrap()).unwrap();
        assert!(audit.ok, "审计应通过：{audit:?}");
        assert!(audit.port_mismatches.is_empty());

        // 3. config.sub_get 提取订阅块 + dry_run 校验乐观锁
        let (resp_sub, _) = dispatch_request(
            &mut state,
            &PeerIdentity::local_root(),
            Request::new(3, "config.sub_get", None),
        );
        let sub: ConfigSubGetResult = serde_json::from_value(resp_sub.result.unwrap()).unwrap();
        assert!(sub.found);
        assert!(sub
            .block
            .as_deref()
            .unwrap()
            .contains("https://old.example/sub"));

        // 乐观锁不匹配必须拦截
        let (resp_bad_lock, _) = dispatch_request(
            &mut state,
            &PeerIdentity::local_root(),
            Request::new(
                4,
                "config.sub_set",
                Some(json!({
                    "block": sub.block.unwrap().replace("old.example", "new.example"),
                    "expected_sha256": "deadbeef",
                    "dry_run": true
                })),
            ),
        );
        assert_eq!(
            resp_bad_lock.error.unwrap().code,
            RpcErrorCode::EConfigValidationFailed
        );
    }

    #[test]
    fn mihomo_proxy_ws_streams_frames_and_stops_cleanly() {
        let dir = tempdir().unwrap();
        let helmd_sock = dir.path().join("helmd_ws.sock");
        let mihomo_sock = dir.path().join("core.sock");
        let cfg_path = dir.path().join("helmd.toml");

        let mihomo_listener = UnixListener::bind(&mihomo_sock).unwrap();
        let mock_mihomo = thread::spawn(move || {
            let (mut s, _) = mihomo_listener.accept().unwrap();
            let mut req = [0u8; 1024];
            let _ = s.read(&mut req).unwrap();
            let mut out = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".to_vec();
            let payload = br#"{"up":42,"down":84}"#;
            out.push(0x81);
            out.push(payload.len() as u8);
            out.extend_from_slice(payload);
            out.extend_from_slice(&[0x88, 0x00]); // Close
            s.write_all(&out).unwrap();
        });

        let mut cfg = HelmdConfig::default();
        cfg.paths.box_path = dir.path().to_string_lossy().into_owned();
        cfg.paths.run_path = dir.path().join("run").to_string_lossy().into_owned();
        cfg.ipc.socket_path = helmd_sock.to_string_lossy().into_owned();
        cfg.ipc.core_controller_unix = mihomo_sock.to_string_lossy().into_owned();
        fs::write(&cfg_path, cfg.to_toml_string().unwrap()).unwrap();

        let state = Arc::new(Mutex::new(DaemonState::new(cfg, cfg_path)));
        let listener = UnixListener::bind(&helmd_sock).unwrap();
        let state_srv = Arc::clone(&state);
        let srv = thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let reader = stream.try_clone().unwrap();
            serve_stream(reader, stream, PeerIdentity::local_root(), state_srv);
        });

        let mut client = UnixStream::connect(&helmd_sock).unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        write_frame(
            &mut client,
            &Request::new(1, "mihomo.proxy_ws", Some(json!({ "path": "/traffic" }))),
        )
        .unwrap();

        let resp_msg: ServerMessage = read_frame(&mut client).unwrap().unwrap();
        let stream_id = match resp_msg {
            ServerMessage::Response(r) => {
                r.result.unwrap()["stream_id"].as_str().unwrap().to_string()
            }
            other => panic!("期望 Response，实际收到：{other:?}"),
        };

        let ev_msg: ServerMessage = read_frame(&mut client).unwrap().unwrap();
        assert!(matches!(
            ev_msg,
            ServerMessage::Event(Event {
                ref event,
                payload: DaemonEventPayload::MihomoStream {
                    stream_id: ref sid,
                    ref path,
                    ref payload,
                },
                ..
            }) if event == "mihomo.ws" && sid == &stream_id && path == "/traffic" && payload.contains("\"up\":42")
        ));

        drop(client);
        srv.join().unwrap();
        mock_mihomo.join().unwrap();
    }

    #[test]
    fn v81_apps_is_system_config_compat_and_dynamic_rules_rpc_e2e() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("helmd.toml");
        let clash_dir = dir.path().join("clash");
        let run_dir = dir.path().join("run");
        let user_root = dir.path().join("users");
        let data_app = dir.path().join("data_app");
        let mihomo_sock = dir.path().join("mihomo_dyn.sock");
        fs::create_dir_all(&clash_dir).unwrap();
        fs::create_dir_all(user_root.join("0")).unwrap();
        fs::create_dir_all(data_app.join("~~abc==/com.xingin.xhs-123==")).unwrap();

        // 模拟 clash -t 脚本：直接返回成功以验证 tx_apply 管线
        let mock_bin = dir.path().join("mock_clash");
        fs::write(&mock_bin, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&mock_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let pkgs_file = dir.path().join("packages.list");
        fs::write(
            &pkgs_file,
            "android 1000 0 /data/system platform:targetSdkVersion=37 none 0 1 1 @null\n\
             com.miui.screenrecorder 10289 0 /data/user/0/com.miui.screenrecorder platform:targetSdkVersion=36 none 0 1 1 @null\n\
             com.xingin.xhs 10305 0 /data/user/0/com.xingin.xhs default:targetSdkVersion=37 none 0 1 1 @null\n",
        )
        .unwrap();

        let mut cfg = HelmdConfig::default();
        cfg.paths.box_path = dir.path().to_string_lossy().into_owned();
        cfg.paths.bin_path = mock_bin.to_string_lossy().into_owned();
        cfg.paths.run_path = run_dir.to_string_lossy().into_owned();
        cfg.ipc.core_controller_unix = mihomo_sock.to_string_lossy().into_owned();
        fs::write(&cfg_path, cfg.to_toml_string().unwrap()).unwrap();

        let mut state = DaemonState::new(cfg, cfg_path);
        state.packages_list_path = pkgs_file;
        state.data_app_root = data_app;
        state.user_data_root = user_root;

        // 1. 验证 apps.list_uids 准确输出 is_system
        let (resp_uids, _) = dispatch_request(
            &mut state,
            &PeerIdentity::local_root(),
            Request::new(1, "apps.list_uids", None),
        );
        let uid_list: Vec<AppUidEntry> = serde_json::from_value(resp_uids.result.unwrap()).unwrap();
        let find_sys = |pkg: &str| {
            uid_list
                .iter()
                .find(|e| e.package_name == pkg)
                .and_then(|e| e.is_system)
        };
        assert_eq!(find_sys("android"), Some(true));
        assert_eq!(find_sys("com.miui.screenrecorder"), Some(true));
        assert_eq!(find_sys("com.xingin.xhs"), Some(false));

        // 2. 验证 config.tx_apply 自动包壳 url-test 组并固化 config.yaml 为 0640
        let raw_clash = "\
mixed-port: 7890
proxy-groups:
  - name: 总模式
    type: select
    proxies:
      - ALL·日本地区
  - name: ALL·日本地区
    type: url-test
    proxies:
      - 日本 01
rules:
  - MATCH,总模式
";
        let (resp_tx, _) = dispatch_request(
            &mut state,
            &PeerIdentity::local_root(),
            Request::new(
                2,
                "config.tx_apply",
                Some(json!({
                    "target": "clash",
                    "content": raw_clash
                })),
            ),
        );
        let tx_res: ConfigTxApplyResult = serde_json::from_value(resp_tx.result.unwrap()).unwrap();
        assert_eq!(tx_res.status, ConfigTxStatus::Committed);
        assert!(tx_res.warnings.iter().any(|w| w.contains("ALL·日本地区")));

        let written_yaml = fs::read_to_string(clash_dir.join("config.yaml")).unwrap();
        assert!(written_yaml.contains("- name: ALL·日本地区\n    type: select"));
        assert!(written_yaml.contains("ALL·日本地区·自动 # helm-auto-inner"));
        assert_eq!(
            fs::metadata(clash_dir.join("config.yaml"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o640
        );

        // 3. 验证 rules.dynamic_apply -> list -> 覆盖 -> undo -> reset 全链路（含 mock Mihomo UDS）
        let listener = UnixListener::bind(&mihomo_sock).unwrap();
        let mock_mihomo = thread::spawn(move || {
            // apply(5) + undo(5) + reset(3) = 13 次 HTTP 请求
            let _ = listener.set_nonblocking(false);
            for _ in 0..13 {
                let Ok((mut s, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 1024];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET /version ") {
                    let body = r#"{"version":"v1.19.34"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes());
                } else if req.starts_with("PUT /providers/rules/") {
                    let _ = s.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
                } else if req.starts_with("GET /connections ") {
                    let body = r#"{"connections":[{"id":"c1","metadata":{"host":"edith.xiaohongshu.com","destinationIP":"1.2.3.4","processPath":"com.xingin.xhs"}},{"id":"c2","metadata":{"host":"other.example.com","destinationIP":"5.6.7.8","processPath":"com.other"}}]}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes());
                } else if req.starts_with("DELETE /connections/c1 ") {
                    let _ = s.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
                } else {
                    let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n");
                }
            }
        });

        let (resp_apply, _) = dispatch_request(
            &mut state,
            &PeerIdentity::local_root(),
            Request::new(
                3,
                "rules.dynamic_apply",
                Some(json!({
                    "match_type": "DOMAIN",
                    "target": "edith.xiaohongshu.com",
                    "action": "DIRECT",
                    "source_label": "小红书",
                    "prev_action": "PROXY",
                    "prev_rule": "MATCH",
                    "close_matching_conns": true
                })),
            ),
        );
        let apply_res: DynamicRuleApplyResult =
            serde_json::from_value(resp_apply.result.unwrap()).unwrap();
        assert!(apply_res.reloaded);
        assert_eq!(apply_res.closed_conns, 1);

        let (resp_list, _) = dispatch_request(
            &mut state,
            &PeerIdentity::local_root(),
            Request::new(4, "rules.dynamic_list", None),
        );
        let list_res: DynamicRuleListResult =
            serde_json::from_value(resp_list.result.unwrap()).unwrap();
        assert_eq!(list_res.direct_count, 1);
        assert_eq!(list_res.proxy_count, 0);

        let (resp_undo, _) = dispatch_request(
            &mut state,
            &PeerIdentity::local_root(),
            Request::new(
                5,
                "rules.dynamic_undo",
                Some(json!({
                    "record_id": apply_res.record.id,
                    "close_matching_conns": true
                })),
            ),
        );
        let undo_res: DynamicRuleUndoResult =
            serde_json::from_value(resp_undo.result.unwrap()).unwrap();
        assert!(undo_res.reloaded);
        assert_eq!(undo_res.closed_conns, 1);

        let (resp_reset, _) = dispatch_request(
            &mut state,
            &PeerIdentity::local_root(),
            Request::new(6, "rules.dynamic_reset", None),
        );
        let reset_res: DynamicRuleResetResult =
            serde_json::from_value(resp_reset.result.unwrap()).unwrap();
        assert_eq!(reset_res.cleared_count, 0);
        assert!(reset_res.reloaded);

        mock_mihomo.join().unwrap();
    }

    #[test]
    fn long_mihomo_http_path_classifier_and_concurrent_stream_dispatch() {
        assert!(is_long_mihomo_http_path("/group/HK/delay?timeout=5000"));
        assert!(is_long_mihomo_http_path(
            "/proxies/node1/delay?timeout=5000"
        ));
        assert!(is_long_mihomo_http_path("/providers/proxies/main"));
        assert!(!is_long_mihomo_http_path("/proxies"));
        assert!(!is_long_mihomo_http_path("/connections"));

        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("mihomo_concurrent.sock");
        let listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();

        let mock_mihomo = thread::spawn(move || {
            let mut handlers = Vec::new();
            for _ in 0..2 {
                let Ok((mut s, _)) = listener.accept() else {
                    break;
                };
                handlers.push(thread::spawn(move || {
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf);
                    thread::sleep(Duration::from_millis(180));
                    let body = r#"{"delay":42}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes());
                }));
            }
            for h in handlers {
                let _ = h.join();
            }
        });

        let mut cfg = HelmdConfig::default();
        cfg.paths.box_path = dir.path().to_string_lossy().to_string();
        cfg.paths.run_path = dir.path().join("run").to_string_lossy().to_string();
        cfg.ipc.core_controller_unix = sock_path.to_string_lossy().to_string();
        let state = Arc::new(Mutex::new(DaemonState::new(
            cfg,
            dir.path().join("helmd.toml"),
        )));

        let (mut client_sock, server_sock) = std::os::unix::net::UnixStream::pair().unwrap();
        let server_writer = server_sock.try_clone().unwrap();
        let state_for_server = Arc::clone(&state);
        let server_thread = thread::spawn(move || {
            serve_stream(
                server_sock,
                server_writer,
                PeerIdentity::local_root(),
                state_for_server,
            );
        });

        let start = Instant::now();
        for req_id in [101u64, 102u64] {
            let req = Request::new(
                req_id,
                "mihomo.proxy_http",
                Some(json!({
                    "method": "GET",
                    "path": "/proxies/n1/delay?timeout=5000",
                    "headers": {},
                    "body": null
                })),
            );
            write_frame(&mut client_sock, &req).unwrap();
        }

        let mut received_ids = Vec::new();
        for _ in 0..2 {
            let msg: ServerMessage = read_frame(&mut client_sock).unwrap().unwrap();
            if let ServerMessage::Response(resp) = msg {
                assert!(resp.error.is_none());
                received_ids.push(resp.id);
            }
        }
        let elapsed = start.elapsed();
        drop(client_sock);
        server_thread.join().unwrap();
        mock_mihomo.join().unwrap();

        received_ids.sort();
        assert_eq!(received_ids, vec![101, 102]);
        assert!(
            elapsed < Duration::from_millis(320),
            "2 路并发测速应在单路耗时内完成，实际耗时 {:?}",
            elapsed
        );
    }

    fn write_mock_uds_core_script(
        path: &Path,
        ctl_flag: &str,
        version: &str,
        check_ok: bool,
        dns_status: u16,
        reload_log: &Path,
    ) {
        use std::os::unix::fs::PermissionsExt;
        let check_exit = if check_ok { 0 } else { 1 };
        let script = format!(
            r#"#!/usr/bin/env python3
import json, os, signal, socket, sys

args = sys.argv[1:]
if "-t" in args:
    if {check_exit} != 0:
        sys.stderr.write("mock preflight validation failed\n")
        sys.exit(1)
    sys.exit(0)

sock_path = ""
i = 0
while i < len(args):
    if args[i] == "{ctl_flag}" and i + 1 < len(args):
        sock_path = args[i + 1]
        i += 2
    else:
        i += 1

if not sock_path:
    sys.stderr.write("missing control unix socket flag\n")
    sys.exit(2)

if os.path.exists(sock_path):
    os.unlink(sock_path)

srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(16)
running = True

def _stop(_sig, _frame):
    global running
    running = False
    try:
        srv.close()
    except Exception:
        pass
    sys.exit(0)

signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)

while running:
    try:
        conn, _ = srv.accept()
    except OSError:
        break
    try:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        if not data:
            conn.close()
            continue
        hdr, _, rest = data.partition(b"\r\n\r\n")
        hdr_text = hdr.decode("utf-8", "replace")
        clen = 0
        for line in hdr_text.splitlines()[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                if k.strip().lower() == "content-length":
                    clen = int(v.strip())
        while len(rest) < clen:
            chunk = conn.recv(4096)
            if not chunk:
                break
            rest += chunk
        first = hdr_text.splitlines()[0]
        parts = first.split()
        method = parts[0] if len(parts) > 0 else "GET"
        req_path = parts[1] if len(parts) > 1 else "/"

        status = "200 OK"
        body = "{{}}"
        if method == "GET" and req_path == "/version":
            body = json.dumps({{"meta": True, "version": "{version}"}})
        elif method == "GET" and req_path == "/proxies":
            body = json.dumps({{"proxies": {{"GLOBAL": {{"name": "GLOBAL", "type": "Selector"}}}}}})
        elif method == "GET" and req_path.startswith("/dns/query"):
            if {dns_status} != 200:
                status = "{dns_status} Internal Server Error"
                body = json.dumps({{"message": "dns probe failed"}})
            else:
                body = json.dumps({{"Status": 0, "Answer": [{{"data": "142.250.0.1"}}]}})
        elif method == "DELETE" and req_path == "/connections":
            status = "204 No Content"
            body = ""
        elif method == "PUT" and req_path.startswith("/configs"):
            with open("{reload_log}", "a", encoding="utf-8") as f:
                f.write(rest.decode("utf-8", "replace") + "\n")
            status = "204 No Content"
            body = ""
        body_bytes = body.encode("utf-8")
        resp = f"HTTP/1.1 {{status}}\r\nContent-Length: {{len(body_bytes)}}\r\nConnection: close\r\n\r\n".encode("utf-8") + body_bytes
        conn.sendall(resp)
    finally:
        conn.close()
"#,
            check_exit = check_exit,
            ctl_flag = ctl_flag,
            version = version,
            dns_status = dns_status,
            reload_log = reload_log.display()
        );
        fs::write(path, script).unwrap();
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(path, perms).unwrap();
    }

    #[test]
    fn core_switch_preflight_failure_zero_downtime_success_and_auto_rollback_e2e() {
        let dir = tempdir().expect("创建临时目录应成功");
        let box_dir = dir.path().join("helm");
        let clash_dir = box_dir.join("clash");
        let run_dir = box_dir.join("run");
        let bin_dir = box_dir.join("bin");
        fs::create_dir_all(&clash_dir).unwrap();
        fs::create_dir_all(&run_dir).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();

        let clash_yaml = clash_dir.join("config.yaml");
        fs::write(
            &clash_yaml,
            "mixed-port: 7890\ntproxy-port: 1536\nfind-process-mode: always\n",
        )
        .unwrap();

        let reload_log = dir.path().join("reloads.log");
        let mihomo_bin = bin_dir.join("clash");
        let meow_bin = bin_dir.join("meow");
        write_mock_uds_core_script(
            &mihomo_bin,
            "-ext-ctl-unix",
            "v1.19.34",
            true,
            200,
            &reload_log,
        );
        // 1) 先放置预检失败的 meow 脚本
        write_mock_uds_core_script(
            &meow_bin,
            "--ext-ctl-unix",
            "v0.34.1",
            false,
            200,
            &reload_log,
        );

        let helmd_toml_path = box_dir.join("helmd.toml");
        let mut cfg = HelmdConfig::default();
        cfg.paths.box_path = box_dir.to_string_lossy().into_owned();
        cfg.paths.bin_path = mihomo_bin.to_string_lossy().into_owned();
        cfg.paths.run_path = run_dir.to_string_lossy().into_owned();
        cfg.paths.pid_file = run_dir.join("clash.pid").to_string_lossy().into_owned();
        cfg.core.meow_bin_path = meow_bin.to_string_lossy().into_owned();
        cfg.ipc.core_controller_unix = run_dir.join("core.sock").to_string_lossy().into_owned();
        fs::write(&helmd_toml_path, cfg.to_toml_string().unwrap()).unwrap();

        let mut daemon_state = DaemonState::new(cfg, helmd_toml_path.clone());
        daemon_state.core = daemon_state
            .core
            .with_port_check(false)
            .with_startup_timeout(Duration::from_secs(3));
        let orig_pid = daemon_state.core.start().expect("启动模拟 mihomo 应成功");
        daemon_state.desired_running = true;

        let state = Arc::new(Mutex::new(daemon_state));
        let peer = PeerIdentity::local_root();

        // 场景 1：预检失败零断流
        let (resp1, _) = dispatch_request_unlocked_aware(
            &state,
            &peer,
            Request::new(1, "core.switch", Some(json!({ "target_engine": "meow" }))),
        );
        assert_eq!(
            resp1.error.as_ref().map(|e| e.code),
            Some(RpcErrorCode::EConfigValidationFailed)
        );
        {
            let st = state.lock().unwrap();
            let pid_text = fs::read_to_string(&st.config.paths.pid_file).unwrap();
            assert_eq!(pid_text.trim().parse::<u32>().unwrap(), orig_pid);
            assert!(
                st.core.is_healthy(),
                "预检失败后原 mihomo 必须保持健康不断流"
            );
            assert_eq!(st.config.core.engine, CoreEngine::Mihomo);
            assert_eq!(st.core_switch_state, "idle");
        }

        // 场景 2：探针失败触发 5s 内自动回滚
        write_mock_uds_core_script(
            &meow_bin,
            "--ext-ctl-unix",
            "v0.34.1",
            true,
            500,
            &reload_log,
        );
        let (resp2, _) = dispatch_request_unlocked_aware(
            &state,
            &peer,
            Request::new(
                2,
                "core.switch",
                Some(json!({
                    "target_engine": "meow",
                    "verify_timeout_ms": 600,
                    "auto_rollback": true
                })),
            ),
        );
        assert!(
            resp2.error.is_none(),
            "自动回滚应返回结构化结果：{:?}",
            resp2.error
        );
        let rb_res: CoreSwitchResult = serde_json::from_value(resp2.result.unwrap()).unwrap();
        assert!(rb_res.rolled_back);
        assert_eq!(rb_res.active_engine, "mihomo");
        assert!(rb_res.reason.as_deref().unwrap_or("").contains("DNS"));
        {
            let st = state.lock().unwrap();
            assert_eq!(st.config.core.engine, CoreEngine::Mihomo);
            assert_eq!(st.core_switch_state, "rolled_back");
            assert!(st
                .recent_events
                .iter()
                .any(|e| e.event == "core.rolled_back"));
        }

        // 场景 3：正常热切换 mihomo -> meow + core.engines + config.tx_apply 重载 meow.runtime.yaml
        write_mock_uds_core_script(
            &meow_bin,
            "--ext-ctl-unix",
            "v0.34.1",
            true,
            200,
            &reload_log,
        );
        let (resp3, _) = dispatch_request_unlocked_aware(
            &state,
            &peer,
            Request::new(
                3,
                "core.switch",
                Some(json!({ "target_engine": "meow", "verify_timeout_ms": 3000 })),
            ),
        );
        assert!(resp3.error.is_none(), "热切换应成功：{:?}", resp3.error);
        let ok_res: CoreSwitchResult = serde_json::from_value(resp3.result.unwrap()).unwrap();
        assert!(!ok_res.rolled_back);
        assert_eq!(ok_res.active_engine, "meow");
        assert_eq!(ok_res.previous_engine, "mihomo");
        assert!(ok_res.core_pid > 0);

        let persisted = fs::read_to_string(&helmd_toml_path).unwrap();
        assert!(
            persisted.contains("engine = \"meow\""),
            "实际 toml: {persisted}"
        );

        let (st_resp, _) =
            dispatch_request_unlocked_aware(&state, &peer, Request::new(4, "status.get", None));
        let snap: StatusSnapshot = serde_json::from_value(st_resp.result.unwrap()).unwrap();
        assert_eq!(snap.core_engine, "meow");
        assert_eq!(snap.core_version.as_deref(), Some("v0.34.1"));
        assert_eq!(snap.available_engines, vec!["mihomo", "meow"]);

        let (eng_resp, _) =
            dispatch_request_unlocked_aware(&state, &peer, Request::new(5, "core.engines", None));
        let eng_res: CoreEnginesResult = serde_json::from_value(eng_resp.result.unwrap()).unwrap();
        assert_eq!(eng_res.active_engine, "meow");
        assert_eq!(eng_res.engines.len(), 2);
        assert!(eng_res
            .engines
            .iter()
            .all(|e| e.available && e.sha256.is_some()));

        // 验证 meow 模式下 config.tx_apply 热重载指向 meow.runtime.yaml
        let (tx_resp, _) = dispatch_request_unlocked_aware(
            &state,
            &peer,
            Request::new(
                6,
                "config.tx_apply",
                Some(json!({
                    "target": "clash",
                    "content": "mixed-port: 7890\ntproxy-port: 1536\nfind-process-mode: always\n",
                    "normalize_groups": false
                })),
            ),
        );
        assert!(
            tx_resp.error.is_none(),
            "config.tx_apply 应成功：{:?}",
            tx_resp.error
        );
        let reload_content = fs::read_to_string(&reload_log).unwrap();
        assert!(
            reload_content.contains("meow.runtime.yaml"),
            "Meow 模式热重载必须指向 meow.runtime.yaml，实际：{reload_content}"
        );

        // 场景 4：60s 观察期崩溃 2 次自动回滚至 mihomo
        {
            let mut st = state.lock().unwrap();
            assert!(st.observation_window.is_some());
            assert!(!crate::daemon::process_observation_tick(
                &mut st, true, false
            ));
            assert!(crate::daemon::process_observation_tick(
                &mut st, true, false
            ));
            assert_eq!(st.config.core.engine, CoreEngine::Mihomo);
            assert_eq!(st.core_switch_state, "rolled_back");
            assert!(st.observation_window.is_none());
            let _ = st.core.stop();
        }
        let persisted_after_rb = fs::read_to_string(&helmd_toml_path).unwrap();
        assert!(
            persisted_after_rb.contains("engine = \"mihomo\""),
            "观察期回滚必须将 engine 写回 mihomo：{persisted_after_rb}"
        );
    }

    #[test]
    fn core_switch_meow_back_to_mihomo_tolerates_cold_dns_and_fallback() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().expect("创建临时目录应成功");
        let box_dir = dir.path().join("helm");
        let clash_dir = box_dir.join("clash");
        let run_dir = box_dir.join("run");
        let bin_dir = box_dir.join("bin");
        fs::create_dir_all(&clash_dir).unwrap();
        fs::create_dir_all(&run_dir).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();

        let clash_yaml = clash_dir.join("config.yaml");
        fs::write(
            &clash_yaml,
            "mixed-port: 7890\ntproxy-port: 1536\nfind-process-mode: always\n",
        )
        .unwrap();

        let reload_log = dir.path().join("reloads.log");
        let meow_bin = bin_dir.join("meow");
        write_mock_uds_core_script(
            &meow_bin,
            "--ext-ctl-unix",
            "v0.34.1",
            true,
            200,
            &reload_log,
        );

        // Mock mihomo：/dns/query 命中 www.baidu.com 时模拟 1.8s 冷启动延迟（超过旧 1.5s 截断阈值）
        let mihomo_bin = bin_dir.join("clash");
        let slow_mihomo_script = r#"#!/usr/bin/env python3
import json, os, signal, socket, sys, time

args = sys.argv[1:]
if "-t" in args:
    sys.exit(0)

sock_path = ""
i = 0
while i < len(args):
    if args[i] == "-ext-ctl-unix" and i + 1 < len(args):
        sock_path = args[i + 1]
        i += 2
    else:
        i += 1

if os.path.exists(sock_path):
    os.unlink(sock_path)

srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(sock_path)
srv.listen(16)
running = True

def _stop(_sig, _frame):
    global running
    running = False
    try:
        srv.close()
    except Exception:
        pass
    sys.exit(0)

signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)

while running:
    try:
        conn, _ = srv.accept()
    except OSError:
        break
    try:
        data = b""
        while b"\r\n\r\n" not in data:
            chunk = conn.recv(4096)
            if not chunk:
                break
            data += chunk
        if not data:
            conn.close()
            continue
        first = data.decode("utf-8", "replace").splitlines()[0]
        parts = first.split()
        method = parts[0] if len(parts) > 0 else "GET"
        req_path = parts[1] if len(parts) > 1 else "/"

        status = "200 OK"
        body = "{}"
        if method == "GET" and req_path == "/version":
            body = json.dumps({"meta": True, "version": "v1.19.34"})
        elif method == "GET" and req_path == "/proxies":
            body = json.dumps({"proxies": {"GLOBAL": {"name": "GLOBAL", "type": "Selector"}}})
        elif method == "GET" and req_path.startswith("/dns/query"):
            if "www.baidu.com" in req_path:
                time.sleep(1.8)
                body = json.dumps({"Status": 0, "Answer": [{"data": "110.242.68.66"}]})
            else:
                status = "500 Internal Server Error"
                body = json.dumps({"message": "unexpected probe target"})
        elif method == "DELETE" and req_path == "/connections":
            status = "204 No Content"
            body = ""
        body_bytes = body.encode("utf-8")
        resp = f"HTTP/1.1 {status}\r\nContent-Length: {len(body_bytes)}\r\nConnection: close\r\n\r\n".encode("utf-8") + body_bytes
        conn.sendall(resp)
    finally:
        conn.close()
"#;
        fs::write(&mihomo_bin, slow_mihomo_script).unwrap();
        let mut perms = fs::metadata(&mihomo_bin).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&mihomo_bin, perms).unwrap();

        let helmd_toml_path = box_dir.join("helmd.toml");
        let mut cfg = HelmdConfig::default();
        cfg.core.engine = CoreEngine::Meow;
        cfg.paths.box_path = box_dir.to_string_lossy().into_owned();
        cfg.paths.bin_path = mihomo_bin.to_string_lossy().into_owned();
        cfg.paths.run_path = run_dir.to_string_lossy().into_owned();
        cfg.paths.pid_file = run_dir.join("clash.pid").to_string_lossy().into_owned();
        cfg.core.meow_bin_path = meow_bin.to_string_lossy().into_owned();
        cfg.ipc.core_controller_unix = run_dir.join("core.sock").to_string_lossy().into_owned();
        fs::write(&helmd_toml_path, cfg.to_toml_string().unwrap()).unwrap();

        let mut daemon_state = DaemonState::new(cfg, helmd_toml_path.clone());
        daemon_state.core = daemon_state
            .core
            .with_port_check(false)
            .with_startup_timeout(Duration::from_secs(3));
        let _meow_pid = daemon_state.core.start().expect("启动模拟 meow 应成功");
        daemon_state.desired_running = true;

        let state = Arc::new(Mutex::new(daemon_state));
        let peer = PeerIdentity::local_root();

        // 1) 从 meow 切回 mihomo（不传 verify_timeout_ms，使用默认 10s，容忍 1.8s 冷启动 DNS）
        let (resp, _) = dispatch_request_unlocked_aware(
            &state,
            &peer,
            Request::new(1, "core.switch", Some(json!({ "target_engine": "mihomo" }))),
        );
        assert!(
            resp.error.is_none(),
            "切回 mihomo 不应报错：{:?}",
            resp.error
        );
        let sw: CoreSwitchResult = serde_json::from_value(resp.result.unwrap()).unwrap();
        assert!(!sw.rolled_back, "冷启动 1.8s DNS 不应触发回滚：{sw:?}");
        assert_eq!(sw.active_engine, "mihomo");
        assert_eq!(sw.previous_engine, "meow");

        let persisted = fs::read_to_string(&helmd_toml_path).unwrap();
        assert!(
            persisted.contains("engine = \"mihomo\""),
            "切回 mihomo 后必须持久化至 helmd.toml：{persisted}"
        );
        let _ = state.lock().unwrap().core.stop();

        // 2) 验证当 www.baidu.com 失败时，probe_core_health 能自动兜底 www.gstatic.com 通过
        let fb_sock = dir.path().join("fallback_dns.sock");
        let listener = UnixListener::bind(&fb_sock).expect("绑定兜底测试 UDS 应成功");
        let srv = thread::spawn(move || {
            for _ in 0..4 {
                let Ok((mut stream, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 2048];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let first = req.lines().next().unwrap_or("");
                let (status, body) = if first.contains("GET /version ") {
                    ("200 OK", r#"{"meta":true,"version":"v1.19.34"}"#)
                } else if first.contains("GET /proxies ") {
                    (
                        "200 OK",
                        r#"{"proxies":{"GLOBAL":{"name":"GLOBAL","type":"Selector"}}}"#,
                    )
                } else if first.contains("www.baidu.com") {
                    ("500 Internal Server Error", r#"{"message":"cn dns fail"}"#)
                } else if first.contains("www.gstatic.com") {
                    (
                        "200 OK",
                        r#"{"Status":0,"Answer":[{"data":"142.250.0.1"}]}"#,
                    )
                } else {
                    ("404 Not Found", "{}")
                };
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let api = MihomoApiClient::new(helm_proc::MihomoEndpoint::UnixSocket(fb_sock));
        let ver = probe_core_health(&api, Instant::now() + Duration::from_secs(3))
            .expect("首选域名失败时应自动兜底 www.gstatic.com 并通过");
        assert_eq!(ver, "v1.19.34");
        srv.join().unwrap();
    }

    #[test]
    fn meow_rejects_mixed_and_tun_in_config_tx_and_sync_tun() {
        let dir = tempfile::tempdir().unwrap();
        let clash_dir = dir.path().join("clash");
        fs::create_dir_all(&clash_dir).unwrap();
        let clash_yaml = clash_dir.join("config.yaml");
        let orig_yaml = "mixed-port: 7890\ntun:\n  enable: false\n  device: Meta\n";
        fs::write(&clash_yaml, orig_yaml).unwrap();

        let mut cfg = HelmdConfig::default();
        cfg.paths.box_path = dir.path().to_string_lossy().to_string();
        cfg.paths.run_path = dir.path().join("run").to_string_lossy().to_string();
        cfg.core.engine = CoreEngine::Meow;
        let helmd_path = dir.path().join("helmd.toml");
        fs::write(&helmd_path, cfg.to_toml_string().unwrap()).unwrap();

        let mut st = DaemonState::new(cfg.clone(), helmd_path);

        // 1. config.tx_apply 提交 MIXED 必须被秒拒
        let mut mixed_cfg = cfg.clone();
        mixed_cfg.proxy.method = ProxyMethod::Mixed;
        let (resp_mixed, _) = apply_config_tx(
            &mut st,
            1,
            ConfigTxApplyParams {
                target: ConfigTarget::Helmd,
                content: mixed_cfg.to_toml_string().unwrap(),
                dry_run: true,
                expected_sha256: None,
                reason: None,
                normalize_groups: false,
            },
        );
        let err_mixed = resp_mixed.error.expect("meow 下提交 MIXED 必须报错");
        assert_eq!(err_mixed.code, RpcErrorCode::EConfigValidationFailed);
        assert!(err_mixed.message.contains("meow 核心暂不支持 Android TUN"));

        // 2. config.tx_apply 提交 mode = "core" (TUN) 必须被秒拒
        let mut tun_cfg = cfg.clone();
        tun_cfg.proxy.mode = ProxyMode::Core;
        let (resp_tun, _) = apply_config_tx(
            &mut st,
            2,
            ConfigTxApplyParams {
                target: ConfigTarget::Helmd,
                content: tun_cfg.to_toml_string().unwrap(),
                dry_run: false,
                expected_sha256: None,
                reason: None,
                normalize_groups: false,
            },
        );
        let err_tun = resp_tun.error.expect("meow 下提交 TUN 必须报错");
        assert_eq!(err_tun.code, RpcErrorCode::EConfigValidationFailed);
        assert!(err_tun.message.contains("meow 核心暂不支持 Android TUN"));

        // 3. sync_core_tun_for_firewall 在 meow + MIXED 下直接报错且不修改 config.yaml
        st.config.proxy.method = ProxyMethod::Mixed;
        let sync_err = st
            .sync_core_tun_for_firewall()
            .expect_err("meow 下同步 TUN 必须报错");
        assert!(sync_err.contains("meow 核心暂不支持 Android TUN"));
        assert_eq!(fs::read_to_string(&clash_yaml).unwrap(), orig_yaml);
    }

    #[test]
    fn helmd_runtime_guards_block_engine_drift_and_meow_tun_on_apply_rollback_and_filter() {
        let dir = tempdir().unwrap();
        let helmd_path = dir.path().join("helmd.toml");
        let mut cfg = HelmdConfig::default();
        cfg.paths.box_path = dir.path().to_string_lossy().into_owned();
        cfg.paths.run_path = dir.path().join("run").to_string_lossy().into_owned();
        cfg.core.engine = CoreEngine::Mihomo;
        fs::write(&helmd_path, cfg.to_toml_string().unwrap()).unwrap();

        let mut st = DaemonState::new(cfg.clone(), helmd_path.clone());
        let peer = PeerIdentity::local_root();

        // 先在未运行态写入一份 mihomo 快照，再切换到 meow 配置以便后续验证回滚拦截
        let mut meow_cfg = cfg.clone();
        meow_cfg.core.engine = CoreEngine::Meow;
        let (resp_ok, _) = apply_config_tx(
            &mut st,
            1,
            ConfigTxApplyParams {
                target: ConfigTarget::Helmd,
                content: meow_cfg.to_toml_string().unwrap(),
                dry_run: false,
                expected_sha256: None,
                reason: Some("离线切至 meow".to_string()),
                normalize_groups: false,
            },
        );
        assert!(resp_ok.error.is_none(), "未运行态允许修改 core.engine");
        assert_eq!(st.config.core.engine, CoreEngine::Meow);

        // 标记核心为运行态后：
        st.desired_running = true;

        // 1) config.tx_apply(Helmd) 试图静默修改 core.engine 必须被拒并提示 core.switch
        let (resp_drift, _) = apply_config_tx(
            &mut st,
            2,
            ConfigTxApplyParams {
                target: ConfigTarget::Helmd,
                content: cfg.to_toml_string().unwrap(),
                dry_run: false,
                expected_sha256: None,
                reason: None,
                normalize_groups: false,
            },
        );
        let err_drift = resp_drift
            .error
            .expect("运行态静默改写 core.engine 必须被拒");
        assert_eq!(err_drift.code, RpcErrorCode::EConfigValidationFailed);
        assert!(err_drift.message.contains("core.switch"));

        // 2) config.rollback(Helmd) 回滚到旧快照（engine=mihomo）同样必须被拒，且磁盘仍为 meow
        let (resp_rb, _) = dispatch_request(
            &mut st,
            &peer,
            Request::new(3, "config.rollback", Some(json!({ "target": "helmd" }))),
        );
        let err_rb = resp_rb.error.expect("运行态回滚到不同引擎快照必须被拒");
        assert_eq!(err_rb.code, RpcErrorCode::EConfigValidationFailed);
        assert!(err_rb.message.contains("core.switch"));
        assert!(fs::read_to_string(&helmd_path)
            .unwrap()
            .contains("engine = \"meow\""));

        // 3) apps.set_proxy_filter 在 meow 下试图切到 core(TUN) 模式必须被拒
        let (resp_filter, _) = dispatch_request(
            &mut st,
            &peer,
            Request::new(
                4,
                "apps.set_proxy_filter",
                Some(json!({
                    "proxy_mode": "core",
                    "user_packages_list": [],
                    "gid_list": [],
                    "apply_now": false
                })),
            ),
        );
        let err_filter = resp_filter
            .error
            .expect("meow 下 apps.set_proxy_filter 切 core(TUN) 必须被拒");
        assert_eq!(err_filter.code, RpcErrorCode::EConfigValidationFailed);
        assert!(err_filter.message.contains("meow 核心暂不支持 Android TUN"));
        assert_eq!(st.config.proxy.mode, ProxyMode::Blacklist);
    }

    #[test]
    fn switch_in_progress_rejects_mutating_rpcs_with_lock_busy() {
        let dir = tempdir().unwrap();
        let mut cfg = HelmdConfig::default();
        cfg.paths.box_path = dir.path().to_string_lossy().into_owned();
        cfg.paths.run_path = dir.path().join("run").to_string_lossy().into_owned();
        let helmd_path = dir.path().join("helmd.toml");
        fs::write(&helmd_path, cfg.to_toml_string().unwrap()).unwrap();

        let mut st = DaemonState::new(cfg, helmd_path);
        st.switch_in_progress = true;
        let peer = PeerIdentity::local_root();

        let blocked_methods = [
            "service.start",
            "service.stop",
            "service.restart",
            "firewall.enable",
            "firewall.renew",
            "firewall.disable",
            "firewall.repair",
            "config.tx_apply",
            "config.rollback",
            "config.sub_set",
            "apps.set_proxy_filter",
            "apps.set_block_list",
        ];
        for (idx, method) in blocked_methods.iter().enumerate() {
            let (resp, _) =
                dispatch_request(&mut st, &peer, Request::new(idx as u64 + 1, *method, None));
            let err = resp
                .error
                .unwrap_or_else(|| panic!("{method} 在切核期间必须返回 ELockBusy"));
            assert_eq!(
                err.code,
                RpcErrorCode::ELockBusy,
                "{method} 应返回 ELockBusy"
            );
        }

        // 只读状态查询不受写互斥影响
        let (status_resp, _) =
            dispatch_request(&mut st, &peer, Request::new(99, "status.get", None));
        assert!(status_resp.error.is_none());
    }

    #[test]
    fn core_switch_without_auto_rollback_restores_tun_config_and_stops_cleanly() {
        let dir = tempdir().unwrap();
        let box_dir = dir.path().join("helm");
        let clash_dir = box_dir.join("clash");
        let run_dir = box_dir.join("run");
        let bin_dir = box_dir.join("bin");
        fs::create_dir_all(&clash_dir).unwrap();
        fs::create_dir_all(&run_dir).unwrap();
        fs::create_dir_all(&bin_dir).unwrap();

        let clash_yaml = clash_dir.join("config.yaml");
        let orig_clash =
            "mixed-port: 7890\ntproxy-port: 1536\ntun:\n  enable: true\n  device: Meta\n";
        fs::write(&clash_yaml, orig_clash).unwrap();

        let reload_log = dir.path().join("reloads.log");
        let mihomo_bin = bin_dir.join("clash");
        let meow_bin = bin_dir.join("meow");
        write_mock_uds_core_script(
            &mihomo_bin,
            "-ext-ctl-unix",
            "v1.19.34",
            true,
            200,
            &reload_log,
        );
        // meow 预检通过但 DNS 探针返回 500 触发失败
        write_mock_uds_core_script(
            &meow_bin,
            "--ext-ctl-unix",
            "v0.34.1",
            true,
            500,
            &reload_log,
        );

        let helmd_path = box_dir.join("helmd.toml");
        let mut cfg = HelmdConfig::default();
        cfg.proxy.method = ProxyMethod::Mixed;
        cfg.proxy.mode = ProxyMode::Core;
        cfg.paths.box_path = box_dir.to_string_lossy().into_owned();
        cfg.paths.bin_path = mihomo_bin.to_string_lossy().into_owned();
        cfg.paths.run_path = run_dir.to_string_lossy().into_owned();
        cfg.paths.pid_file = run_dir.join("clash.pid").to_string_lossy().into_owned();
        cfg.core.meow_bin_path = meow_bin.to_string_lossy().into_owned();
        cfg.ipc.core_controller_unix = run_dir.join("core.sock").to_string_lossy().into_owned();
        fs::write(&helmd_path, cfg.to_toml_string().unwrap()).unwrap();

        let mut daemon_state = DaemonState::new(cfg, helmd_path);
        daemon_state.core = daemon_state
            .core
            .with_port_check(false)
            .with_startup_timeout(Duration::from_secs(3));
        let _orig_pid = daemon_state.core.start().expect("启动模拟 mihomo 应成功");
        daemon_state.desired_running = true;

        let state = Arc::new(Mutex::new(daemon_state));
        let peer = PeerIdentity::local_root();

        let (resp, _) = dispatch_request_unlocked_aware(
            &state,
            &peer,
            Request::new(
                1,
                "core.switch",
                Some(json!({
                    "target_engine": "meow",
                    "verify_timeout_ms": 500,
                    "auto_rollback": false
                })),
            ),
        );
        assert_eq!(
            resp.error.as_ref().map(|e| e.code),
            Some(RpcErrorCode::ECoreUnavailable)
        );

        let st = state.lock().unwrap();
        assert!(!st.switch_in_progress);
        assert!(
            !st.desired_running,
            "!auto_rollback 失败后必须置 desired_running=false"
        );
        assert_eq!(st.config.core.engine, CoreEngine::Mihomo);
        assert_eq!(st.config.proxy.method, ProxyMethod::Mixed);
        assert_eq!(st.config.proxy.mode, ProxyMode::Core);
        assert_eq!(st.core_switch_state, "idle");
        assert!(
            st.recent_events.iter().any(|e| matches!(
                e.payload,
                DaemonEventPayload::CoreStateChanged {
                    state: CoreState::Stopped,
                    pid: None
                }
            )),
            "必须发出 CoreState::Stopped 事件"
        );
        let restored_clash = fs::read_to_string(&clash_yaml).unwrap();
        assert!(
            restored_clash.contains("enable: true"),
            "必须回滚阶段 2 关闭的 tun.enable：{restored_clash}"
        );
    }

    #[test]
    fn rules_dynamic_apply_unlocked_releases_daemon_lock_during_http_reload() {
        let dir = tempdir().unwrap();
        let clash_dir = dir.path().join("clash");
        let run_dir = dir.path().join("run");
        fs::create_dir_all(&clash_dir).unwrap();
        fs::create_dir_all(&run_dir).unwrap();
        let mihomo_sock = dir.path().join("slow_dyn.sock");

        let listener = UnixListener::bind(&mihomo_sock).unwrap();
        let (entered_http_tx, entered_http_rx) = mpsc::channel::<()>();
        let mock_srv = thread::spawn(move || {
            // GET /version (sleep 250ms) + 2x PUT /providers/rules/...
            for idx in 0..3 {
                let Ok((mut s, _)) = listener.accept() else {
                    break;
                };
                let mut buf = [0u8; 1024];
                let _ = s.read(&mut buf);
                if idx == 0 {
                    let _ = entered_http_tx.send(());
                    thread::sleep(Duration::from_millis(250));
                    let body = r#"{"version":"v1.19.34"}"#;
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = s.write_all(resp.as_bytes());
                } else {
                    let _ = s.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n");
                }
            }
        });

        let mut cfg = HelmdConfig::default();
        cfg.paths.box_path = dir.path().to_string_lossy().into_owned();
        cfg.paths.run_path = run_dir.to_string_lossy().into_owned();
        cfg.ipc.core_controller_unix = mihomo_sock.to_string_lossy().into_owned();
        let helmd_path = dir.path().join("helmd.toml");
        fs::write(&helmd_path, cfg.to_toml_string().unwrap()).unwrap();

        let state = Arc::new(Mutex::new(DaemonState::new(cfg, helmd_path)));
        let state_bg = Arc::clone(&state);
        let apply_handle = thread::spawn(move || {
            dispatch_request_unlocked_aware(
                &state_bg,
                &PeerIdentity::local_root(),
                Request::new(
                    1,
                    "rules.dynamic_apply",
                    Some(json!({
                        "match_type": "DOMAIN",
                        "target": "lockfree.example.com",
                        "action": "DIRECT",
                        "source_label": "test",
                        "prev_action": "PROXY",
                        "prev_rule": "MATCH",
                        "close_matching_conns": false
                    })),
                ),
            )
        });

        // 确定性等待后台线程已进入 HTTP 阻塞阶段，再并发调用 status.get 验证无锁竞争
        entered_http_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("mock_srv 应收到 GET /version 请求");
        let t_status = Instant::now();
        let (st_resp, _) = dispatch_request_unlocked_aware(
            &state,
            &PeerIdentity::local_root(),
            Request::new(2, "status.get", None),
        );
        let status_elapsed = t_status.elapsed();
        assert!(st_resp.error.is_none());
        assert!(
            status_elapsed < Duration::from_millis(100),
            "rules.dynamic_apply 执行 HTTP 重载时不得持有全局锁，status.get 耗时 {:?}",
            status_elapsed
        );

        let (apply_resp, _) = apply_handle.join().unwrap();
        let res: DynamicRuleApplyResult =
            serde_json::from_value(apply_resp.result.unwrap()).unwrap();
        assert!(res.reloaded);
        mock_srv.join().unwrap();
    }

    #[test]
    fn rebuild_firewall_preserves_disarmed_and_wifi_bypass_and_resets_on_bypass_failure() {
        struct FakeFirewall {
            gate: GateState,
            bypass_active: bool,
            fail_bypass: bool,
            disarm_calls: usize,
            bypass_calls: usize,
        }

        impl FirewallRebuildTarget for FakeFirewall {
            fn gate_state(&self) -> GateState {
                self.gate
            }

            fn enable_rules(
                &mut self,
                _cfg: &HelmdConfig,
                _ctx: &FirewallRuntimeContext,
            ) -> Result<EnableOutcome, NetError> {
                // 模拟真实 enable() 重建规则后默认回到 Armed 且清空旁路链
                self.gate = GateState::Armed;
                self.bypass_active = false;
                Ok(EnableOutcome {
                    effective_method: helm_net::EffectiveMethod::Tproxy,
                    gate_state: GateState::Armed,
                    warnings: Vec::new(),
                })
            }

            fn disarm_gate(&mut self) -> Result<(), NetError> {
                self.disarm_calls += 1;
                self.gate = GateState::Disarmed;
                Ok(())
            }

            fn enable_wifi_bypass(&mut self) -> Result<(), NetError> {
                self.bypass_calls += 1;
                if self.fail_bypass {
                    return Err(NetError::CommandFailed {
                        cmd: "iptables-restore".to_string(),
                        message: "injected bypass failure".to_string(),
                    });
                }
                self.bypass_active = true;
                Ok(())
            }
        }

        let cfg = HelmdConfig::default();
        let ctx = FirewallRuntimeContext::default();

        // 1) 原为 Disarmed + wifi_bypassed=true：重建后必须自动恢复 Disarmed 并重挂旁路
        let mut fw = FakeFirewall {
            gate: GateState::Disarmed,
            bypass_active: true,
            fail_bypass: false,
            disarm_calls: 0,
            bypass_calls: 0,
        };
        let mut wifi_bypassed = true;
        let out = rebuild_firewall_preserving_gate_and_bypass_with(
            &mut fw,
            &mut wifi_bypassed,
            &cfg,
            &ctx,
        )
        .expect("保留状态重建防火墙应成功");
        assert_eq!(out.gate_state, GateState::Disarmed);
        assert_eq!(fw.gate, GateState::Disarmed);
        assert!(fw.bypass_active);
        assert!(wifi_bypassed);
        assert_eq!(fw.disarm_calls, 1);
        assert_eq!(fw.bypass_calls, 1);

        // 2) 若重建后重挂 bypass_enable 失败，必须将 wifi_bypassed 同步复位为 false 并输出告警
        fw.fail_bypass = true;
        let out2 = rebuild_firewall_preserving_gate_and_bypass_with(
            &mut fw,
            &mut wifi_bypassed,
            &cfg,
            &ctx,
        )
        .expect("主防火墙重建仍应成功");
        assert_eq!(out2.gate_state, GateState::Disarmed);
        assert!(!wifi_bypassed, "bypass_enable 失败后必须复位 wifi_bypassed");
        assert!(!fw.bypass_active);
        assert!(out2.warnings.iter().any(|w| w.contains("Wi-Fi 旁路")));

        // 3) 原为 Armed + wifi_bypassed=false：不得误调 disarm 或 bypass_enable
        let mut fw_armed = FakeFirewall {
            gate: GateState::Armed,
            bypass_active: false,
            fail_bypass: false,
            disarm_calls: 0,
            bypass_calls: 0,
        };
        let mut bypass_off = false;
        let out3 = rebuild_firewall_preserving_gate_and_bypass_with(
            &mut fw_armed,
            &mut bypass_off,
            &cfg,
            &ctx,
        )
        .expect("Armed 状态重建应成功");
        assert_eq!(out3.gate_state, GateState::Armed);
        assert_eq!(fw_armed.disarm_calls, 0);
        assert_eq!(fw_armed.bypass_calls, 0);
    }
}
