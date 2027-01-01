//! `helmd daemon` 常驻守护主循环：开机等待、UDS IPC 服务、单进程事件监听与防断网监督器。

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use helm_config::{ConfigValidator, CoreEngine, HelmdConfig, ProxyMethod, ProxyMode};
use helm_net::SysNetOps;
use helm_proc::{FileLock, MihomoValidator, ProxyCore, MEOW_REJECT_FALLBACK_WARNING};
use helm_proto::{ConfigTarget, CoreState, DaemonEventPayload, LogChannel};
use helm_watch::{
    evaluate_network_policy, probe_wifi_status, BypassDecision, EventDebouncer, EventWatcher,
    WatchEvent, WatchPaths,
};

use crate::auth::extract_peer_identity;
use crate::rpc::{authorize_peer_connection, serve_stream, DaemonState};

/// UDS 服务端最大并发连接上限，防止恶意 App 线程与 FD 耗尽攻击。
const MAX_CONCURRENT_UDS_CONNS: usize = 32;
/// UDS 连接默认写超时（秒）。
const UDS_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// UDS 连接默认空闲读超时（秒）；订阅事件流/WS 后自动保持长连接。
const UDS_IDLE_READ_TIMEOUT: Duration = Duration::from_secs(60);

struct ActiveConnGuard(Arc<AtomicUsize>);

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// 启动 `helmd` 常驻守护进程。
pub fn run_daemon(config_path: PathBuf, boot_mode: bool) -> Result<(), String> {
    let config = if config_path.exists() {
        let raw = fs::read_to_string(&config_path)
            .map_err(|e| format!("读取 `{}` 失败：{e}", config_path.display()))?;
        HelmdConfig::from_toml_str(&raw)
            .map_err(|e| format!("解析 `{}` 失败：{e}", config_path.display()))?
            .0
    } else {
        HelmdConfig::default()
    };

    let sock_path = PathBuf::from(&config.ipc.socket_path);
    let state_dir = sock_path
        .parent()
        .unwrap_or_else(|| Path::new("/dev/.helm"))
        .to_path_buf();
    fs::create_dir_all(&state_dir)
        .map_err(|e| format!("创建状态目录 `{}` 失败：{e}", state_dir.display()))?;
    // 克服 service.d 严格 umask（如 0077），允许白名单 APK 按路径遍历访问 helmd.sock，但不开放目录列举
    let _ = fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o711));

    // 1. 内核 flock 防止重复拉起多个 helmd 实例
    let _daemon_lock = FileLock::try_acquire(state_dir.join("helmd.lock"))
        .map_err(|e| format!("helmd 已在运行或锁获取失败：{e}"))?;

    // 2. 若由开机脚本以 --boot 拉起，先等待系统启动及 FBE 解密完成
    if boot_mode {
        wait_for_boot_and_fbe();
    }

    let state = Arc::new(Mutex::new(DaemonState::new(config.clone(), config_path)));
    {
        if let Ok(mut st) = state.lock() {
            st.record_log(
                LogChannel::Helmd,
                "INFO",
                format!("helmd 启动完成（boot_mode={boot_mode}）"),
            );
        }
    }

    // 3. 挂载自定义 hosts（若存在）
    sync_hosts_mount(
        Path::new(&config.paths.box_path)
            .join("clash/etc/hosts")
            .as_path(),
    );

    // 4. 提前绑定文件系统路径 Unix Domain Socket（禁用 Abstract Socket），缩短开机空窗期
    if sock_path.exists() {
        let _ = fs::remove_file(&sock_path);
    }
    let listener = UnixListener::bind(&sock_path)
        .map_err(|e| format!("绑定 UDS `{}` 失败：{e}", sock_path.display()))?;
    // 允许白名单 APK 进程 connect（最终由内核 SO_PEERCRED + 证书 SHA-256 严格鉴权）
    let _ = fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o666));
    // 打上 sepolicy.rule 声明的专属 mlstrustedobject 标签，突破 Android 17 MLS 沙盒隔离
    let _ = Command::new("/system/bin/chcon")
        .arg("u:object_r:helmd_socket:s0")
        .arg(&sock_path)
        .status();

    // 5. 异步拉起核心与防火墙，避免阻塞 UDS accept 导致开机首连掉入离线兜底模式
    let boot_state = Arc::clone(&state);
    thread::spawn(move || auto_start_if_enabled(&boot_state));

    // 6. 拉起统一事件监听线程（替代 4 路 inotifyd）
    let watch_state = Arc::clone(&state);
    let watch_paths = WatchPaths {
        module_dir: PathBuf::from("/data/adb/modules/Helm"),
        hosts_dir: PathBuf::from(&config.paths.box_path).join("clash/etc"),
        packages_dir: PathBuf::from("/data/system"),
        misc_net_dir: PathBuf::from("/data/misc/net"),
    };
    thread::spawn(move || run_event_watch_loop(watch_state, watch_paths));

    // 7. 拉起核心健康监督线程（崩溃最多退避重启 3 次，失败自动 disarm 防止断网锁死）
    let sup_state = Arc::clone(&state);
    thread::spawn(move || run_core_supervisor_loop(sup_state));

    // 8. 主循环接受 UDS 连接，先限流 + 入口前置鉴权，通过后再建立会话线程
    let active_conns = Arc::new(AtomicUsize::new(0));
    let shutdown_flag = state
        .lock()
        .map(|st| st.shutdown_flag())
        .unwrap_or_else(|_| Arc::new(AtomicBool::new(false)));

    for incoming in listener.incoming() {
        if shutdown_flag.load(Ordering::Acquire) {
            break;
        }
        match incoming {
            Ok(stream) => {
                if shutdown_flag.load(Ordering::Acquire) {
                    break;
                }
                let peer = match extract_peer_identity(&stream) {
                    Ok(p) => p,
                    Err(_) => continue,
                };
                // 并发连接数硬上限检查（防线程/FD 耗尽 DoS）
                let prev = active_conns.fetch_add(1, Ordering::AcqRel);
                if prev >= MAX_CONCURRENT_UDS_CONNS {
                    active_conns.fetch_sub(1, Ordering::AcqRel);
                    continue;
                }
                let conn_guard = ActiveConnGuard(Arc::clone(&active_conns));
                let conn_state = Arc::clone(&state);
                thread::spawn(move || {
                    let _guard = conn_guard;
                    // 入口前置鉴权：在读取对端任何字节或创建 writer 线程前拒绝未授权第三方 App
                    if authorize_peer_connection(&conn_state, &peer).is_err() {
                        return;
                    }
                    let _ = stream.set_write_timeout(Some(UDS_WRITE_TIMEOUT));
                    let _ = stream.set_read_timeout(Some(UDS_IDLE_READ_TIMEOUT));
                    if let Ok(reader) = stream.try_clone() {
                        serve_stream(reader, stream, peer, conn_state);
                    }
                });
            }
            Err(_) => {
                thread::sleep(Duration::from_millis(50));
            }
        }
    }

    // 优雅退出清理：停止核心、卸载防火墙规则并恢复 tether_offload=1，移除 UDS 文件
    if let Ok(mut st) = state.lock() {
        st.desired_running = false;
        let cfg = st.config.clone();
        if st.firewall.disable(&cfg).is_err() {
            st.firewall.rollback(&cfg);
        }
        let _ = st.core.stop();
        st.record_log(LogChannel::Helmd, "INFO", "helmd 已完成优雅停服与规则清理");
    }
    let _ = fs::remove_file(&sock_path);

    Ok(())
}

fn wait_for_boot_and_fbe() {
    for _ in 0..120 {
        let completed = Command::new("/system/bin/getprop")
            .arg("sys.boot_completed")
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "1")
            .unwrap_or(false);
        if completed && Path::new("/data/system/packages.list").exists() {
            // 优先使用 Android 17 只读属性判定 CE 存储已解密，免去每次开机写删 /sdcard 探针
            let ce_ready = Command::new("/system/bin/getprop")
                .arg("sys.user.0.ce_available")
                .output()
                .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "true")
                .unwrap_or(false);
            if ce_ready {
                return;
            }
            let probe = Path::new("/sdcard/Android/.HELM_FBE_PROBE");
            if fs::write(probe, b"").is_ok() {
                let _ = fs::remove_file(probe);
                return;
            }
        }
        thread::sleep(Duration::from_secs(1));
    }
}

fn auto_start_if_enabled(state: &Arc<Mutex<DaemonState>>) {
    // 阶段 1：短锁检查开关、落盘防呆配置并提取预检快照
    let (cfg_snapshot, clash_yaml) = {
        let Ok(mut st) = state.lock() else {
            return;
        };
        if st.is_manual_mode() || st.is_module_disabled() || st.switch_in_progress {
            st.record_log(
                LogChannel::Helmd,
                "INFO",
                "检测到 manual / disable 标记或正在切核，跳过自动拉起",
            );
            return;
        }

        let _ = st.dynamic_rule_store().ensure_rule_files_exist();
        if st.config.core.engine == CoreEngine::Meow && crate::rpc::config_requires_tun(&st.config)
        {
            st.record_log(
                LogChannel::Firewall,
                "WARN",
                "开机检测到 meow 核心配置了 MIXED/TUN，已自动回落为 TPROXY 防断网",
            );
            st.config.proxy.method = ProxyMethod::Tproxy;
            if st.config.proxy.mode == ProxyMode::Core {
                st.config.proxy.mode = ProxyMode::Blacklist;
            }
            let cfg_clone = st.config.clone();
            st.core.update_config(cfg_clone);
            let _ = st.persist_core_engine(CoreEngine::Meow);
        }
        if let Err(err) = st.sync_core_tun_for_firewall() {
            st.record_log(
                LogChannel::Firewall,
                "WARN",
                format!("开机预同步核心 TUN 配置告警：{err}"),
            );
        }
        (st.config.clone(), st.target_path(ConfigTarget::Clash))
    };

    // 阶段 2：锁外执行核心 `-t` 预检（耗时可达数秒，绝不阻塞 UDS 首连）
    let primary_engine = cfg_snapshot.core.engine;
    let fallback_engine = cfg_snapshot.core.fallback_engine;
    let preflight =
        |engine: CoreEngine| -> Result<bool, String> {
            let validator = MihomoValidator::from_config_for_engine(&cfg_snapshot, engine);
            let warnings = validator.validate(&clash_yaml)?;
            Ok(engine == CoreEngine::Meow
                && warnings.iter().any(|w| w == MEOW_REJECT_FALLBACK_WARNING))
        };

    let (chosen_engine, strip_reject, fallback_reason) = match preflight(primary_engine) {
        Ok(strip) => (primary_engine, strip, None),
        Err(first_err) if primary_engine != fallback_engine => {
            let reason = format!(
                "开机启动 {} 失败（{first_err}），自动回退至 {}",
                primary_engine.as_str(),
                fallback_engine.as_str()
            );
            match preflight(fallback_engine) {
                Ok(strip) => (fallback_engine, strip, Some(reason)),
                Err(fb_err) => {
                    if let Ok(mut st) = state.lock() {
                        st.record_log(LogChannel::Mihomo, "WARN", reason.clone());
                        st.config.core.engine = fallback_engine;
                        let cfg_clone = st.config.clone();
                        st.core.update_config(cfg_clone);
                        let _ = st.persist_core_engine(fallback_engine);
                        st.core_switch_state = "rolled_back".to_string();
                        st.emit_core_rolled_back(primary_engine, fallback_engine, reason);
                        st.record_log(
                            LogChannel::Mihomo,
                            "ERROR",
                            format!("开机启动核心失败：{fb_err}"),
                        );
                    }
                    return;
                }
            }
        }
        Err(err) => {
            if let Ok(mut st) = state.lock() {
                st.record_log(
                    LogChannel::Mihomo,
                    "ERROR",
                    format!("开机启动核心失败：{err}"),
                );
            }
            return;
        }
    };

    // 阶段 3：短锁执行已预检启动（若主引擎拉起仍失败且尚未回退，锁外预检备引擎后再短锁回退启动）
    let active_engine = chosen_engine;
    let mut started_api = {
        let Ok(mut st) = state.lock() else {
            return;
        };
        if st.is_manual_mode() || st.is_module_disabled() || st.switch_in_progress {
            return;
        }
        if let Some(reason) = fallback_reason.clone() {
            st.record_log(LogChannel::Mihomo, "WARN", reason.clone());
            st.config.core.engine = fallback_engine;
            let cfg_clone = st.config.clone();
            st.core.update_config(cfg_clone);
            let _ = st.persist_core_engine(fallback_engine);
            st.core_switch_state = "rolled_back".to_string();
            st.emit_core_rolled_back(primary_engine, fallback_engine, reason);
        }
        match st.core.start_prevalidated(strip_reject) {
            Ok(pid) => Ok((pid, st.core.api_client())),
            Err(e) => Err(e.to_string()),
        }
    };

    if let Err(first_start_err) = &started_api {
        if active_engine != fallback_engine {
            let reason = format!(
                "开机启动 {} 失败（{first_start_err}），自动回退至 {}",
                active_engine.as_str(),
                fallback_engine.as_str()
            );
            let fb_preflight = preflight(fallback_engine);
            if let Ok(mut st) = state.lock() {
                if st.is_manual_mode() || st.is_module_disabled() || st.switch_in_progress {
                    return;
                }
                st.record_log(LogChannel::Mihomo, "WARN", reason.clone());
                st.config.core.engine = fallback_engine;
                let cfg_clone = st.config.clone();
                st.core.update_config(cfg_clone);
                let _ = st.persist_core_engine(fallback_engine);
                st.core_switch_state = "rolled_back".to_string();
                st.emit_core_rolled_back(active_engine, fallback_engine, reason);
                started_api = match fb_preflight {
                    Ok(fb_strip) => st
                        .core
                        .start_prevalidated(fb_strip)
                        .map(|pid| (pid, st.core.api_client()))
                        .map_err(|e| e.to_string()),
                    Err(err) => Err(err),
                };
            }
        }
    }

    let (pid, api_client) = match started_api {
        Ok(pair) => pair,
        Err(e) => {
            if let Ok(mut st) = state.lock() {
                st.record_log(
                    LogChannel::Mihomo,
                    "ERROR",
                    format!("开机启动核心失败：{e}"),
                );
            }
            return;
        }
    };

    // 阶段 4：短锁登记核心运行态，然后锁外执行 1s 版本探活
    {
        let Ok(mut st) = state.lock() else {
            return;
        };
        st.desired_running = true;
        st.supervisor.record_healthy();
        st.emit_core_state(CoreState::Running, Some(pid));
        let engine_name = st.config.core.engine.as_str();
        st.record_log(
            LogChannel::Mihomo,
            "INFO",
            format!("开机自动启动核心 engine={engine_name} PID={pid}"),
        );
    }

    let probed_version = api_client
        .with_timeout(Duration::from_secs(1))
        .get_version()
        .ok()
        .and_then(|v| {
            v.get("version")
                .and_then(|s| s.as_str())
                .map(str::to_string)
        });

    // 阶段 5：短锁写入版本号并启用防火墙
    let Ok(mut st) = state.lock() else {
        return;
    };
    if let Some(ver) = probed_version {
        st.core_version = Some(ver);
    }
    if !st.desired_running
        || st.switch_in_progress
        || st.is_manual_mode()
        || st.is_module_disabled()
    {
        return;
    }
    let ctx = st.build_runtime_ctx();
    let cfg = st.config.clone();
    match st.firewall.enable(&cfg, &ctx) {
        Ok(out) => {
            st.emit_firewall_phase();
            for warn in &out.warnings {
                st.record_log(LogChannel::Firewall, "WARN", warn.clone());
            }
            st.record_log(
                LogChannel::Firewall,
                "INFO",
                format!(
                    "开机防火墙启用成功 method={}",
                    out.effective_method.as_str()
                ),
            );
        }
        Err(e) => {
            st.emit_firewall_phase();
            st.record_log(
                LogChannel::Firewall,
                "ERROR",
                format!("开机防火墙启用失败（已自动回滚）：{e}"),
            );
        }
    }
}

/// 仅当本机 IP 实际变更或网络配置目录（`net:`）发生切换时才清理活跃连接，
/// 避免蜂窝 IPv6 RA 周期续租无故踢断本机与热点长连接。
pub(crate) fn should_close_connections_on_network_change(ip_changed: bool, summary: &str) -> bool {
    ip_changed || summary.starts_with("net:")
}

fn run_event_watch_loop(state: Arc<Mutex<DaemonState>>, paths: WatchPaths) {
    let mut watcher = match EventWatcher::new(paths.clone()) {
        Ok(w) => {
            if let Ok(mut st) = state.lock() {
                st.record_log(
                    LogChannel::Watch,
                    "INFO",
                    format!(
                        "事件监听已启动（inotify=true, netlink_enabled={}）",
                        w.netlink_enabled()
                    ),
                );
            }
            w
        }
        Err(e) => {
            if let Ok(mut st) = state.lock() {
                st.record_log(
                    LogChannel::Watch,
                    "ERROR",
                    format!("事件监听初始化失败，watch 线程退出：{e}"),
                );
            }
            return;
        }
    };
    let mut debouncer = EventDebouncer::new(Duration::from_millis(300));

    loop {
        let poll_timeout = if debouncer.has_pending() {
            Duration::from_millis(100)
        } else {
            Duration::from_secs(5)
        };
        match watcher.poll_events(poll_timeout) {
            Ok(raw_events) => {
                let now = Instant::now();
                for ev in raw_events {
                    debouncer.push(ev, now);
                }
            }
            Err(_) => {
                // 避免持久错误导致忙转 100% CPU
                thread::sleep(Duration::from_millis(200));
            }
        }

        let ready = debouncer.drain_ready(Instant::now());
        for ev in ready {
            handle_watch_event(&state, &paths, ev);
        }
    }
}

fn handle_watch_event(state: &Arc<Mutex<DaemonState>>, paths: &WatchPaths, ev: WatchEvent) {
    match ev {
        WatchEvent::DisableFileChanged { disabled } => {
            let Ok(mut st) = state.lock() else { return };
            if st.is_manual_mode() {
                return;
            }
            if st.switch_in_progress {
                st.record_log(
                    LogChannel::Watch,
                    "WARN",
                    format!("双核切换进行中，跳过 disable 文件变更处理（disabled={disabled}）"),
                );
                return;
            }
            if disabled {
                st.record_log(
                    LogChannel::Watch,
                    "WARN",
                    "检测到 disable 标记创建，停用服务",
                );
                st.desired_running = false;
                let _ = st.core.stop();
                st.emit_core_state(CoreState::Stopped, None);
                let cfg = st.config.clone();
                let _ = st.firewall.disable(&cfg);
                st.wifi_bypassed = false;
                st.emit_firewall_phase();
            } else {
                st.record_log(
                    LogChannel::Watch,
                    "INFO",
                    "检测到 disable 标记移除，启用服务",
                );
                if let Ok(pid) = st.core.start() {
                    st.desired_running = true;
                    st.supervisor.record_healthy();
                    st.emit_core_state(CoreState::Running, Some(pid));
                    st.record_log(LogChannel::Mihomo, "INFO", format!("核心已启动 PID={pid}"));
                    let ctx = st.build_runtime_ctx();
                    let cfg = st.config.clone();
                    if let Ok(out) = st.firewall.enable(&cfg, &ctx) {
                        for warn in &out.warnings {
                            st.record_log(LogChannel::Firewall, "WARN", warn.clone());
                        }
                    }
                    st.emit_firewall_phase();
                }
            }
        }
        WatchEvent::HostsChanged { exists } => {
            let hosts_file = paths.hosts_dir.join("hosts");
            if exists {
                sync_hosts_mount(&hosts_file);
            } else {
                let _ = Command::new("/system/bin/umount")
                    .args(["-l", "/system/etc/hosts"])
                    .status();
            }
            if let Ok(mut st) = state.lock() {
                st.record_log(
                    LogChannel::Watch,
                    "INFO",
                    format!("hosts 文件变更（exists={exists}），已同步系统映射"),
                );
            }
        }
        WatchEvent::PackagesListChanged => {
            if let Ok(mut st) = state.lock() {
                st.reload_pkg_cache();
                st.record_log(
                    LogChannel::Watch,
                    "INFO",
                    "packages.list 变动，已刷新 UID 缓存",
                );
            }
        }
        WatchEvent::NetworkChanged { summary } => {
            let (api_client_opt, net_ctrl_cfg) = {
                let Ok(mut st) = state.lock() else { return };
                let (v4, v6) = st.firewall.sys().list_local_ips();
                let ip_changed = st.firewall.sync_local_ips(&v4, &v6, false).unwrap_or(false);
                let client = if !st.switch_in_progress
                    && st.desired_running
                    && should_close_connections_on_network_change(ip_changed, &summary)
                {
                    Some(st.core.api_client())
                } else {
                    None
                };
                let net_cfg = if !st.switch_in_progress
                    && st.config.network_control.enable
                    && !st.is_manual_mode()
                    && !st.is_module_disabled()
                {
                    Some(st.config.network_control.clone())
                } else {
                    None
                };
                (client, net_cfg)
            };

            // 锁外执行核心连接清理与 WiFi 状态探测（避免 dumpsys wifi / HTTP 阻塞全局锁）
            if let Some(client) = api_client_opt {
                if client.get_version().is_ok() {
                    let _ = client.close_all_connections();
                }
            }
            let wifi_opt = net_ctrl_cfg.as_ref().map(|_| probe_wifi_status());

            let Ok(mut st) = state.lock() else { return };
            if !st.switch_in_progress {
                if let (Some(net_cfg), Some(wifi)) = (net_ctrl_cfg, wifi_opt) {
                    match evaluate_network_policy(&net_cfg, &wifi) {
                        BypassDecision::AllowProxy => {
                            if st.wifi_bypassed {
                                if net_cfg.bypass_via_iptables {
                                    st.firewall.bypass_disable();
                                    st.wifi_bypassed = false;
                                } else {
                                    match st.core.start() {
                                        Ok(pid) => {
                                            st.emit_core_state(CoreState::Running, Some(pid));
                                            if st.firewall.gate_state()
                                                != helm_proto::GateState::Unknown
                                            {
                                                let _ = st.firewall.arm();
                                            }
                                            st.emit_firewall_phase();
                                            st.wifi_bypassed = false;
                                        }
                                        Err(e) => {
                                            st.record_log(
                                                LogChannel::Mihomo,
                                                "ERROR",
                                                format!("退出旁路恢复核心失败：{e}"),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                        BypassDecision::BypassByIptables => {
                            if !st.wifi_bypassed && st.firewall.bypass_enable().is_ok() {
                                st.wifi_bypassed = true;
                            }
                        }
                        BypassDecision::BypassByStopCore => {
                            if !st.wifi_bypassed {
                                let _ = st.core.stop();
                                st.emit_core_state(CoreState::Stopped, None);
                                if st.firewall.gate_state() != helm_proto::GateState::Unknown {
                                    let _ = st.firewall.disarm();
                                }
                                st.emit_firewall_phase();
                                st.wifi_bypassed = true;
                            }
                        }
                        BypassDecision::Disabled => {}
                    }
                }
            }

            let bypassed = st.wifi_bypassed;
            st.push_event(
                "network.changed",
                DaemonEventPayload::NetworkChanged {
                    summary,
                    wifi_bypassed: bypassed,
                },
            );
        }
    }
}

/// 处理 60s 切换观察期内的单次监督巡检结果。
/// 返回 `true` 表示已触发并完成自动回滚（调用方本轮跳过常规重启逻辑）。
pub(crate) fn process_observation_tick(st: &mut DaemonState, exited: bool, is_alive: bool) -> bool {
    let Some(obs) = st.observation_window.as_mut() else {
        return false;
    };

    if obs.started_at.elapsed() >= obs.duration {
        let engine_name = obs.active_engine.as_str();
        st.observation_window = None;
        st.record_log(
            LogChannel::Mihomo,
            "INFO",
            format!("新内核 {engine_name} 60s 观察期通过，已稳定运行"),
        );
        return false;
    }

    if exited {
        obs.crash_count = obs.crash_count.saturating_add(1);
    }
    if is_alive {
        obs.probe_fail_count = 0;
    } else {
        obs.probe_fail_count = obs.probe_fail_count.saturating_add(1);
    }

    if obs.crash_count < 2 && obs.probe_fail_count < 3 {
        return false;
    }

    let from = obs.active_engine;
    let to: CoreEngine = obs.fallback_engine;
    let reason = if obs.crash_count >= 2 {
        format!(
            "观察期内 {} 非预期崩溃 {} 次，自动回滚至 {}",
            from.as_str(),
            obs.crash_count,
            to.as_str()
        )
    } else {
        format!(
            "观察期内 {} 健康探针连续失败 {} 次，自动回滚至 {}",
            from.as_str(),
            obs.probe_fail_count,
            to.as_str()
        )
    };

    st.observation_window = None;
    let _ = st.core.stop();
    st.config.core.engine = to;
    let cfg_clone = st.config.clone();
    st.core.update_config(cfg_clone);
    let _ = st.persist_core_engine(to);
    st.core_switch_state = "rolled_back".to_string();
    st.core_version = None;
    st.supervisor.record_healthy();
    st.record_log(LogChannel::Mihomo, "ERROR", reason.clone());

    match st.core.start() {
        Ok(pid) => {
            st.desired_running = true;
            st.emit_core_state(CoreState::Running, Some(pid));
            if st.firewall.phase() == helm_proto::FirewallPhase::Ready {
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
                                "观察期回滚至 {} 后已同步重建防火墙规则（IPv6 DNS TPROXY -> {}）",
                                to.as_str(),
                                ipv6_dns_port
                            ),
                        );
                    }
                    Err(e) => {
                        st.emit_firewall_phase();
                        st.record_log(
                            LogChannel::Firewall,
                            "ERROR",
                            format!("观察期回滚至 {} 后重建防火墙规则失败：{e}", to.as_str()),
                        );
                    }
                }
            }
        }
        Err(e) => {
            st.record_log(
                LogChannel::Firewall,
                "ERROR",
                format!(
                    "观察期回滚拉起 {} 失败，执行 disarm() 防断网：{e}",
                    to.as_str()
                ),
            );
            st.desired_running = false;
            st.emit_core_state(CoreState::Degraded, None);
            if st.firewall.disarm().is_err() {
                let cfg = st.config.clone();
                st.firewall.rollback(&cfg);
            }
            st.emit_firewall_phase();
        }
    }
    st.emit_core_rolled_back(from, to, reason);
    true
}

fn run_core_supervisor_loop(state: Arc<Mutex<DaemonState>>) {
    loop {
        let sleep_dur = state
            .lock()
            .ok()
            .filter(|st| st.observation_window.is_some())
            .map(|_| Duration::from_secs(2))
            .unwrap_or_else(|| Duration::from_secs(10));
        thread::sleep(sleep_dur);
        let mut backoff: Option<Duration> = None;

        // 阶段 1：短锁检查预期状态、回收僵尸进程并提取探活客户端
        let (exited, probe_client) = {
            let Ok(mut st) = state.lock() else { continue };
            if st.switch_in_progress
                || !st.desired_running
                || st.wifi_bypassed
                || st.is_manual_mode()
                || st.is_module_disabled()
            {
                continue;
            }
            let exited = st.core.reap_if_exited();
            let status = st.core.status();
            let client = if status.state == CoreState::Running {
                Some(st.core.api_client())
            } else {
                None
            };
            (exited, client)
        };

        // 阶段 2：锁外执行 HTTP 探活，避免核心假死时持全局锁阻塞 5s
        let probed_version = probe_client.and_then(|client| {
            client.get_version().ok().map(|v| {
                v.get("version")
                    .and_then(|s| s.as_str())
                    .map(str::to_string)
            })
        });
        let is_alive = probed_version.is_some();

        // 阶段 3：短锁更新监督状态与 60s 观察期自动回滚
        if let Ok(mut st) = state.lock() {
            if st.switch_in_progress
                || !st.desired_running
                || st.wifi_bypassed
                || st.is_manual_mode()
                || st.is_module_disabled()
            {
                continue;
            }
            if let Some(Some(ver)) = probed_version {
                st.core_version = Some(ver);
            }
            if process_observation_tick(&mut st, exited, is_alive) {
                continue;
            }
            if is_alive {
                st.supervisor.record_healthy();
                continue;
            }

            match st.supervisor.record_failure() {
                Some(delay) => {
                    let fails = st.supervisor.consecutive_failures();
                    st.record_log(
                        LogChannel::Mihomo,
                        "WARN",
                        format!("检测到核心异常停止（第 {fails} 次），将在 {delay:?} 后尝试重启"),
                    );
                    backoff = Some(delay);
                }
                None => {
                    st.record_log(
                        LogChannel::Firewall,
                        "ERROR",
                        "核心连续崩溃超过 3 次，自动执行 disarm() 放行直连防止断网锁死",
                    );
                    st.desired_running = false;
                    st.emit_core_state(CoreState::Degraded, None);
                    if st.firewall.disarm().is_err() {
                        let cfg = st.config.clone();
                        st.firewall.rollback(&cfg);
                    }
                    st.emit_firewall_phase();
                }
            }
        }

        if let Some(delay) = backoff {
            thread::sleep(delay);
            if let Ok(mut st) = state.lock() {
                if !st.switch_in_progress
                    && st.desired_running
                    && !st.wifi_bypassed
                    && !st.is_manual_mode()
                    && !st.is_module_disabled()
                {
                    match st.core.restart() {
                        Ok(pid) => {
                            st.emit_core_state(CoreState::Running, Some(pid));
                            st.record_log(
                                LogChannel::Mihomo,
                                "INFO",
                                format!("监督器退避重启核心成功 PID={pid}"),
                            );
                        }
                        Err(e) => {
                            st.record_log(
                                LogChannel::Mihomo,
                                "ERROR",
                                format!("监督器退避重启核心失败：{e}"),
                            );
                        }
                    }
                }
            }
        }
    }
}

fn sync_hosts_mount(hosts_file: &Path) {
    if !hosts_file.exists() {
        return;
    }
    let _ = Command::new("/system/bin/umount")
        .args(["-l", "/system/etc/hosts"])
        .status();
    let _ = Command::new("/system/bin/mount")
        .args([
            "-o",
            "bind",
            &hosts_file.to_string_lossy(),
            "/system/etc/hosts",
        ])
        .status();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn network_changed_connection_close_gate_only_fires_on_ip_change_or_net_prefix() {
        assert!(!should_close_connections_on_network_change(
            false,
            "addr:rmnet_data2"
        ));
        assert!(!should_close_connections_on_network_change(
            false,
            "route:ra_renew"
        ));
        assert!(should_close_connections_on_network_change(
            true,
            "addr:rmnet_data2"
        ));
        assert!(should_close_connections_on_network_change(
            false,
            "net:misc_net"
        ));
        assert!(should_close_connections_on_network_change(
            true,
            "net:misc_net"
        ));
    }
}
