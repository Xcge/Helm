//! Helm 重构版单体二进制入口（multi-call：`helmd` 守护 + `helmctl` CLI）。
//!
//! 根据 `argv[0]` 文件名自动切换角色：
//! - `helmctl`：进入命令行控制与配置工具；
//! - `helmd`：默认进入守护进程入口（亦支持 `helmd ctl <subcommand...>` 显式调用 CLI）。

mod apk_cert;
mod auth;
mod daemon;
mod rpc;

use std::env;
use std::fs;
use std::io;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use helm_config::{
    audit_clash_config, extract_subscription_block, restore_subscription_block, ConfigTxManager,
    HelmdConfig, HelmdTomlValidator, NoopValidator, TxApplyOptions, DEFAULT_MAX_SNAPSHOTS,
    NET_ADMIN_GID,
};
use helm_net::{
    build_rule_plan, check_rules, AndroidSysOps, EffectiveMethod, FirewallEngine,
    FirewallRuntimeContext, IptablesRestoreBackend, IptablesSnapshot, NetStateDump,
    RouteRuleSnapshot,
};
use helm_proc::{FileLock, MihomoCore, ProxyCore};
use helm_proto::{caps, Request, DEFAULT_SOCKET_PATH, PROTO_VERSION};
use serde_json::{json, Value};

use crate::auth::PeerIdentity;
use crate::rpc::{call_uds_rpc, serve_stream, DaemonState};

const DAEMON_VERSION: &str = env!("CARGO_PKG_VERSION");
const DEFAULT_HELMD_TOML: &str = "/data/adb/helm/helmd.toml";

/// 加载指定路径或默认 `/data/adb/helm/helmd.toml`（默认路径不存在时回退内建默认值）。
fn load_config_or_default(explicit: Option<&Path>) -> Result<HelmdConfig, String> {
    if let Some(path) = explicit {
        let raw =
            fs::read_to_string(path).map_err(|e| format!("读取 `{}` 失败：{e}", path.display()))?;
        return HelmdConfig::from_toml_str(&raw)
            .map_err(|e| format!("解析 `{}` 失败：{e}", path.display()))
            .map(|(c, _)| c);
    }
    let default_path = Path::new(DEFAULT_HELMD_TOML);
    if default_path.exists() {
        let raw = fs::read_to_string(default_path)
            .map_err(|e| format!("读取 `{}` 失败：{e}", default_path.display()))?;
        return HelmdConfig::from_toml_str(&raw)
            .map_err(|e| format!("解析 `{}` 失败：{e}", default_path.display()))
            .map(|(c, _)| c);
    }
    Ok(HelmdConfig::default())
}

fn main() -> ExitCode {
    let args: Vec<String> = env::args().collect();
    let invoked_name = args
        .first()
        .and_then(|s| Path::new(s).file_name())
        .and_then(|s| s.to_str())
        .unwrap_or("helmd");

    let rest = if args.len() > 1 { &args[1..] } else { &[] };

    let result = if invoked_name == "helmctl" {
        run_ctl(rest)
    } else if matches!(rest.first().map(String::as_str), Some("ctl")) {
        run_ctl(&rest[1..])
    } else {
        run_daemon_entry(rest)
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("错误：{msg}");
            ExitCode::FAILURE
        }
    }
}

fn run_daemon_entry(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        None | Some("-h") | Some("--help") | Some("help") => {
            print_helmd_help();
            Ok(())
        }
        Some("-V") | Some("--version") | Some("version") => {
            cmd_version(&args[1..]);
            Ok(())
        }
        Some("daemon") => cmd_daemon(&args[1..]),
        Some(other) => Err(format!(
            "未知 helmd 子命令 `{other}`，请运行 `helmd --help` 查看帮助"
        )),
    }
}

fn run_ctl(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        None | Some("-h") | Some("--help") | Some("help") => {
            print_ctl_help();
            Ok(())
        }
        Some("-V") | Some("--version") | Some("version") => {
            cmd_version(&args[1..]);
            Ok(())
        }
        Some("status") => cmd_rpc_shortcut("status.get", &args[1..]),
        Some("shutdown") => cmd_rpc_shortcut("daemon.shutdown", &args[1..]),
        Some("rpc") => cmd_rpc_raw(&args[1..]),
        Some("rpc-stdio") => cmd_rpc_stdio(&args[1..]),
        Some("config") => cmd_config(&args[1..]),
        Some("firewall") => cmd_firewall(&args[1..]),
        Some("service") => cmd_service(&args[1..]),
        Some("emergency-clean") => cmd_emergency_clean(&args[1..]),
        Some(other) => Err(format!(
            "未知 helmctl 子命令 `{other}`，请运行 `helmctl --help` 查看帮助"
        )),
    }
}

fn cmd_version(args: &[String]) {
    let as_json = args.iter().any(|a| a == "--json");
    let capabilities = [
        caps::TX_CONFIG,
        caps::MIHOMO_PROXY,
        caps::UID_BLOCK,
        caps::WIFI_FILTER,
        caps::EVENTS_STREAM,
        caps::FIREWALL_GATE,
        caps::DYNAMIC_RULES,
        caps::GROUP_COMPAT,
        caps::UID_SYSTEM_FLAG,
        caps::CORE_SWITCH,
    ];
    if as_json {
        let payload = json!({
            "version": DAEMON_VERSION,
            "proto_ver": PROTO_VERSION,
            "socket_path": DEFAULT_SOCKET_PATH,
            "caps": capabilities,
        });
        println!("{payload}");
    } else {
        println!(
            "helmd/helmctl {} (proto v{}, socket: {})",
            DAEMON_VERSION, PROTO_VERSION, DEFAULT_SOCKET_PATH
        );
    }
}

fn cmd_config(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("init") => cmd_config_init(&args[1..]),
        Some("validate") => cmd_config_validate(&args[1..]),
        Some("bind-apk") => cmd_config_bind_apk(&args[1..]),
        Some("sub-extract") => cmd_config_sub_extract(&args[1..]),
        Some("sub-restore") => cmd_config_sub_restore(&args[1..]),
        None | Some("-h") | Some("--help") | Some("help") => {
            print_ctl_help();
            Ok(())
        }
        Some(other) => Err(format!("未知 config 子命令 `{other}`")),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BindApkOutcome {
    package: String,
    cert_sha256s: Vec<String>,
    changed: bool,
}

fn cmd_config_bind_apk(args: &[String]) -> Result<(), String> {
    let mut config_path = PathBuf::from("/data/adb/helm/helmd.toml");
    let mut positional_set = false;
    let mut package = "com.helm.app".to_string();
    let mut apk_path: Option<PathBuf> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--package" | "-p" => {
                i += 1;
                let p = args.get(i).ok_or("--package 需要提供 Android 应用包名")?;
                package = p.clone();
            }
            "--apk" => {
                i += 1;
                let p = args.get(i).ok_or("--apk 需要提供 APK 文件路径")?;
                apk_path = Some(PathBuf::from(p));
            }
            "--json" => as_json = true,
            arg if arg.starts_with('-') => return Err(format!("未知参数 `{arg}`")),
            arg => {
                if positional_set {
                    return Err(format!("多余的位置参数 `{arg}`"));
                }
                config_path = PathBuf::from(arg);
                positional_set = true;
            }
        }
        i += 1;
    }

    let outcome = bind_apk_into_config_file(&config_path, &package, apk_path.as_deref())?;
    if as_json {
        println!(
            "{}",
            json!({
                "package": outcome.package,
                "cert_sha256s": outcome.cert_sha256s,
                "changed": outcome.changed,
            })
        );
    } else if outcome.changed {
        println!(
            "已完成双因子绑定：package={}，certs={} -> {}",
            outcome.package,
            outcome.cert_sha256s.join(","),
            config_path.display()
        );
    } else {
        println!(
            "双因子绑定已就绪（无变更）：package={}，certs={}",
            outcome.package,
            outcome.cert_sha256s.join(",")
        );
    }
    Ok(())
}

fn bind_apk_into_config_file(
    config_path: &Path,
    package: &str,
    apk_path: Option<&Path>,
) -> Result<BindApkOutcome, String> {
    let pkg = package.trim();
    if pkg.is_empty()
        || !pkg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_'))
    {
        return Err(format!("非法 Android 应用包名：`{package}`"));
    }

    let raw = fs::read_to_string(config_path).map_err(|e| {
        format!(
            "读取 `{}` 失败（请先执行 helmctl config init）：{e}",
            config_path.display()
        )
    })?;
    let (mut cfg, _) = HelmdConfig::from_toml_str(&raw)
        .map_err(|e| format!("解析 `{}` 失败：{e}", config_path.display()))?;

    let raw_certs = if let Some(path) = apk_path {
        crate::apk_cert::extract_apk_cert_sha256s(path)?
    } else {
        let mut cache = crate::apk_cert::ApkCertCache::new();
        cache.get_cert_sha256s(pkg)?
    };

    let mut cert_sha256s = Vec::new();
    for raw_fp in raw_certs {
        if let Some(norm) = crate::apk_cert::normalize_sha256_hex(&raw_fp) {
            if !cert_sha256s.contains(&norm) {
                cert_sha256s.push(norm);
            }
        }
    }
    if cert_sha256s.is_empty() {
        return Err("未能从 APK 提取任何合法 v2/v3 签名证书 SHA-256 指纹".to_string());
    }

    let mut changed = false;
    if !cfg.ipc.allowed_apk_packages.iter().any(|p| p == pkg) {
        cfg.ipc.allowed_apk_packages.push(pkg.to_string());
        changed = true;
    }

    let existing_certs: Vec<String> = cfg
        .ipc
        .allowed_apk_cert_sha256
        .iter()
        .filter_map(|fp| crate::apk_cert::normalize_sha256_hex(fp))
        .collect();
    for fp in &cert_sha256s {
        if !existing_certs.contains(fp) {
            cfg.ipc.allowed_apk_cert_sha256.push(fp.clone());
            changed = true;
        }
    }

    if changed {
        let rendered = cfg
            .to_toml_string()
            .map_err(|e| format!("序列化更新后的 helmd.toml 失败：{e}"))?;
        let reason = format!("自动绑定 APK 双因子凭据: {pkg}");

        // 若守护正在运行且目标为默认 helmd.toml，优先通过 UDS `config.tx_apply` 写入并同步刷新守护内存白名单
        let mut applied_via_rpc = false;
        let sock_path = Path::new(DEFAULT_SOCKET_PATH);
        if config_path == Path::new(DEFAULT_HELMD_TOML) && sock_path.exists() {
            let params = json!({
                "target": "helmd",
                "content": rendered,
                "dry_run": false,
                "reason": reason,
            });
            if let Ok(resp) =
                call_uds_rpc(sock_path, &Request::new(1, "config.tx_apply", Some(params)))
            {
                if resp.error.is_none() {
                    applied_via_rpc = true;
                }
            }
        }

        if !applied_via_rpc {
            let snap_dir = config_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(".snapshots")
                .join("helmd");
            let tx = ConfigTxManager::new(config_path, snap_dir, DEFAULT_MAX_SNAPSHOTS)
                .with_permissions(0o640, Some(NET_ADMIN_GID));
            tx.apply(
                &rendered,
                &HelmdTomlValidator,
                TxApplyOptions {
                    dry_run: false,
                    expected_sha256: None,
                    reason: Some(reason),
                },
            )
            .map_err(|e| format!("原子写入 `{}` 失败：{e}", config_path.display()))?;
        }
    }

    Ok(BindApkOutcome {
        package: pkg.to_string(),
        cert_sha256s,
        changed,
    })
}

fn cmd_config_init(args: &[String]) -> Result<(), String> {
    let mut output_path = PathBuf::from("/data/adb/helm/helmd.toml");
    let mut force = false;
    let mut positional_set = false;

    for arg in args {
        match arg.as_str() {
            "--force" | "-f" => force = true,
            a if a.starts_with('-') => return Err(format!("未知参数 `{a}`")),
            a => {
                if positional_set {
                    return Err(format!("多余的位置参数 `{a}`"));
                }
                output_path = PathBuf::from(a);
                positional_set = true;
            }
        }
    }

    if output_path.exists() && !force {
        println!(
            "配置文件已存在，保留原样：{}（如需覆盖请加 --force）",
            output_path.display()
        );
        return Ok(());
    }

    let rendered = HelmdConfig::default()
        .to_toml_string()
        .map_err(|e| format!("序列化默认 helmd.toml 失败：{e}"))?;
    let snap_dir = output_path
        .parent()
        .unwrap_or_else(|| Path::new("."))
        .join(".snapshots")
        .join("helmd");
    let tx = ConfigTxManager::new(&output_path, snap_dir, DEFAULT_MAX_SNAPSHOTS)
        .with_permissions(0o640, Some(NET_ADMIN_GID));
    tx.apply(
        &rendered,
        &HelmdTomlValidator,
        TxApplyOptions {
            dry_run: false,
            expected_sha256: None,
            reason: Some("初始化默认 helmd.toml".to_string()),
        },
    )
    .map_err(|e| format!("初始化写入 `{}` 失败：{e}", output_path.display()))?;

    println!("已初始化默认配置 -> {}", output_path.display());
    Ok(())
}

fn cmd_config_validate(args: &[String]) -> Result<(), String> {
    let mut toml_path: Option<PathBuf> = None;
    let mut clash_path: Option<PathBuf> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--clash" => {
                i += 1;
                let p = args.get(i).ok_or("--clash 需要提供 config.yaml 路径")?;
                clash_path = Some(PathBuf::from(p));
            }
            "--json" => as_json = true,
            arg if arg.starts_with('-') => return Err(format!("未知参数 `{arg}`")),
            arg => {
                if toml_path.is_some() {
                    return Err(format!("多余的位置参数 `{arg}`"));
                }
                toml_path = Some(PathBuf::from(arg));
            }
        }
        i += 1;
    }

    let src = toml_path
        .ok_or("用法：helmctl config validate <helmd.toml> [--clash <config.yaml>] [--json]")?;
    let raw =
        fs::read_to_string(&src).map_err(|e| format!("读取 `{}` 失败：{e}", src.display()))?;
    let (cfg, warnings) = HelmdConfig::from_toml_str(&raw).map_err(|e| format!("校验失败：{e}"))?;

    let mut clash_findings = Vec::new();
    let mut port_mismatches = Vec::new();
    if let Some(cp) = clash_path {
        let yaml =
            fs::read_to_string(&cp).map_err(|e| format!("读取 `{}` 失败：{e}", cp.display()))?;
        let audit = audit_clash_config(&yaml);
        port_mismatches = audit.check_port_consistency(&cfg);
        clash_findings = audit.findings;
    }

    if as_json {
        println!(
            "{}",
            json!({
                "valid": true,
                "warnings": warnings,
                "clash_findings": clash_findings,
                "port_mismatches": port_mismatches,
            })
        );
    } else {
        println!("配置校验通过：{}", src.display());
        for w in &warnings {
            eprintln!("警告 [{}]：{}", w.code, w.message);
        }
        for f in &clash_findings {
            eprintln!("Clash 审计：{f}");
        }
        for m in &port_mismatches {
            eprintln!("端口不一致：{m}");
        }
    }

    Ok(())
}

fn cmd_config_sub_extract(args: &[String]) -> Result<(), String> {
    let mut input_path: Option<PathBuf> = None;
    let mut output_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--output" | "-o" => {
                i += 1;
                let p = args.get(i).ok_or("--output 需要提供备份输出路径")?;
                output_path = Some(PathBuf::from(p));
            }
            arg if arg.starts_with('-') => return Err(format!("未知参数 `{arg}`")),
            arg => input_path = Some(PathBuf::from(arg)),
        }
        i += 1;
    }

    let src = input_path
        .ok_or("用法：helmctl config sub-extract <config.yaml> [--output <backup.txt>]")?;
    let yaml =
        fs::read_to_string(&src).map_err(|e| format!("读取 `{}` 失败：{e}", src.display()))?;
    let block = extract_subscription_block(&yaml)
        .ok_or_else(|| format!("未在 `{}` 中找到订阅块锚点", src.display()))?;

    if let Some(dst) = output_path {
        if let Some(parent) = dst.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|e| e.to_string())?;
            }
        }
        fs::write(&dst, block).map_err(|e| format!("写入 `{}` 失败：{e}", dst.display()))?;
        println!("已提取订阅块 -> {}", dst.display());
    } else {
        print!("{block}");
    }
    Ok(())
}

fn cmd_config_sub_restore(args: &[String]) -> Result<(), String> {
    let mut target_path: Option<PathBuf> = None;
    let mut backup_path: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--backup" | "-b" => {
                i += 1;
                let p = args.get(i).ok_or("--backup 需要提供订阅块备份路径")?;
                backup_path = Some(PathBuf::from(p));
            }
            arg if arg.starts_with('-') => return Err(format!("未知参数 `{arg}`")),
            arg => target_path = Some(PathBuf::from(arg)),
        }
        i += 1;
    }

    let target = target_path
        .ok_or("用法：helmctl config sub-restore <target_config.yaml> --backup <backup.txt>")?;
    let backup = backup_path
        .ok_or("用法：helmctl config sub-restore <target_config.yaml> --backup <backup.txt>")?;

    let target_yaml = fs::read_to_string(&target)
        .map_err(|e| format!("读取 `{}` 失败：{e}", target.display()))?;
    let backup_block = fs::read_to_string(&backup)
        .map_err(|e| format!("读取 `{}` 失败：{e}", backup.display()))?;

    let restored = restore_subscription_block(&target_yaml, &backup_block)
        .map_err(|e| format!("回填订阅块失败：{e}"))?;

    let parent = target.parent().unwrap_or_else(|| Path::new("."));
    let snap_root = if parent.file_name().and_then(|n| n.to_str()) == Some("clash") {
        parent.parent().unwrap_or(parent)
    } else {
        parent
    };
    let snap_dir = snap_root.join(".snapshots").join("clash");
    let tx = ConfigTxManager::new(&target, snap_dir, DEFAULT_MAX_SNAPSHOTS)
        .with_permissions(0o640, Some(NET_ADMIN_GID));
    tx.apply(
        &restored,
        &NoopValidator,
        TxApplyOptions {
            dry_run: false,
            expected_sha256: None,
            reason: Some("回填订阅配置块".to_string()),
        },
    )
    .map_err(|e| format!("原子写回 `{}` 失败：{e}", target.display()))?;

    println!("已无损回填订阅块 -> {}", target.display());
    Ok(())
}

fn cmd_firewall(args: &[String]) -> Result<(), String> {
    match args.first().map(String::as_str) {
        Some("render") => cmd_firewall_render(&args[1..]),
        Some("check-dump") => cmd_firewall_check_dump(&args[1..]),
        Some("enable") => cmd_rpc_shortcut("firewall.enable", &args[1..]),
        Some("disable") => cmd_rpc_shortcut("firewall.disable", &args[1..]),
        Some("renew") => cmd_rpc_shortcut("firewall.renew", &args[1..]),
        Some("arm") => cmd_rpc_shortcut("firewall.arm", &args[1..]),
        Some("disarm") => cmd_rpc_shortcut("firewall.disarm", &args[1..]),
        Some("check") => cmd_rpc_shortcut("firewall.check", &args[1..]),
        Some("check-fast") => cmd_rpc_shortcut("firewall.check_fast", &args[1..]),
        Some("check-clean") => cmd_rpc_shortcut("firewall.check_clean", &args[1..]),
        Some("repair") => cmd_rpc_shortcut("firewall.repair", &args[1..]),
        Some("sync-local-ips") => cmd_rpc_shortcut("firewall.sync_local_ips", &args[1..]),
        Some("bypass-enable") => cmd_rpc_shortcut("firewall.bypass_enable", &args[1..]),
        Some("bypass-disable") => cmd_rpc_shortcut("firewall.bypass_disable", &args[1..]),
        None | Some("-h") | Some("--help") | Some("help") => {
            print_ctl_help();
            Ok(())
        }
        Some(other) => Err(format!("未知 firewall 子命令 `{other}`")),
    }
}

fn cmd_daemon(args: &[String]) -> Result<(), String> {
    let mut config_path = PathBuf::from("/data/adb/helm/helmd.toml");
    let mut boot_mode = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" | "-c" => {
                i += 1;
                config_path = PathBuf::from(args.get(i).ok_or("--config 需要提供路径")?);
            }
            "--boot" => boot_mode = true,
            arg => return Err(format!("未知 daemon 参数 `{arg}`")),
        }
        i += 1;
    }
    daemon::run_daemon(config_path, boot_mode)
}

fn cmd_rpc_shortcut(method: &str, args: &[String]) -> Result<(), String> {
    let sock_path = extract_socket_arg(args)?;
    let resp = call_uds_rpc(&sock_path, &Request::new(1, method, None))?;
    print_rpc_response(resp)
}

fn cmd_rpc_raw(args: &[String]) -> Result<(), String> {
    let Some(method) = args.first() else {
        return Err("用法：helmctl rpc <method> [json_params] [--socket <path>]".to_string());
    };
    let mut sock_path = PathBuf::from(DEFAULT_SOCKET_PATH);
    let mut raw_params: Option<String> = None;
    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--socket" | "-s" => {
                i += 1;
                sock_path = PathBuf::from(args.get(i).ok_or("--socket 需要提供路径")?);
            }
            arg => raw_params = Some(arg.to_string()),
        }
        i += 1;
    }

    let params: Option<Value> = match raw_params {
        Some(s) => Some(serde_json::from_str(&s).map_err(|e| format!("JSON 参数解析失败：{e}"))?),
        None => None,
    };
    let resp = call_uds_rpc(&sock_path, &Request::new(1, method.as_str(), params))?;
    print_rpc_response(resp)
}

fn cmd_rpc_stdio(args: &[String]) -> Result<(), String> {
    let sock_path = extract_socket_arg(args)?;
    if sock_path.exists() {
        // 桥接模式：将 stdin/stdout 透明全双工转发至正在运行的 helmd.sock
        // 注意：不能用 io::copy 直接写入 stdout()，因为 Rust Stdout 是行缓冲的 LineWriter，
        // 长度前缀二进制帧不含换行符，必须逐块写完后立即 flush()。
        let mut upstream_w = UnixStream::connect(&sock_path)
            .map_err(|e| format!("连接 `{}` 失败：{e}", sock_path.display()))?;
        let mut upstream_r = upstream_w
            .try_clone()
            .map_err(|e| format!("克隆 UDS 句柄失败：{e}"))?;

        let t = thread::spawn(move || {
            use std::io::{Read as _, Write as _};
            let mut stdin = io::stdin().lock();
            let mut buf = [0u8; 8192];
            while let Ok(n) = stdin.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if upstream_w.write_all(&buf[..n]).is_err() || upstream_w.flush().is_err() {
                    break;
                }
            }
            let _ = upstream_w.shutdown(std::net::Shutdown::Write);
        });

        {
            use std::io::{Read as _, Write as _};
            let mut stdout = io::stdout().lock();
            let mut buf = [0u8; 8192];
            while let Ok(n) = upstream_r.read(&mut buf) {
                if n == 0 {
                    break;
                }
                if stdout.write_all(&buf[..n]).is_err() || stdout.flush().is_err() {
                    break;
                }
            }
        }
        let _ = t.join();
        Ok(())
    } else {
        // 离线兜底模式：守护未运行时仍可通过 stdio 直接服务配置读写与回滚
        let cfg_path = PathBuf::from("/data/adb/helm/helmd.toml");
        let cfg = fs::read_to_string(&cfg_path)
            .ok()
            .and_then(|s| HelmdConfig::from_toml_str(&s).ok().map(|(c, _)| c))
            .unwrap_or_default();
        let mut offline_state = DaemonState::new(cfg, cfg_path);
        offline_state.offline_mode = true;
        let state = Arc::new(Mutex::new(offline_state));
        serve_stream(io::stdin(), io::stdout(), PeerIdentity::local_root(), state);
        Ok(())
    }
}

fn extract_socket_arg(args: &[String]) -> Result<PathBuf, String> {
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--socket" || args[i] == "-s" {
            i += 1;
            let p = args.get(i).ok_or("--socket 需要提供路径")?;
            return Ok(PathBuf::from(p));
        }
        i += 1;
    }
    Ok(PathBuf::from(DEFAULT_SOCKET_PATH))
}

fn print_rpc_response(resp: helm_proto::Response) -> Result<(), String> {
    if let Some(err) = resp.error {
        println!("{}", json!({ "error": err }));
        return Err(format!("[{}] {}", err.code.as_str(), err.message));
    }
    if let Some(res) = resp.result {
        println!("{res}");
    }
    Ok(())
}

fn cmd_firewall_render(args: &[String]) -> Result<(), String> {
    let mut cfg_path: Option<PathBuf> = None;
    let mut only_v4 = false;
    let mut only_v6 = false;
    let mut core_uid: u32 = 0;
    let mut core_gid: u32 = 3005;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--v4" => only_v4 = true,
            "--v6" => only_v6 = true,
            "--uid" => {
                i += 1;
                core_uid = args
                    .get(i)
                    .ok_or("--uid 需要整数")?
                    .parse()
                    .map_err(|e| format!("非法 --uid：{e}"))?;
            }
            "--gid" => {
                i += 1;
                core_gid = args
                    .get(i)
                    .ok_or("--gid 需要整数")?
                    .parse()
                    .map_err(|e| format!("非法 --gid：{e}"))?;
            }
            arg if arg.starts_with('-') => return Err(format!("未知参数 `{arg}`")),
            arg => cfg_path = Some(PathBuf::from(arg)),
        }
        i += 1;
    }

    let cfg = load_config_or_default(cfg_path.as_deref())?;

    let ctx = FirewallRuntimeContext {
        core_uid_gid: Some((core_uid, core_gid)),
        ..Default::default()
    };
    let plan = build_rule_plan(&cfg, EffectiveMethod::from(cfg.proxy.method), &ctx);

    let show_v4 = !only_v6 || only_v4;
    let show_v6 = !only_v4 || only_v6;

    if show_v4 {
        println!("# === IPv4 iptables-restore --noflush ===");
        print!("{}", plan.v4.render());
    }
    if show_v6 {
        println!("# === IPv6 ip6tables-restore --noflush ===");
        print!("{}", plan.v6.render());
    }
    Ok(())
}

fn cmd_firewall_check_dump(args: &[String]) -> Result<(), String> {
    let mut cfg_path: Option<PathBuf> = None;
    let mut v4_save: Option<PathBuf> = None;
    let mut v6_save: Option<PathBuf> = None;
    let mut ip_rule: Option<PathBuf> = None;
    let mut ip_route: Option<PathBuf> = None;
    let mut as_json = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--v4-save" => {
                i += 1;
                v4_save = Some(PathBuf::from(args.get(i).ok_or("--v4-save 需要路径")?));
            }
            "--v6-save" => {
                i += 1;
                v6_save = Some(PathBuf::from(args.get(i).ok_or("--v6-save 需要路径")?));
            }
            "--ip-rule" => {
                i += 1;
                ip_rule = Some(PathBuf::from(args.get(i).ok_or("--ip-rule 需要路径")?));
            }
            "--ip-route" => {
                i += 1;
                ip_route = Some(PathBuf::from(args.get(i).ok_or("--ip-route 需要路径")?));
            }
            "--json" => as_json = true,
            arg if arg.starts_with('-') => return Err(format!("未知参数 `{arg}`")),
            arg => cfg_path = Some(PathBuf::from(arg)),
        }
        i += 1;
    }

    let cfg = load_config_or_default(cfg_path.as_deref())?;

    let v4_text = v4_save
        .map(|p| fs::read_to_string(&p).map_err(|e| format!("读取 `{}` 失败：{e}", p.display())))
        .transpose()?
        .unwrap_or_default();
    let v6_text = v6_save
        .map(|p| fs::read_to_string(&p).map_err(|e| format!("读取 `{}` 失败：{e}", p.display())))
        .transpose()?
        .unwrap_or_default();
    let rule_text = ip_rule
        .map(|p| fs::read_to_string(&p).map_err(|e| format!("读取 `{}` 失败：{e}", p.display())))
        .transpose()?
        .unwrap_or_default();
    let route_text = ip_route
        .map(|p| fs::read_to_string(&p).map_err(|e| format!("读取 `{}` 失败：{e}", p.display())))
        .transpose()?
        .unwrap_or_default();

    let dump = NetStateDump {
        v4: IptablesSnapshot::parse(&v4_text),
        v6: IptablesSnapshot::parse(&v6_text),
        routes: RouteRuleSnapshot {
            v4_rules: rule_text.clone(),
            v6_rules: rule_text,
            v4_table_2024: route_text.clone(),
            v6_table_2024: route_text,
        },
        tun_device_present: false,
    };

    let report = check_rules(&cfg, EffectiveMethod::from(cfg.proxy.method), &dump);
    if as_json {
        println!(
            "{}",
            json!({
                "ok": report.ok,
                "issues": report.issues,
            })
        );
    } else if report.ok {
        println!("快照巡检通过。");
    } else {
        return Err(format!(
            "快照巡检未通过，缺失项：{}",
            report.issues.join(", ")
        ));
    }
    Ok(())
}

fn cmd_service(args: &[String]) -> Result<(), String> {
    let action = args.first().map(String::as_str).unwrap_or("help");
    let mut cfg_path: Option<PathBuf> = None;
    let mut as_json = false;
    let mut direct = false;

    for arg in args.iter().skip(1) {
        if arg == "--json" {
            as_json = true;
        } else if arg == "--direct" {
            direct = true;
        } else if !arg.starts_with('-') {
            cfg_path = Some(PathBuf::from(arg));
        }
    }

    // 当 helmd 正在运行且未显式指定 --direct 时，优先走 UDS RPC，避免与守护进程锁分裂竞争
    if !direct && Path::new(DEFAULT_SOCKET_PATH).exists() {
        let rpc_method = match action {
            "start" => Some("service.start"),
            "stop" => Some("service.stop"),
            "restart" => Some("service.restart"),
            "status" => Some("status.get"),
            _ => None,
        };
        if let Some(method) = rpc_method {
            return cmd_rpc_shortcut(method, &args[1..]);
        }
    }

    let cfg = load_config_or_default(cfg_path.as_deref())?;

    let lock_path = PathBuf::from(&cfg.paths.run_path).join("service.lock");
    let mut core = MihomoCore::new(cfg);

    match action {
        "start" => {
            let _lock = FileLock::acquire_with_timeout(&lock_path, Duration::from_secs(15))
                .map_err(|e| e.to_string())?;
            let pid = core.start().map_err(|e| e.to_string())?;
            if as_json {
                println!("{}", json!({ "status": "started", "pid": pid }));
            } else {
                println!("核心已启动（PID: {pid}）");
            }
            Ok(())
        }
        "stop" => {
            let _lock = FileLock::acquire_with_timeout(&lock_path, Duration::from_secs(15))
                .map_err(|e| e.to_string())?;
            core.stop().map_err(|e| e.to_string())?;
            if as_json {
                println!("{}", json!({ "status": "stopped" }));
            } else {
                println!("核心已停止");
            }
            Ok(())
        }
        "restart" => {
            let _lock = FileLock::acquire_with_timeout(&lock_path, Duration::from_secs(15))
                .map_err(|e| e.to_string())?;
            let pid = core.restart().map_err(|e| e.to_string())?;
            if as_json {
                println!("{}", json!({ "status": "restarted", "pid": pid }));
            } else {
                println!("核心已重启（PID: {pid}）");
            }
            Ok(())
        }
        "status" => {
            let st = core.status();
            if as_json {
                println!(
                    "{}",
                    json!({
                        "state": st.state,
                        "pid": st.pid,
                        "uid_gid": st.uid_gid,
                        "rss_kb": st.rss_kb,
                        "controller_ready": st.controller_ready,
                    })
                );
            } else {
                println!(
                    "状态: {:?} | PID: {:?} | UID/GID: {:?} | RSS(KB): {:?} | UDS就绪: {}",
                    st.state, st.pid, st.uid_gid, st.rss_kb, st.controller_ready
                );
            }
            Ok(())
        }
        "close-connections" => {
            core.api_client()
                .close_all_connections()
                .map_err(|e| e.to_string())?;
            println!("已清理所有活跃连接");
            Ok(())
        }
        "help" | "-h" | "--help" => {
            print_ctl_help();
            Ok(())
        }
        other => Err(format!("未知 service 子命令 `{other}`")),
    }
}

fn cmd_emergency_clean(args: &[String]) -> Result<(), String> {
    let cfg = load_config_or_default(args.first().map(Path::new))?;

    let mut engine = FirewallEngine::new(IptablesRestoreBackend, AndroidSysOps);
    let report = engine
        .emergency_clean(&cfg)
        .map_err(|e| format!("紧急清理执行失败：{e}"))?;
    if report.ok {
        println!("紧急清理完成，规则已清零且已恢复 tether_offload 与 IPv6 RA。");
        Ok(())
    } else {
        Err(format!("紧急清理后仍有残留：{}", report.issues.join(", ")))
    }
}

fn print_helmd_help() {
    println!(
        "helmd {} - Helm Rust 核心守护与控制工具\n\
         \n\
         用法：\n\
         \thelmd daemon [--config <helmd.toml>] [--boot]\n\
         \thelmd ctl <subcommand...>        以 CLI 模式执行 helmctl 命令\n\
         \thelmd version [--json]           显示版本与协议信息",
        DAEMON_VERSION
    );
}

fn print_ctl_help() {
    println!(
        "helmctl {} - Helm 命令行控制与配置工具\n\
         \n\
         用法：\n\
         \thelmctl version [--json]\n\
         \thelmctl status [--socket <path>]\n\
         \thelmctl rpc <method> [json_params] [--socket <path>]\n\
         \thelmctl rpc-stdio [--socket <path>]\n\
         \thelmctl config init [helmd.toml] [--force]\n\
         \thelmctl config validate <helmd.toml> [--clash <config.yaml>] [--json]\n\
         \thelmctl config bind-apk [helmd.toml] --package <pkg> [--apk <apk_path>] [--json]\n\
         \thelmctl config sub-extract <config.yaml> [--output <backup.txt>]\n\
         \thelmctl config sub-restore <config.yaml> --backup <backup.txt>\n\
         \thelmctl firewall {{enable|disable|renew|arm|disarm|check|check-fast|check-clean|repair|sync-local-ips|bypass-enable|bypass-disable}}\n\
         \thelmctl firewall render [helmd.toml] [--v4|--v6] [--uid 0 --gid 3005]\n\
         \thelmctl firewall check-dump [helmd.toml] --v4-save <file> [--v6-save <file>] [--json]\n\
         \thelmctl service {{start|stop|restart|status|close-connections}} [helmd.toml] [--json]\n\
         \thelmctl emergency-clean [helmd.toml]",
        DAEMON_VERSION
    );
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::*;
    use crate::apk_cert::build_synthetic_signed_apk;

    #[test]
    fn bind_apk_writes_dual_factor_atomically_and_is_idempotent() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("helmd.toml");
        let apk_path = dir.path().join("Helm.apk");

        let default_toml = HelmdConfig::default().to_toml_string().unwrap();
        fs::write(&cfg_path, default_toml).unwrap();
        fs::write(
            &apk_path,
            build_synthetic_signed_apk(0x7109_871a, b"HELM-PERSONAL-RELEASE-CERT"),
        )
        .unwrap();

        let first = bind_apk_into_config_file(&cfg_path, "com.helm.app", Some(&apk_path))
            .expect("首次双因子绑定应成功");
        assert!(first.changed);
        assert_eq!(first.package, "com.helm.app");
        assert_eq!(first.cert_sha256s.len(), 1);

        let updated_raw = fs::read_to_string(&cfg_path).unwrap();
        let (updated_cfg, _) = HelmdConfig::from_toml_str(&updated_raw).unwrap();
        assert_eq!(updated_cfg.ipc.allowed_apk_packages, vec!["com.helm.app"]);
        assert_eq!(updated_cfg.ipc.allowed_apk_cert_sha256, first.cert_sha256s);

        // 重复绑定必须完全幂等
        let second = bind_apk_into_config_file(&cfg_path, "com.helm.app", Some(&apk_path))
            .expect("重复绑定应幂等成功");
        assert!(!second.changed);
        assert_eq!(second.cert_sha256s, first.cert_sha256s);

        // 增量绑定第二个包名时保留已有白名单
        let apk2_path = dir.path().join("Helm2.apk");
        fs::write(
            &apk2_path,
            build_synthetic_signed_apk(0xf053_68c0, b"HELM-SECOND-CERT"),
        )
        .unwrap();
        let third = bind_apk_into_config_file(&cfg_path, "com.helm.alt", Some(&apk2_path))
            .expect("增量绑定应成功");
        assert!(third.changed);
        let merged_raw = fs::read_to_string(&cfg_path).unwrap();
        let (merged_cfg, _) = HelmdConfig::from_toml_str(&merged_raw).unwrap();
        assert_eq!(
            merged_cfg.ipc.allowed_apk_packages,
            vec!["com.helm.app", "com.helm.alt"]
        );
        assert_eq!(merged_cfg.ipc.allowed_apk_cert_sha256.len(), 2);

        // 非法未签名 APK 必须拒绝且不破坏现有配置
        let bad_apk = dir.path().join("bad.apk");
        fs::write(&bad_apk, b"not-a-signed-apk").unwrap();
        assert!(bind_apk_into_config_file(&cfg_path, "com.helm.bad", Some(&bad_apk)).is_err());
        let after_bad_raw = fs::read_to_string(&cfg_path).unwrap();
        let (after_bad_cfg, _) = HelmdConfig::from_toml_str(&after_bad_raw).unwrap();
        assert_eq!(
            after_bad_cfg.ipc.allowed_apk_packages,
            vec!["com.helm.app", "com.helm.alt"]
        );
    }
}
