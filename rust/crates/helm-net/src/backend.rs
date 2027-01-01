//! 防火墙后端（`FirewallBackend`）与系统网络原语（`SysNetOps`）抽象及 Android 生产实现。
//!
//! - 一期默认实现 [`IptablesRestoreBackend`]：通过匿名管道直喂 `/system/bin/iptables-restore --noflush --wait`；
//! - `NftablesBackend` 预留为 [`FirewallBackend`] 的后续扩展实现（Android 17 GKI 6.1 实机无 `nft`）。

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

use ipnet::{Ipv4Net, Ipv6Net};
use thiserror::Error;

use crate::inspect::RouteRuleSnapshot;
use crate::plan::{IpFamily, FWMARK_PAIR_DEC, ROUTE_TABLE_ID, TUN_BYPASS_FWMARK_HEX};

const SYS_IPTABLES: &str = "/system/bin/iptables";
const SYS_IP6TABLES: &str = "/system/bin/ip6tables";
const SYS_IPTABLES_RESTORE: &str = "/system/bin/iptables-restore";
const SYS_IP6TABLES_RESTORE: &str = "/system/bin/ip6tables-restore";
const SYS_IPTABLES_SAVE: &str = "/system/bin/iptables-save";
const SYS_IP6TABLES_SAVE: &str = "/system/bin/ip6tables-save";
const SYS_IP: &str = "/system/bin/ip";
const SYS_NDC: &str = "/system/bin/ndc";

/// 防火墙与系统网络操作错误。
#[derive(Debug, Error)]
pub enum NetError {
    #[error("执行系统命令 `{cmd}` 失败：{message}")]
    CommandFailed { cmd: String, message: String },

    #[error("拒绝执行危险的全局清空操作：{0}")]
    UnsafeFlushRejected(String),

    #[error("防火墙规则构建后自检失败：{0}")]
    CheckFailed(String),

    #[error("门控链未就绪，需回退完整重建或卸载")]
    GateNotReady,

    #[error("文件/I/O 错误：{0}")]
    Io(#[from] std::io::Error),
}

/// 防火墙规则下发与查询后端抽象（便于替换 `NftablesBackend` 与单元测试 Mock）。
pub trait FirewallBackend {
    /// 通过管道原子提交 `iptables-restore --noflush --wait` 批处理脚本。
    fn apply_restore(&self, family: IpFamily, script: &str) -> Result<(), NetError>;

    /// 读取 `iptables-save` / `ip6tables-save` 当前全量快照文本。
    fn dump_save(&self, family: IpFamily) -> Result<String, NetError>;

    /// 执行单条受控 `iptables` / `ip6tables` 命令（仅允许精确链操作，禁止无链名 `-F`）。
    fn run_iptables(&self, family: IpFamily, args: &[String]) -> Result<(), NetError>;

    /// 探测内核是否支持 `TPROXY` target。
    fn probe_tproxy_support(&self) -> bool;
}

/// Android 生产后端：管道直喂 `/system/bin/iptables-restore --noflush --wait`。
#[derive(Debug, Default, Clone, Copy)]
pub struct IptablesRestoreBackend;

impl FirewallBackend for IptablesRestoreBackend {
    fn apply_restore(&self, family: IpFamily, script: &str) -> Result<(), NetError> {
        if script.trim().is_empty() {
            return Ok(());
        }
        let bin = match family {
            IpFamily::V4 => SYS_IPTABLES_RESTORE,
            IpFamily::V6 => SYS_IP6TABLES_RESTORE,
        };
        let mut child = Command::new(bin)
            .args(["--noflush", "--wait=20"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| NetError::CommandFailed {
                cmd: bin.to_string(),
                message: e.to_string(),
            })?;

        let write_res = if let Some(mut stdin) = child.stdin.take() {
            stdin.write_all(script.as_bytes())
        } else {
            Ok(())
        };

        // 即使写 stdin 遭遇 BrokenPipe 也必须先回收子进程并提取真实 stderr，防止僵尸子进程泄漏
        let output = child.wait_with_output()?;
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
            return Err(NetError::CommandFailed {
                cmd: format!("{bin} --noflush --wait=20"),
                message: if stderr.is_empty() {
                    format!("exit={}", output.status)
                } else {
                    stderr
                },
            });
        }
        write_res?;
        Ok(())
    }

    fn dump_save(&self, family: IpFamily) -> Result<String, NetError> {
        let bin = match family {
            IpFamily::V4 => SYS_IPTABLES_SAVE,
            IpFamily::V6 => SYS_IP6TABLES_SAVE,
        };
        let output = Command::new(bin)
            .output()
            .map_err(|e| NetError::CommandFailed {
                cmd: bin.to_string(),
                message: e.to_string(),
            })?;
        if !output.status.success() {
            return Err(NetError::CommandFailed {
                cmd: bin.to_string(),
                message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }

    fn run_iptables(&self, family: IpFamily, args: &[String]) -> Result<(), NetError> {
        ensure_no_unscoped_flush(args)?;
        let bin = match family {
            IpFamily::V4 => SYS_IPTABLES,
            IpFamily::V6 => SYS_IP6TABLES,
        };
        let output = Command::new(bin)
            .args(["-w", "20"])
            .args(args)
            .output()
            .map_err(|e| NetError::CommandFailed {
                cmd: bin.to_string(),
                message: e.to_string(),
            })?;
        if !output.status.success() {
            return Err(NetError::CommandFailed {
                cmd: format!("{bin} {}", args.join(" ")),
                message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
            });
        }
        Ok(())
    }

    fn probe_tproxy_support(&self) -> bool {
        // 使用未挂载的孤立临时链探测 xt_TPROXY，避免向生产 PREROUTING 插入全量规则导致瞬断或残留
        let probe_chain = "HELM_TPROXY_PROBE";
        let _ = self.run_iptables(
            IpFamily::V4,
            &[
                "-t".into(),
                "mangle".into(),
                "-F".into(),
                probe_chain.into(),
            ],
        );
        let _ = self.run_iptables(
            IpFamily::V4,
            &[
                "-t".into(),
                "mangle".into(),
                "-X".into(),
                probe_chain.into(),
            ],
        );
        if self
            .run_iptables(
                IpFamily::V4,
                &[
                    "-t".into(),
                    "mangle".into(),
                    "-N".into(),
                    probe_chain.into(),
                ],
            )
            .is_err()
        {
            return false;
        }

        let add_args: Vec<String> = [
            "-t",
            "mangle",
            "-A",
            probe_chain,
            "-p",
            "tcp",
            "-j",
            "TPROXY",
            "--on-port",
            "1234",
            "--tproxy-mark",
            "1",
        ]
        .into_iter()
        .map(str::to_string)
        .collect();

        let supported = self.run_iptables(IpFamily::V4, &add_args).is_ok();
        let _ = self.run_iptables(
            IpFamily::V4,
            &[
                "-t".into(),
                "mangle".into(),
                "-F".into(),
                probe_chain.into(),
            ],
        );
        let _ = self.run_iptables(
            IpFamily::V4,
            &[
                "-t".into(),
                "mangle".into(),
                "-X".into(),
                probe_chain.into(),
            ],
        );
        supported
    }
}

/// 严格拦截任何无链名的 `iptables -F` / `--flush` 调用（安全红线）。
pub(crate) fn ensure_no_unscoped_flush(args: &[String]) -> Result<(), NetError> {
    for (idx, tok) in args.iter().enumerate() {
        if tok == "-F" || tok == "--flush" {
            let next = args.get(idx + 1).map(String::as_str);
            if next.is_none() || next.is_some_and(|n| n.starts_with('-')) {
                return Err(NetError::UnsafeFlushRejected(args.join(" ")));
            }
        }
    }
    Ok(())
}

/// 策略路由、网卡地址、sysctl、`tether_offload` 与 IPv6 协议栈系统原语抽象。
pub trait SysNetOps {
    fn dump_route_rules(&self) -> Result<RouteRuleSnapshot, NetError>;
    fn ensure_tproxy_route(&self, family: IpFamily) -> Result<(), NetError>;
    fn remove_tproxy_route(&self, family: IpFamily);
    fn apply_tun_forward_rules(&self, tun_dev: &str, bypass_ap: bool) -> Result<(), NetError>;
    fn remove_tun_forward_rules(&self, tun_dev: &str);
    fn list_local_ips(&self) -> (Vec<Ipv4Net>, Vec<Ipv6Net>);
    fn tun_device_exists(&self, tun_dev: &str) -> bool;
    /// 设置热点硬件/BPF offload：`enabled = true` 为系统默认开启，`false` 为关闭防绕过。
    /// 返回执行过程中的告警消息（成功时为空）。
    fn apply_tether_offload(&self, enabled: bool) -> Vec<String>;
    fn optimize_kernel_sysctls(&self, tether_offload: bool) -> Vec<String>;
    fn enable_ip_forward_for_tun(&self);
    fn disable_ipv6_interfaces(&self, ap_list: &[String], exclude: &[String]) -> Vec<String>;
    fn restore_ipv6_interfaces(
        &self,
        ap_list: &[String],
        exclude: &[String],
        tracked: &[String],
        full_ndc_reset: bool,
    ) -> Vec<String>;
    fn flush_conntrack(&self) -> Result<(), String>;
}

/// Android Root 环境下的系统网络操作实现。
#[derive(Debug, Default, Clone, Copy)]
pub struct AndroidSysOps;

impl SysNetOps for AndroidSysOps {
    fn dump_route_rules(&self) -> Result<RouteRuleSnapshot, NetError> {
        let tbl = ROUTE_TABLE_ID.to_string();
        Ok(RouteRuleSnapshot {
            v4_rules: run_stdout_lossy(SYS_IP, &["rule", "show"]),
            v6_rules: run_stdout_lossy(SYS_IP, &["-6", "rule", "show"]),
            v4_table_2024: run_stdout_lossy(SYS_IP, &["route", "show", "table", &tbl]),
            v6_table_2024: run_stdout_lossy(SYS_IP, &["-6", "route", "show", "table", &tbl]),
        })
    }

    fn ensure_tproxy_route(&self, family: IpFamily) -> Result<(), NetError> {
        let tbl = ROUTE_TABLE_ID.to_string();
        let snap = self.dump_route_rules().unwrap_or_default();
        let is_v6 = family == IpFamily::V6;

        if !snap.has_mark_rule(is_v6) {
            let mut args = Vec::new();
            if is_v6 {
                args.push("-6");
            }
            args.extend([
                "rule",
                "add",
                "fwmark",
                FWMARK_PAIR_DEC,
                "table",
                &tbl,
                "pref",
                &tbl,
            ]);
            run_checked(SYS_IP, &args)?;
        }

        if !snap.has_mark_route(is_v6) {
            let mut args = Vec::new();
            if is_v6 {
                args.push("-6");
            }
            args.extend([
                "route", "replace", "local", "default", "dev", "lo", "table", &tbl,
            ]);
            run_checked(SYS_IP, &args)?;
        }
        Ok(())
    }

    fn remove_tproxy_route(&self, family: IpFamily) {
        let tbl = ROUTE_TABLE_ID.to_string();
        let is_v6 = family == IpFamily::V6;
        for _ in 0..8 {
            let mut args = Vec::new();
            if is_v6 {
                args.push("-6");
            }
            args.extend([
                "rule",
                "del",
                "fwmark",
                FWMARK_PAIR_DEC,
                "table",
                &tbl,
                "pref",
                &tbl,
            ]);
            if run_checked(SYS_IP, &args).is_err() {
                break;
            }
        }
        for _ in 0..4 {
            let mut args = Vec::new();
            if is_v6 {
                args.push("-6");
            }
            args.extend([
                "route", "del", "local", "default", "dev", "lo", "table", &tbl,
            ]);
            if run_checked(SYS_IP, &args).is_err() {
                break;
            }
        }
    }

    fn apply_tun_forward_rules(&self, tun_dev: &str, bypass_ap: bool) -> Result<(), NetError> {
        self.remove_tun_forward_rules(tun_dev);
        let tbl = ROUTE_TABLE_ID.to_string();
        if bypass_ap {
            for cmd in build_tun_bypass_commands("add") {
                let refs: Vec<&str> = cmd.iter().map(String::as_str).collect();
                let _ = run_checked(SYS_IP, &refs);
            }
            return Ok(());
        }

        for cmd in build_tun_forward_commands("add", tun_dev, &tbl) {
            let refs: Vec<&str> = cmd.iter().map(String::as_str).collect();
            run_checked(SYS_IP, &refs)?;
        }
        if self.tun_device_exists(tun_dev) {
            run_checked(
                SYS_IP,
                &["route", "replace", "default", "dev", tun_dev, "table", &tbl],
            )?;
        }
        Ok(())
    }

    fn remove_tun_forward_rules(&self, tun_dev: &str) {
        let tbl = ROUTE_TABLE_ID.to_string();
        for _ in 0..4 {
            if run_checked(
                SYS_IP,
                &["route", "del", "default", "dev", tun_dev, "table", &tbl],
            )
            .is_err()
            {
                break;
            }
        }
        for cmd in build_tun_rule_commands("del", tun_dev, &tbl, true) {
            let refs: Vec<&str> = cmd.iter().map(String::as_str).collect();
            for _ in 0..16 {
                if run_checked(SYS_IP, &refs).is_err() {
                    break;
                }
            }
        }
    }

    fn list_local_ips(&self) -> (Vec<Ipv4Net>, Vec<Ipv6Net>) {
        let v4_out = run_stdout_lossy(SYS_IP, &["-4", "addr", "show"]);
        let v6_out = run_stdout_lossy(SYS_IP, &["-6", "addr", "show"]);
        (parse_ip_addr_v4(&v4_out), parse_ip_addr_v6(&v6_out))
    }

    fn tun_device_exists(&self, tun_dev: &str) -> bool {
        Path::new("/sys/class/net").join(tun_dev).exists()
    }

    fn apply_tether_offload(&self, enabled: bool) -> Vec<String> {
        let mut warnings = Vec::new();
        let hw_val = if enabled { "0" } else { "1" };
        if let Err(err) = run_cmd_capture(
            "/system/bin/settings",
            &["put", "global", "tether_offload_disabled", hw_val],
        ) {
            warnings.push(format!(
                "设置热点硬件 offload (tether_offload_disabled={hw_val}) 失败：{err}"
            ));
        }

        if enabled {
            if let Err(err) = run_cmd_capture(
                "/system/bin/device_config",
                &[
                    "clear_override",
                    "connectivity",
                    "override_tether_enable_bpf_offload",
                ],
            ) {
                // 旧版 Android 可能无 clear_override 子命令，仅留痕不阻断后续 put
                eprintln!("[helm-net] device_config clear_override 提示：{err}");
            }
            if let Err(err) = run_cmd_capture(
                "/system/bin/device_config",
                &[
                    "put",
                    "connectivity",
                    "override_tether_enable_bpf_offload",
                    "true",
                ],
            ) {
                warnings.push(format!("恢复热点 eBPF offload 失败：{err}"));
            }
        } else if let Err(override_err) = run_cmd_capture(
            "/system/bin/device_config",
            &[
                "override",
                "connectivity",
                "override_tether_enable_bpf_offload",
                "false",
            ],
        ) {
            // 优先使用 sticky override 防止 GMS Phenotype 同步冲掉；失败时回退 put 兼容旧系统
            if let Err(put_err) = run_cmd_capture(
                "/system/bin/device_config",
                &[
                    "put",
                    "connectivity",
                    "override_tether_enable_bpf_offload",
                    "false",
                ],
            ) {
                warnings.push(format!(
                    "关闭热点 eBPF offload 失败：override({override_err})；put 回退({put_err})"
                ));
            }
        }
        warnings
    }

    fn optimize_kernel_sysctls(&self, tether_offload: bool) -> Vec<String> {
        let _ = fs::write("/proc/sys/net/ipv4/conf/all/route_localnet", "1");
        let _ = fs::write("/proc/sys/net/ipv4/conf/default/route_localnet", "1");
        let warnings = self.apply_tether_offload(tether_offload);
        let _ = fs::write("/proc/sys/net/netfilter/nf_conntrack_udp_timeout", "30");
        let _ = fs::write(
            "/proc/sys/net/netfilter/nf_conntrack_udp_timeout_stream",
            "15",
        );
        warnings
    }

    fn enable_ip_forward_for_tun(&self) {
        let _ = fs::write("/proc/sys/net/ipv4/ip_forward", "1");
        let _ = fs::write("/proc/sys/net/ipv4/conf/default/rp_filter", "2");
        let _ = fs::write("/proc/sys/net/ipv4/conf/all/rp_filter", "2");
    }

    fn disable_ipv6_interfaces(&self, ap_list: &[String], exclude: &[String]) -> Vec<String> {
        let _ = fs::write("/proc/sys/net/ipv6/conf/default/disable_ipv6", "0");
        disable_ipv6_interfaces_in(
            Path::new("/proc/sys/net/ipv6/conf"),
            ap_list,
            exclude,
            |name| run_stdout_lossy(SYS_IP, &["-6", "addr", "show", name]).contains("scope global"),
            |name| {
                let _ = Command::new(SYS_NDC)
                    .args(["interface", "ipv6", name, "disable"])
                    .status();
            },
        )
    }

    fn restore_ipv6_interfaces(
        &self,
        ap_list: &[String],
        exclude: &[String],
        tracked: &[String],
        full_ndc_reset: bool,
    ) -> Vec<String> {
        let restored = restore_ipv6_interfaces_in(
            Path::new("/proc/sys/net/ipv6/conf"),
            ap_list,
            exclude,
            tracked,
            full_ndc_reset,
            |name| {
                let _ = Command::new(SYS_NDC)
                    .args(["interface", "ipv6", name, "enable"])
                    .status();
            },
        );

        let _ = Command::new(SYS_IP)
            .args(["-6", "route", "flush", "cache"])
            .status();
        restored
    }

    fn flush_conntrack(&self) -> Result<(), String> {
        let res = crate::conntrack::flush_conntrack_table();
        if let Err(ref err) = res {
            eprintln!("[helm-net] {err}");
        }
        res
    }
}

/// 生成 TUN 热点旁路策略路由的精确 selector 命令列表（`action` 为 `"add"` 或 `"del"`）。
pub(crate) fn build_tun_bypass_commands(action: &str) -> Vec<Vec<String>> {
    vec![
        vec![
            "rule".into(),
            action.into(),
            "not".into(),
            "iif".into(),
            "lo".into(),
            "goto".into(),
            "9010".into(),
            "pref".into(),
            "8990".into(),
        ],
        vec![
            "-6".into(),
            "rule".into(),
            action.into(),
            "not".into(),
            "iif".into(),
            "lo".into(),
            "goto".into(),
            "9010".into(),
            "pref".into(),
            "8990".into(),
        ],
    ]
}

/// 生成 TUN 转发策略路由的精确 selector 命令列表（与 `apply_tun_forward_rules` 共享唯一真相源）。
pub(crate) fn build_tun_forward_commands(
    action: &str,
    tun_dev: &str,
    route_table: &str,
) -> Vec<Vec<String>> {
    let specs: [&[&str]; 9] = [
        &["iif", "lo", "goto", "6000", "pref", "5000"],
        &[
            "iif",
            tun_dev,
            "lookup",
            "main",
            "suppress_prefixlength",
            "0",
            "pref",
            "5010",
        ],
        &["iif", tun_dev, "goto", "6000", "pref", "5020"],
        &[
            "fwmark",
            TUN_BYPASS_FWMARK_HEX,
            "goto",
            "6000",
            "pref",
            "5025",
        ],
        &["from", "10.0.0.0/8", "lookup", route_table, "pref", "5030"],
        &[
            "from",
            "172.16.0.0/12",
            "lookup",
            route_table,
            "pref",
            "5040",
        ],
        &[
            "from",
            "192.168.0.0/16",
            "lookup",
            route_table,
            "pref",
            "5050",
        ],
        &["nop", "pref", "6000"],
        &["lookup", "main", "pref", "7000"],
    ];

    specs
        .into_iter()
        .map(|spec| {
            let mut cmd = Vec::with_capacity(spec.len() + 2);
            cmd.push("rule".to_string());
            cmd.push(action.to_string());
            cmd.extend(spec.iter().map(|s| (*s).to_string()));
            cmd
        })
        .collect()
}

/// 生成完整 TUN 策略路由命令列表（`include_bypass = true` 时同时包含 `pref 8990` 双栈旁路规则）。
pub(crate) fn build_tun_rule_commands(
    action: &str,
    tun_dev: &str,
    route_table: &str,
    include_bypass: bool,
) -> Vec<Vec<String>> {
    let mut cmds = build_tun_forward_commands(action, tun_dev, route_table);
    if include_bypass {
        cmds.extend(build_tun_bypass_commands(action));
    }
    cmds
}

/// 从 `ip -4 addr show` 输出提取非回环 IPv4 网络前缀列表（`.trunc()` 归一主机位消除同网段重复）。
pub fn parse_ip_addr_v4(output: &str) -> Vec<Ipv4Net> {
    let mut out = Vec::new();
    for line in output.lines() {
        let mut toks = line.split_whitespace();
        if toks.next() == Some("inet") {
            if let Some(cidr) = toks.next() {
                if !cidr.starts_with("127.0.0.1") {
                    if let Ok(net) = cidr.parse::<Ipv4Net>().map(|n| n.trunc()) {
                        if !out.contains(&net) {
                            out.push(net);
                        }
                    }
                }
            }
        }
    }
    out
}

/// 从 `ip -6 addr show` 输出提取非 link-local / 非回环 IPv6 网络前缀列表（`.trunc()` 消除同 `/64` 重复规则）。
pub fn parse_ip_addr_v6(output: &str) -> Vec<Ipv6Net> {
    let mut out = Vec::new();
    for line in output.lines() {
        let mut toks = line.split_whitespace();
        if toks.next() == Some("inet6") {
            if let Some(cidr) = toks.next() {
                if !cidr.starts_with("fe80") && !cidr.starts_with("::1") {
                    if let Ok(net) = cidr.parse::<Ipv6Net>().map(|n| n.trunc()) {
                        if !out.contains(&net) {
                            out.push(net);
                        }
                    }
                }
            }
        }
    }
    out
}

/// 在指定 `conf_root`（生产为 `/proc/sys/net/ipv6/conf`）精准禁用具备全局 IPv6 的上游接口。
///
/// 跳过 `accept_ra == "0"` 的热点 SoftAP / Tethering 下游口（如 `wlan2`）：其下游 IPv6 转发已由
/// `IPV6_DISABLE_FWD` 阻断，严禁对其写 `disable_ipv6=1` 或破坏原本的 `accept_ra=0`。
pub(crate) fn disable_ipv6_interfaces_in<H, D>(
    conf_root: &Path,
    ap_list: &[String],
    exclude: &[String],
    mut has_global_v6: H,
    mut disable_ndc_ipv6: D,
) -> Vec<String>
where
    H: FnMut(&str) -> bool,
    D: FnMut(&str),
{
    let mut disabled = Vec::new();
    let Ok(entries) = fs::read_dir(conf_root) else {
        return disabled;
    };

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if matches!(name.as_str(), "all" | "default" | "lo" | "self") {
            continue;
        }
        if !matches_ipv6_target_iface(&name, ap_list) || matches_any_glob(&name, exclude) {
            continue;
        }
        let dir = entry.path();
        let accept_ra_zero = fs::read_to_string(dir.join("accept_ra"))
            .map(|s| s.trim() == "0")
            .unwrap_or(false);
        if accept_ra_zero {
            continue;
        }
        if !has_global_v6(&name) {
            continue;
        }
        disable_ndc_ipv6(&name);
        let _ = fs::write(dir.join("disable_ipv6"), "1");
        let _ = fs::write(dir.join("accept_ra"), "0");
        disabled.push(name);
    }

    disabled
}

/// 在指定 `conf_root`（生产为 `/proc/sys/net/ipv6/conf`）按 `is_tracked || disable_ipv6 == "1"` 精准恢复 IPv6 接口。
///
/// 恢复时序必须严格遵循「先设 `accept_ra=2` / `autoconf=1` / `router_solicitations=3`，再将 `disable_ipv6`
/// 由 `1` 翻为 `0`（含 `ndc enable`）」，保证 Linux 内核在 `disable_ipv6: 1→0` 瞬间立即发出 ICMPv6 RS，
/// 使蜂窝数据口（如 `rmnet_data2`）快速重新获取运营商全局 IPv6 前缀。
pub(crate) fn restore_ipv6_interfaces_in<F>(
    conf_root: &Path,
    ap_list: &[String],
    exclude: &[String],
    tracked: &[String],
    full_ndc_reset: bool,
    mut enable_ndc_ipv6: F,
) -> Vec<String>
where
    F: FnMut(&str),
{
    let _ = fs::write(conf_root.join("all/disable_ipv6"), "0");
    let _ = fs::write(conf_root.join("default/disable_ipv6"), "0");
    let _ = fs::write(conf_root.join("default/accept_ra"), "2");

    let mut restored = Vec::new();
    let Ok(entries) = fs::read_dir(conf_root) else {
        return restored;
    };

    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if matches!(name.as_str(), "all" | "default" | "lo" | "self") {
            continue;
        }
        if matches_any_glob(&name, exclude) {
            continue;
        }
        let is_tracked = tracked.iter().any(|t| t == &name);
        let is_target = matches_ipv6_target_iface(&name, ap_list);
        if !is_tracked && !is_target {
            continue;
        }

        let dir = entry.path();
        let disable_ipv6_one = fs::read_to_string(dir.join("disable_ipv6"))
            .map(|s| s.trim() == "1")
            .unwrap_or(false);
        if !is_tracked && !disable_ipv6_one {
            continue;
        }

        // 先确保处于 disable_ipv6=1 并写齐 accept_ra=2 / autoconf=1 / RS 参数，
        // 随后通过 ndc enable + disable_ipv6=0 触发内核立即发送 ICMPv6 Router Solicitation
        if full_ndc_reset && !disable_ipv6_one {
            let _ = fs::write(dir.join("disable_ipv6"), "1");
        }
        let _ = fs::write(dir.join("accept_ra"), "2");
        let _ = fs::write(dir.join("autoconf"), "1");
        let _ = fs::write(dir.join("router_solicitations"), "3");
        let _ = fs::write(dir.join("router_solicitation_interval"), "1");
        if full_ndc_reset {
            enable_ndc_ipv6(&name);
        }
        let _ = fs::write(dir.join("disable_ipv6"), "0");
        // 防止部分 ROM 的 ndc enable 改回 accept_ra=1
        let _ = fs::write(dir.join("accept_ra"), "2");
        restored.push(name);
    }

    restored
}

fn matches_ipv6_target_iface(name: &str, ap_list: &[String]) -> bool {
    if name.starts_with("rmnet") {
        return true;
    }
    ap_list.iter().any(|p| {
        let prefix = p.trim_end_matches('+');
        !prefix.is_empty() && name.starts_with(prefix)
    })
}

fn matches_any_glob(name: &str, patterns: &[String]) -> bool {
    patterns.iter().any(|pat| simple_glob_match(pat, name))
}

fn simple_glob_match(pattern: &str, text: &str) -> bool {
    if pattern.is_empty() {
        return false;
    }
    let p: Vec<char> = pattern.chars().collect();
    let t: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0, 0);
    let (mut star_pi, mut star_ti) = (None, 0);

    while ti < t.len() {
        if pi < p.len() && (p[pi] == '?' || p[pi] == t[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == '*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '*' {
        pi += 1;
    }
    pi == p.len()
}

fn run_stdout_lossy(bin: &str, args: &[&str]) -> String {
    Command::new(bin)
        .args(args)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

fn run_checked(bin: &str, args: &[&str]) -> Result<(), NetError> {
    let output = Command::new(bin)
        .args(args)
        .output()
        .map_err(|e| NetError::CommandFailed {
            cmd: format!("{bin} {}", args.join(" ")),
            message: e.to_string(),
        })?;
    if !output.status.success() {
        return Err(NetError::CommandFailed {
            cmd: format!("{bin} {}", args.join(" ")),
            message: String::from_utf8_lossy(&output.stderr).trim().to_string(),
        });
    }
    Ok(())
}

fn run_cmd_capture(bin: &str, args: &[&str]) -> Result<(), String> {
    let output = Command::new(bin)
        .args(args)
        .output()
        .map_err(|e| format!("{bin} {}: {e}", args.join(" ")))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
        let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
        let detail = if !stderr.is_empty() {
            stderr
        } else if !stdout.is_empty() {
            stdout
        } else {
            format!("exit={}", output.status)
        };
        return Err(format!("{bin} {} => {detail}", args.join(" ")));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unscoped_flush_and_allows_scoped_chain_flush() {
        let bad: Vec<String> = ["-t", "mangle", "-F"]
            .into_iter()
            .map(str::to_string)
            .collect();
        assert!(matches!(
            ensure_no_unscoped_flush(&bad),
            Err(NetError::UnsafeFlushRejected(_))
        ));

        let good: Vec<String> = ["-t", "mangle", "-F", "BOX_LOCAL"]
            .into_iter()
            .map(str::to_string)
            .collect();
        assert!(ensure_no_unscoped_flush(&good).is_ok());
    }

    #[test]
    fn parses_local_ipv4_and_ipv6_from_ip_addr_show() {
        let v4 = "    inet 127.0.0.1/8 scope host lo\n    inet 192.168.1.4/24 brd 192.168.1.255 scope global wlan0\n    inet 192.168.1.99/24 scope global wlan0\n";
        let v6 = "    inet6 ::1/128 scope host\n    inet6 fe80::1/64 scope link\n    inet6 2409:8a00::4/64 scope global\n    inet6 2409:8a00::88/64 scope global\n";
        assert_eq!(
            parse_ip_addr_v4(v4),
            vec!["192.168.1.0/24".parse::<Ipv4Net>().unwrap()]
        );
        assert_eq!(
            parse_ip_addr_v6(v6),
            vec!["2409:8a00::/64".parse::<Ipv6Net>().unwrap()]
        );
    }

    #[test]
    fn matches_ipv6_exclude_glob_patterns() {
        assert!(simple_glob_match("rmnet_data*", "rmnet_data2"));
        assert!(simple_glob_match("rmnet_data?", "rmnet_data3"));
        assert!(!simple_glob_match("rmnet_data?", "rmnet_data12"));
        assert!(matches_ipv6_target_iface("wlan0", &["wlan+".to_string()]));
        assert!(matches_ipv6_target_iface("rmnet_data0", &[]));
    }

    #[test]
    fn tun_rule_deletion_uses_exact_selectors_and_preserves_third_party_rules() {
        let del_cmds = build_tun_rule_commands("del", "Meta", "2024", true);
        assert_eq!(del_cmds.len(), 11);
        assert!(del_cmds.iter().any(|c| {
            c == &vec![
                "rule",
                "del",
                "fwmark",
                TUN_BYPASS_FWMARK_HEX,
                "goto",
                "6000",
                "pref",
                "5025",
            ]
        }));

        // 严禁出现仅按裸优先级删除的命令（例如 ["rule", "del", "pref", "5030"]）
        for cmd in &del_cmds {
            let selector_start = if cmd.first().map(String::as_str) == Some("-6") {
                3
            } else {
                2
            };
            let selector = &cmd[selector_start..];
            assert!(
                selector.len() > 2 && selector[0] != "pref",
                "禁止按裸优先级删除策略路由：{cmd:?}"
            );
        }

        // 模拟内核规则表同时包含 Helm 规则与第三方同优先级规则（WireGuard / 自定义路由）
        let mut table: Vec<Vec<String>> = build_tun_rule_commands("add", "Meta", "2024", true)
            .into_iter()
            .map(|mut c| {
                // 归一化为 (family, selector...) 表示
                let idx = if c[0] == "-6" { 2 } else { 1 };
                c.remove(idx); // remove "add"
                c
            })
            .collect();

        let third_party_wg = vec![
            "rule".to_string(),
            "from".to_string(),
            "100.64.0.0/10".to_string(),
            "lookup".to_string(),
            "wg0".to_string(),
            "pref".to_string(),
            "5030".to_string(),
        ];
        let third_party_custom_v6 = vec![
            "-6".to_string(),
            "rule".to_string(),
            "from".to_string(),
            "fd00::/8".to_string(),
            "lookup".to_string(),
            "custom6".to_string(),
            "pref".to_string(),
            "8990".to_string(),
        ];
        table.push(third_party_wg.clone());
        table.push(third_party_custom_v6.clone());

        // 按精确 selector 删除所有 Helm 规则
        for mut del in del_cmds {
            let idx = if del[0] == "-6" { 2 } else { 1 };
            del.remove(idx); // remove "del"
            table.retain(|entry| entry != &del);
        }

        // Helm 规则全部清空，第三方同优先级规则必须完好无损
        assert_eq!(table, vec![third_party_wg, third_party_custom_v6]);
    }

    #[test]
    fn disable_and_restore_ipv6_preserve_wlan2_accept_ra_zero_and_set_ra_before_enable() {
        let tmp = tempfile::tempdir().expect("创建临时目录");
        let root = tmp.path();
        for sub in ["all", "default", "wlan2", "rmnet_data2", "wlan0"] {
            fs::create_dir_all(root.join(sub)).unwrap();
        }
        // 真机热点 AP 口 wlan2：disable_ipv6=0 且 accept_ra=0（带 Tethering 分配的全局 IPv6）
        fs::write(root.join("wlan2/disable_ipv6"), "0\n").unwrap();
        fs::write(root.join("wlan2/accept_ra"), "0\n").unwrap();
        // 正常蜂窝上游口 rmnet_data2：disable_ipv6=0 且 accept_ra=2
        fs::write(root.join("rmnet_data2/disable_ipv6"), "0\n").unwrap();
        fs::write(root.join("rmnet_data2/accept_ra"), "2\n").unwrap();
        // 正常已启用 IPv6 的 wlan0（无全局地址）
        fs::write(root.join("wlan0/disable_ipv6"), "0\n").unwrap();
        fs::write(root.join("wlan0/accept_ra"), "2\n").unwrap();

        let ap_list = vec!["wlan+".to_string(), "softap+".to_string()];
        let mut ndc_disabled = Vec::new();
        let disabled = disable_ipv6_interfaces_in(
            root,
            &ap_list,
            &[],
            |iface| matches!(iface, "wlan2" | "rmnet_data2"),
            |iface| ndc_disabled.push(iface.to_string()),
        );

        // wlan2 因 accept_ra=0 必须被跳过，仅禁用上游 rmnet_data2
        assert_eq!(disabled, vec!["rmnet_data2".to_string()]);
        assert_eq!(ndc_disabled, vec!["rmnet_data2".to_string()]);
        assert_eq!(
            fs::read_to_string(root.join("wlan2/disable_ipv6"))
                .unwrap()
                .trim(),
            "0"
        );
        assert_eq!(
            fs::read_to_string(root.join("wlan2/accept_ra"))
                .unwrap()
                .trim(),
            "0"
        );
        assert_eq!(
            fs::read_to_string(root.join("rmnet_data2/disable_ipv6"))
                .unwrap()
                .trim(),
            "1"
        );

        let mut ndc_enabled = Vec::new();
        let mut ra_at_ndc_enable = None;
        let mut disable_v6_at_ndc_enable = None;
        let restored = restore_ipv6_interfaces_in(root, &ap_list, &[], &disabled, true, |iface| {
            ndc_enabled.push(iface.to_string());
            ra_at_ndc_enable = Some(
                fs::read_to_string(root.join(iface).join("accept_ra"))
                    .unwrap()
                    .trim()
                    .to_string(),
            );
            disable_v6_at_ndc_enable = Some(
                fs::read_to_string(root.join(iface).join("disable_ipv6"))
                    .unwrap()
                    .trim()
                    .to_string(),
            );
        });

        assert_eq!(restored, vec!["rmnet_data2".to_string()]);
        assert_eq!(ndc_enabled, vec!["rmnet_data2".to_string()]);
        // 关键时序断言：ndc enable 触发 disable_ipv6: 1→0 之前，accept_ra 必须已是 2 且 disable_ipv6 仍为 1
        assert_eq!(ra_at_ndc_enable.as_deref(), Some("2"));
        assert_eq!(disable_v6_at_ndc_enable.as_deref(), Some("1"));
        // wlan2 的 accept_ra 必须全程保持 0，不得被误改成 2
        assert_eq!(
            fs::read_to_string(root.join("wlan2/accept_ra"))
                .unwrap()
                .trim(),
            "0"
        );
        assert!(
            !root.join("wlan2/autoconf").exists(),
            "不得对未禁用 IPv6 的热点 AP 口 wlan2 写入 autoconf"
        );
        // rmnet_data2 已被恢复
        assert_eq!(
            fs::read_to_string(root.join("rmnet_data2/disable_ipv6"))
                .unwrap()
                .trim(),
            "0"
        );
        assert_eq!(
            fs::read_to_string(root.join("rmnet_data2/accept_ra"))
                .unwrap()
                .trim(),
            "2"
        );
        assert_eq!(
            fs::read_to_string(root.join("rmnet_data2/router_solicitations"))
                .unwrap()
                .trim(),
            "3"
        );
    }
}
