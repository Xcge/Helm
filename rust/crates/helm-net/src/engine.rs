//! `FirewallEngine` 状态机编排器：负责完整启用、自动降级、门控快切、动态防回环、
//! 临时旁路、内存高速巡检以及防断网原子 `rollback()` / `emergency_clean()`。

use helm_config::{HelmdConfig, ProxyMethod, ProxyMode};
use helm_proto::{FirewallPhase, GateState};
use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

use crate::backend::{FirewallBackend, NetError, SysNetOps};
use crate::inspect::{
    check_clean, check_gate_state, check_rules, CheckReport, IptablesSnapshot, NetStateDump,
};
use crate::plan::{
    build_rule_plan, render_gate_switch_commands, render_local_ip_sync_batch,
    render_net_bypass_batch, GateTarget, IpFamily, TableKind, MANAGED_CHAINS,
};

/// 实际生效的代理模式（包含 TPROXY 不支持时的自动降级状态）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EffectiveMethod {
    Tproxy,
    Redirect,
    RedirectFallback,
    Mixed,
}

impl EffectiveMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tproxy => "TPROXY",
            Self::Redirect => "REDIRECT",
            Self::RedirectFallback => "REDIRECT_FALLBACK",
            Self::Mixed => "MIXED",
        }
    }
}

impl From<ProxyMethod> for EffectiveMethod {
    fn from(value: ProxyMethod) -> Self {
        match value {
            ProxyMethod::Tproxy => Self::Tproxy,
            ProxyMethod::Redirect => Self::Redirect,
            ProxyMethod::Mixed => Self::Mixed,
        }
    }
}

/// 单次构建规则所需的运行时动态上下文。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirewallRuntimeContext {
    /// 代理核心进程运行时的 `(uid, gid)`，用于 `BOX_LOCAL` / `CLASH_DNS_LOCAL` 防回环豁免。
    pub core_uid_gid: Option<(u32, u32)>,
    /// 从 `user_packages_list` 解析出的有效 UID 列表。
    pub proxy_uids: Vec<u32>,
    /// 从 `block.list` 解析出的断网 UID 列表。
    pub block_uids: Vec<u32>,
    /// 当前活跃非回环本机 IPv4 CIDR。
    pub local_ipv4s: Vec<Ipv4Net>,
    /// 当前活跃非 link-local 本机 IPv6 CIDR。
    pub local_ipv6s: Vec<Ipv6Net>,
    /// TUN 虚拟网卡当前是否存在。
    pub tun_device_present: bool,
}

/// `enable` 成功后的执行结果摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnableOutcome {
    pub effective_method: EffectiveMethod,
    pub gate_state: GateState,
    pub warnings: Vec<String>,
}

/// `repair` 自愈巡检结果摘要。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairOutcome {
    pub repaired: bool,
    pub issues_before: Vec<String>,
    pub effective_method: Option<EffectiveMethod>,
    pub gate_state: GateState,
    pub warnings: Vec<String>,
}

/// 防火墙核心编排引擎（泛型注入 `FirewallBackend` 与 `SysNetOps`，天然支持离线全链路测试）。
pub struct FirewallEngine<B, S> {
    backend: B,
    sys: S,
    phase: FirewallPhase,
    gate_state: GateState,
    effective_method: Option<EffectiveMethod>,
    v4_gates: Vec<GateTarget>,
    v6_gates: Vec<GateTarget>,
    last_local_v4: Vec<Ipv4Net>,
    last_local_v6: Vec<Ipv6Net>,
    disabled_ipv6_ifaces: Vec<String>,
}

impl<B: FirewallBackend, S: SysNetOps> FirewallEngine<B, S> {
    pub fn new(backend: B, sys: S) -> Self {
        Self {
            backend,
            sys,
            phase: FirewallPhase::Stopped,
            gate_state: GateState::Unknown,
            effective_method: None,
            v4_gates: Vec::new(),
            v6_gates: Vec::new(),
            last_local_v4: Vec::new(),
            last_local_v6: Vec::new(),
            disabled_ipv6_ifaces: Vec::new(),
        }
    }

    pub fn backend(&self) -> &B {
        &self.backend
    }

    pub fn sys(&self) -> &S {
        &self.sys
    }

    pub fn phase(&self) -> FirewallPhase {
        self.phase
    }

    pub fn gate_state(&self) -> GateState {
        self.gate_state
    }

    pub fn effective_method(&self) -> Option<EffectiveMethod> {
        self.effective_method
    }

    /// 完整启用透明代理规则；任意一步失败或自检不通过时强制执行原子 `rollback()` 并恢复 `tether_offload=1`。
    pub fn enable(
        &mut self,
        cfg: &HelmdConfig,
        ctx: &FirewallRuntimeContext,
    ) -> Result<EnableOutcome, NetError> {
        self.phase = FirewallPhase::Building;
        self.gate_state = GateState::Unknown;
        self.v4_gates.clear();
        self.v6_gates.clear();

        let mut warnings = Vec::new();

        // 1. 只要存在任何 Helm 残留（含纯 Core/TUN 策略路由、FORWARD 与 Fake-IP ICMP DNAT）即先清理
        if let Ok(dump) = self.capture_dump(&cfg.core.tun_device) {
            if !check_clean(cfg, &dump).ok {
                self.destroy_helm_rules(cfg);
            }
        }

        // 2. 调优内核参数与 tether_offload，非纯 TUN 模式下探测 TPROXY 支持
        let mut method = EffectiveMethod::from(cfg.proxy.method);
        let tether_offload = cfg.hotspot.effective_tether_offload();
        if cfg.proxy.mode != ProxyMode::Core {
            warnings.extend(self.sys.optimize_kernel_sysctls(tether_offload));
            if method == EffectiveMethod::Tproxy && !self.backend.probe_tproxy_support() {
                warnings.push("内核不支持 TPROXY，已自动降级至 REDIRECT_FALLBACK".to_string());
                method = EffectiveMethod::RedirectFallback;
            }
        } else {
            warnings.extend(self.sys.apply_tether_offload(tether_offload));
        }

        // 3. IPv6 协议栈启停准备（纯 REDIRECT 模式强制禁用 IPv6 防止 Fake-IPv6 黑洞；切回 TPROXY 或关闭时自动恢复）
        let all_share_ifaces = cfg.hotspot.all_share_ifaces();
        let effective_disable_v6 = !cfg.routing.ipv6
            || (cfg.proxy.mode != ProxyMode::Core
                && matches!(
                    method,
                    EffectiveMethod::Redirect | EffectiveMethod::RedirectFallback
                ));
        if effective_disable_v6 {
            self.disabled_ipv6_ifaces = self
                .sys
                .disable_ipv6_interfaces(&all_share_ifaces, &cfg.routing.ipv6_disable_exclude);
        } else {
            let tracked = std::mem::take(&mut self.disabled_ipv6_ifaces);
            let _ = self.sys.restore_ipv6_interfaces(
                &all_share_ifaces,
                &cfg.routing.ipv6_disable_exclude,
                &tracked,
                false,
            );
        }

        // 4. 合并最新本机 IP（若调用方未显式传入则自动枚举）
        let mut effective_ctx = ctx.clone();
        if effective_ctx.local_ipv4s.is_empty() && effective_ctx.local_ipv6s.is_empty() {
            let (v4s, v6s) = self.sys.list_local_ips();
            effective_ctx.local_ipv4s = v4s;
            effective_ctx.local_ipv6s = v6s;
        }
        if !effective_ctx.tun_device_present {
            effective_ctx.tun_device_present = self.sys.tun_device_exists(&cfg.core.tun_device);
        }

        // 5. 生成统一声明式规则计划
        let plan = build_rule_plan(cfg, method, &effective_ctx);

        // 6. 执行原子下发（任意环节出错立即触发防断网 rollback）
        let apply_result: Result<(), NetError> = (|| {
            if plan.needs_tproxy_v4_route {
                self.sys.ensure_tproxy_route(IpFamily::V4)?;
            }
            if plan.needs_tproxy_v6_route {
                self.sys.ensure_tproxy_route(IpFamily::V6)?;
            }
            if plan.needs_tun_forward_rules {
                self.sys.enable_ip_forward_for_tun();
                self.sys
                    .apply_tun_forward_rules(&cfg.core.tun_device, false)?;
            } else if plan.needs_tun_bypass_rules {
                self.sys
                    .apply_tun_forward_rules(&cfg.core.tun_device, true)?;
            }

            if !plan.v4.is_empty() {
                self.backend
                    .apply_restore(IpFamily::V4, &plan.v4.render())?;
            }
            if !plan.v6.is_empty() {
                self.backend
                    .apply_restore(IpFamily::V6, &plan.v6.render())?;
            }

            // 7. 内存级全量自检
            let dump = self.capture_dump(&cfg.core.tun_device)?;
            let check = check_rules(cfg, method, &dump);
            if !check.ok {
                return Err(NetError::CheckFailed(check.issues.join(", ")));
            }
            Ok(())
        })();

        if let Err(err) = apply_result {
            self.rollback(cfg);
            return Err(err);
        }

        // REDIRECT 首启时清理已有直连 conntrack，避免 nat 表仅对 NEW 状态生效导致存量连接绕过代理
        if cfg.proxy.mode != ProxyMode::Core
            && matches!(
                method,
                EffectiveMethod::Redirect | EffectiveMethod::RedirectFallback
            )
        {
            let _ = self.sys.flush_conntrack();
        }

        self.effective_method = Some(method);
        self.v4_gates = plan.v4_gates;
        self.v6_gates = plan.v6_gates;
        self.last_local_v4 = effective_ctx.local_ipv4s;
        self.last_local_v6 = effective_ctx.local_ipv6s;
        self.gate_state = if self.v4_gates.is_empty() && self.v6_gates.is_empty() {
            GateState::Unknown
        } else {
            GateState::Armed
        };
        self.phase = FirewallPhase::Ready;

        Ok(EnableOutcome {
            effective_method: method,
            gate_state: self.gate_state,
            warnings,
        })
    }

    /// 完整停用并清理全部 Helm 规则，恢复 `tether_offload=1` 与被禁用的 IPv6。
    pub fn disable(&mut self, cfg: &HelmdConfig) -> Result<CheckReport, NetError> {
        self.phase = FirewallPhase::Stopping;
        let _ = self.sys.apply_tether_offload(true);
        self.destroy_helm_rules(cfg);

        if self.should_restore_ipv6(cfg) {
            let tracked = std::mem::take(&mut self.disabled_ipv6_ifaces);
            let all_share_ifaces = cfg.hotspot.all_share_ifaces();
            let _ = self.sys.restore_ipv6_interfaces(
                &all_share_ifaces,
                &cfg.routing.ipv6_disable_exclude,
                &tracked,
                true,
            );
        }

        self.v4_gates.clear();
        self.v6_gates.clear();
        self.effective_method = None;
        self.gate_state = GateState::Unknown;

        let dump = self.capture_dump(&cfg.core.tun_device)?;
        let report = check_clean(cfg, &dump);
        self.phase = if report.ok {
            FirewallPhase::Stopped
        } else {
            FirewallPhase::Failed
        };
        Ok(report)
    }

    /// 防断网原子回滚：卸载所有自定义链、策略路由、恢复 `tether_offload=1` 与 IPv6 RA。
    pub fn rollback(&mut self, cfg: &HelmdConfig) {
        self.rollback_inner(cfg, false);
    }

    fn rollback_inner(&mut self, cfg: &HelmdConfig, force_restore_ipv6: bool) {
        self.phase = FirewallPhase::Failed;
        self.gate_state = GateState::Unknown;
        self.effective_method = None;
        self.v4_gates.clear();
        self.v6_gates.clear();

        let _ = self.sys.apply_tether_offload(true);
        self.destroy_helm_rules(cfg);

        if force_restore_ipv6 || self.should_restore_ipv6(cfg) {
            let tracked = std::mem::take(&mut self.disabled_ipv6_ifaces);
            let all_share_ifaces = cfg.hotspot.all_share_ifaces();
            let _ = self.sys.restore_ipv6_interfaces(
                &all_share_ifaces,
                &cfg.routing.ipv6_disable_exclude,
                &tracked,
                true,
            );
        }
    }

    fn should_restore_ipv6(&self, cfg: &HelmdConfig) -> bool {
        let was_redirect = matches!(
            self.effective_method,
            Some(EffectiveMethod::Redirect | EffectiveMethod::RedirectFallback)
        ) || (cfg.proxy.mode != ProxyMode::Core
            && matches!(cfg.proxy.method, ProxyMethod::Redirect));
        !self.disabled_ipv6_ifaces.is_empty() || !cfg.routing.ipv6 || was_redirect
    }

    /// 紧急逃生清理（`helmctl emergency-clean`）：无视内部状态强制复位全机网络并无条件恢复 IPv6。
    pub fn emergency_clean(&mut self, cfg: &HelmdConfig) -> Result<CheckReport, NetError> {
        self.rollback_inner(cfg, true);
        let dump = self.capture_dump(&cfg.core.tun_device)?;
        let report = check_clean(cfg, &dump);
        if report.ok {
            self.phase = FirewallPhase::Stopped;
        }
        Ok(report)
    }

    /// `HELM_GATE` 门控快切：打开门控恢复透明代理（保留常驻链）。
    pub fn arm(&mut self) -> Result<(), NetError> {
        self.set_gate(GateState::Armed)
    }

    /// `HELM_GATE` 门控快切：关闭门控瞬时放行直连（保留常驻链）。
    pub fn disarm(&mut self) -> Result<(), NetError> {
        self.set_gate(GateState::Disarmed)
    }

    fn set_gate(&mut self, desired: GateState) -> Result<(), NetError> {
        if self.v4_gates.is_empty() && self.v6_gates.is_empty() {
            return Err(NetError::GateNotReady);
        }

        // 先校验当前快照中所有门控链确实存在且首条规则属于 HELM_GATE_*
        if !self.v4_gates.is_empty() {
            let snap4 = IptablesSnapshot::parse(&self.backend.dump_save(IpFamily::V4)?);
            if check_gate_state(&snap4, &self.v4_gates) == GateState::Unknown {
                return Err(NetError::GateNotReady);
            }
        }
        if !self.v6_gates.is_empty() {
            let snap6 = IptablesSnapshot::parse(&self.backend.dump_save(IpFamily::V6)?);
            if check_gate_state(&snap6, &self.v6_gates) == GateState::Unknown {
                return Err(NetError::GateNotReady);
            }
        }

        for cmd in render_gate_switch_commands(&self.v4_gates, desired) {
            self.backend.run_iptables(IpFamily::V4, &cmd)?;
        }
        for cmd in render_gate_switch_commands(&self.v6_gates, desired) {
            self.backend.run_iptables(IpFamily::V6, &cmd)?;
        }
        self.gate_state = desired;
        Ok(())
    }

    /// 动态防回环同步：地址集合无变化且非强制时直接跳过；否则单次管道原子刷新 `LOCAL_IP_V4/V6`。
    pub fn sync_local_ips(
        &mut self,
        local_v4: &[Ipv4Net],
        local_v6: &[Ipv6Net],
        force: bool,
    ) -> Result<bool, NetError> {
        if !force && self.last_local_v4 == local_v4 && self.last_local_v6 == local_v6 {
            return Ok(false);
        }

        let snap4 = IptablesSnapshot::parse(&self.backend.dump_save(IpFamily::V4)?);
        let snap6 = IptablesSnapshot::parse(&self.backend.dump_save(IpFamily::V6)?);

        let v4_mangle = snap4.has_chain(TableKind::Mangle, "LOCAL_IP_V4");
        let v4_nat = snap4.has_chain(TableKind::Nat, "LOCAL_IP_V4");
        let v6_mangle = snap6.has_chain(TableKind::Mangle, "LOCAL_IP_V6");

        let (script4, script6) =
            render_local_ip_sync_batch(v4_mangle, v4_nat, v6_mangle, local_v4, local_v6);

        if let Some(s4) = script4 {
            self.backend.apply_restore(IpFamily::V4, &s4)?;
        }
        if let Some(s6) = script6 {
            self.backend.apply_restore(IpFamily::V6, &s6)?;
        }

        self.last_local_v4 = local_v4.to_vec();
        self.last_local_v6 = local_v6.to_vec();
        Ok(true)
    }

    /// 启用 `NET_BYPASS` 临时旁路（不清理常驻链，供 WiFi SSID/MAC 策略使用）。
    pub fn bypass_enable(&mut self) -> Result<(), NetError> {
        self.bypass_disable();
        for family in [IpFamily::V4, IpFamily::V6] {
            let snap = IptablesSnapshot::parse(&self.backend.dump_save(family)?);
            let mut targets = Vec::new();
            for table in [TableKind::Mangle, TableKind::Nat, TableKind::Filter] {
                for chain in [
                    "BOX_LOCAL",
                    "BOX_EXTERNAL",
                    "CLASH_DNS_LOCAL",
                    "CLASH_DNS_EXTERNAL",
                    "IPV6_DISABLE",
                    "IPV6_DISABLE_FWD",
                ] {
                    if snap.has_chain(table, chain) {
                        targets.push(GateTarget::new(table, chain));
                    }
                }
            }
            if let Some(script) = render_net_bypass_batch(&targets) {
                self.backend.apply_restore(family, &script)?;
            }
        }
        Ok(())
    }

    /// 移除 `NET_BYPASS` 临时旁路规则（实际移除后清理 conntrack）。
    pub fn bypass_disable(&mut self) {
        let mut removed_any = false;
        for family in [IpFamily::V4, IpFamily::V6] {
            let Ok(raw) = self.backend.dump_save(family) else {
                continue;
            };
            let snap = IptablesSnapshot::parse(&raw);
            for table in [TableKind::Mangle, TableKind::Nat, TableKind::Filter] {
                for chain in [
                    "BOX_LOCAL",
                    "BOX_EXTERNAL",
                    "CLASH_DNS_LOCAL",
                    "CLASH_DNS_EXTERNAL",
                    "BOX_INPUT_FILTER",
                    "IPV6_DISABLE",
                    "IPV6_DISABLE_FWD",
                ] {
                    if let Some(tbl) = snap.table(table) {
                        for rule in tbl.chain_rules(chain) {
                            if rule.contains("--comment NET_BYPASS")
                                || rule.contains("--comment \"NET_BYPASS\"")
                            {
                                self.delete_exact_rule_spec(family, table, chain, rule);
                                removed_any = true;
                            }
                        }
                    }
                }
            }
        }
        if removed_any {
            let _ = self.sys.flush_conntrack();
        }
    }

    /// 执行一次内存级规则完整性巡检。
    pub fn check(&self, cfg: &HelmdConfig) -> Result<CheckReport, NetError> {
        let dump = self.capture_dump(&cfg.core.tun_device)?;
        let method = self
            .effective_method
            .unwrap_or_else(|| EffectiveMethod::from(cfg.proxy.method));
        Ok(check_rules(cfg, method, &dump))
    }

    /// 执行一次内存级清理完整性巡检。
    pub fn check_is_clean(&self, cfg: &HelmdConfig) -> Result<CheckReport, NetError> {
        let dump = self.capture_dump(&cfg.core.tun_device)?;
        Ok(check_clean(cfg, &dump))
    }

    /// 巡检并在发现规则缺失/异常时执行原子自愈重建（重建失败时 `enable` 会自动 `rollback()` 防断网）。
    pub fn repair(
        &mut self,
        cfg: &HelmdConfig,
        ctx: &FirewallRuntimeContext,
    ) -> Result<RepairOutcome, NetError> {
        let report = self.check(cfg)?;
        if report.ok {
            return Ok(RepairOutcome {
                repaired: false,
                issues_before: Vec::new(),
                effective_method: self.effective_method,
                gate_state: self.gate_state,
                warnings: Vec::new(),
            });
        }

        let outcome = self.enable(cfg, ctx)?;
        Ok(RepairOutcome {
            repaired: true,
            issues_before: report.issues,
            effective_method: Some(outcome.effective_method),
            gate_state: outcome.gate_state,
            warnings: outcome.warnings,
        })
    }

    fn capture_dump(&self, tun_dev: &str) -> Result<NetStateDump, NetError> {
        let v4_raw = self.backend.dump_save(IpFamily::V4)?;
        let v6_raw = self.backend.dump_save(IpFamily::V6)?;
        let routes = self.sys.dump_route_rules()?;
        Ok(NetStateDump {
            v4: IptablesSnapshot::parse(&v4_raw),
            v6: IptablesSnapshot::parse(&v6_raw),
            routes,
            tun_device_present: self.sys.tun_device_exists(tun_dev),
        })
    }

    /// 按当前快照精确解除 Helm 钩子并销毁 Helm 自定义链（严禁无链名 `-F`）。
    fn destroy_helm_rules(&self, cfg: &HelmdConfig) {
        let dev = &cfg.core.tun_device;
        let fake4 = cfg.routing.fake_ip_range_v4.to_string();

        for family in [IpFamily::V4, IpFamily::V6] {
            let snap = self
                .backend
                .dump_save(family)
                .map(|s| IptablesSnapshot::parse(&s))
                .unwrap_or_default();

            // 1. 先摘除所有内置链钩子与跨链跳转，保证后续 -X 不会因引用计数非零失败
            for table in [TableKind::Mangle, TableKind::Nat, TableKind::Filter] {
                let Some(tbl) = snap.table(table) else {
                    continue;
                };
                for (chain, rules) in &tbl.rules_by_chain {
                    // 仅需摘除内置链钩子；自定义链内部跳转将在后续两阶段 -F / -X 中统一清空
                    if !matches!(
                        chain.as_str(),
                        "PREROUTING" | "OUTPUT" | "INPUT" | "FORWARD"
                    ) {
                        continue;
                    }
                    for rule in rules {
                        let tokens = split_iptables_tokens(rule);
                        if has_managed_jump_target(&tokens) {
                            self.delete_exact_rule_spec(family, table, chain, rule);
                        }
                    }
                }
            }

            // 2. 删除 Fake-IP ICMP DNAT（仅 IPv4 nat）
            if family == IpFamily::V4 {
                for chain in ["OUTPUT", "PREROUTING"] {
                    let args: Vec<String> = [
                        "-t",
                        "nat",
                        "-D",
                        chain,
                        "-d",
                        &fake4,
                        "-p",
                        "icmp",
                        "-j",
                        "DNAT",
                        "--to-destination",
                        "127.0.0.1",
                    ]
                    .into_iter()
                    .map(str::to_string)
                    .collect();
                    for _ in 0..4 {
                        if self.backend.run_iptables(IpFamily::V4, &args).is_err() {
                            break;
                        }
                    }
                }
            }

            // 3. 删除 TUN FORWARD 规则
            for flag in ["-o", "-i"] {
                let args: Vec<String> =
                    ["-t", "filter", "-D", "FORWARD", flag, dev, "-j", "ACCEPT"]
                        .into_iter()
                        .map(str::to_string)
                        .collect();
                for _ in 0..4 {
                    if self.backend.run_iptables(family, &args).is_err() {
                        break;
                    }
                }
            }

            // 4. 两阶段按表清空并删除所有存在的 Helm 自定义链（先全部 -F 解除跨链引用，再全部 -X）
            for table in [TableKind::Mangle, TableKind::Nat, TableKind::Filter] {
                let existing: Vec<&str> = MANAGED_CHAINS
                    .iter()
                    .copied()
                    .filter(|&c| snap.has_chain(table, c))
                    .collect();
                for &chain in &existing {
                    let _ = self.backend.run_iptables(
                        family,
                        &[
                            "-t".to_string(),
                            table.as_str().to_string(),
                            "-F".to_string(),
                            chain.to_string(),
                        ],
                    );
                }
                for &chain in &existing {
                    let _ = self.backend.run_iptables(
                        family,
                        &[
                            "-t".to_string(),
                            table.as_str().to_string(),
                            "-X".to_string(),
                            chain.to_string(),
                        ],
                    );
                }
            }
        }

        self.sys.remove_tproxy_route(IpFamily::V4);
        self.sys.remove_tproxy_route(IpFamily::V6);
        self.sys.remove_tun_forward_rules(&cfg.core.tun_device);
        let _ = self.sys.flush_conntrack();
    }

    fn delete_exact_rule_spec(
        &self,
        family: IpFamily,
        table: TableKind,
        chain: &str,
        rule_spec: &str,
    ) {
        let mut args = vec![
            "-t".to_string(),
            table.as_str().to_string(),
            "-D".to_string(),
            chain.to_string(),
        ];
        args.extend(split_iptables_tokens(rule_spec));
        let _ = self.backend.run_iptables(family, &args);
    }
}

/// 引号感知的 `iptables-save` 规则分词器，正确保留含空格的 `--comment "a b"` 参数。
fn split_iptables_tokens(rule_spec: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut escaped = false;

    for ch in rule_spec.chars() {
        if escaped {
            cur.push(ch);
            escaped = false;
            continue;
        }
        if ch == '\\' && in_quotes {
            escaped = true;
            continue;
        }
        if ch == '"' {
            in_quotes = !in_quotes;
            continue;
        }
        if ch.is_whitespace() && !in_quotes {
            if !cur.is_empty() {
                tokens.push(std::mem::take(&mut cur));
            }
        } else {
            cur.push(ch);
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    tokens
}

/// 精确 token 匹配 `-j <MANAGED_CHAIN>`，避免子串匹配误伤同名后缀链。
fn has_managed_jump_target(tokens: &[String]) -> bool {
    tokens
        .windows(2)
        .any(|w| (w[0] == "-j" || w[0] == "-g") && MANAGED_CHAINS.contains(&w[1].as_str()))
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    use super::*;
    use crate::backend::ensure_no_unscoped_flush;
    use crate::inspect::RouteRuleSnapshot;

    #[derive(Default)]
    struct MockTable {
        chains: BTreeMap<String, Vec<String>>,
    }

    impl MockTable {
        fn render(&self, name: &str) -> String {
            let mut out = format!("*{name}\n");
            for chain in self.chains.keys() {
                out.push_str(&format!(":{chain} - [0:0]\n"));
            }
            for (chain, rules) in &self.chains {
                for r in rules {
                    out.push_str(&format!("-A {chain} {r}\n"));
                }
            }
            out.push_str("COMMIT\n");
            out
        }
    }

    #[derive(Default)]
    struct MockFirewallState {
        v4: BTreeMap<TableKind, MockTable>,
        v6: BTreeMap<TableKind, MockTable>,
        tproxy_supported: bool,
        fail_restore_v6: bool,
        restore_calls: usize,
    }

    struct MockBackend {
        state: RefCell<MockFirewallState>,
    }

    impl MockBackend {
        fn new(tproxy_supported: bool) -> Self {
            Self {
                state: RefCell::new(MockFirewallState {
                    tproxy_supported,
                    ..Default::default()
                }),
            }
        }

        fn set_fail_v6_restore(&self, fail: bool) {
            self.state.borrow_mut().fail_restore_v6 = fail;
        }
    }

    impl FirewallBackend for MockBackend {
        fn apply_restore(&self, family: IpFamily, script: &str) -> Result<(), NetError> {
            let mut st = self.state.borrow_mut();
            st.restore_calls += 1;
            if family == IpFamily::V6 && st.fail_restore_v6 {
                return Err(NetError::CommandFailed {
                    cmd: "ip6tables-restore".to_string(),
                    message: "injected failure".to_string(),
                });
            }
            let tables = match family {
                IpFamily::V4 => &mut st.v4,
                IpFamily::V6 => &mut st.v6,
            };
            let mut cur: Option<TableKind> = None;
            for raw in script.lines() {
                let line = raw.trim();
                if line.is_empty() || line.starts_with('#') {
                    continue;
                }
                if let Some(t) = line.strip_prefix('*') {
                    cur = match t {
                        "mangle" => Some(TableKind::Mangle),
                        "nat" => Some(TableKind::Nat),
                        "filter" => Some(TableKind::Filter),
                        _ => None,
                    };
                    continue;
                }
                if line == "COMMIT" {
                    cur = None;
                    continue;
                }
                let Some(kind) = cur else {
                    continue;
                };
                let tbl = tables.entry(kind).or_default();
                if let Some(rest) = line.strip_prefix(':') {
                    if let Some(chain) = rest.split_whitespace().next() {
                        tbl.chains.insert(chain.to_string(), Vec::new());
                    }
                } else if let Some(rest) = line.strip_prefix("-A ") {
                    if let Some((chain, spec)) = rest.split_once(' ') {
                        let norm = spec.replace("16777216/16777216", "0x1000000/0x1000000");
                        tbl.chains.entry(chain.to_string()).or_default().push(norm);
                    }
                } else if let Some(rest) = line.strip_prefix("-I ") {
                    let toks: Vec<&str> = rest.split_whitespace().collect();
                    if toks.len() >= 2 {
                        let chain = toks[0];
                        let (pos, spec_start) =
                            if toks.get(1).and_then(|s| s.parse::<usize>().ok()).is_some() {
                                (toks[1].parse::<usize>().unwrap().saturating_sub(1), 2)
                            } else {
                                (0, 1)
                            };
                        let spec = toks[spec_start..]
                            .join(" ")
                            .replace("16777216/16777216", "0x1000000/0x1000000");
                        let list = tbl.chains.entry(chain.to_string()).or_default();
                        let idx = pos.min(list.len());
                        list.insert(idx, spec);
                    }
                }
            }
            Ok(())
        }

        fn dump_save(&self, family: IpFamily) -> Result<String, NetError> {
            let st = self.state.borrow();
            let tables = match family {
                IpFamily::V4 => &st.v4,
                IpFamily::V6 => &st.v6,
            };
            let mut out = String::new();
            for (kind, tbl) in tables {
                out.push_str(&tbl.render(kind.as_str()));
            }
            Ok(out)
        }

        fn run_iptables(&self, family: IpFamily, args: &[String]) -> Result<(), NetError> {
            ensure_no_unscoped_flush(args)?;
            let mut st = self.state.borrow_mut();
            let tables = match family {
                IpFamily::V4 => &mut st.v4,
                IpFamily::V6 => &mut st.v6,
            };
            let mut table = TableKind::Filter;
            let mut i = 0;
            if args.first().map(String::as_str) == Some("-t") {
                table = match args.get(1).map(String::as_str) {
                    Some("mangle") => TableKind::Mangle,
                    Some("nat") => TableKind::Nat,
                    _ => TableKind::Filter,
                };
                i = 2;
            }
            let op = args.get(i).map(String::as_str).unwrap_or("");
            let chain = args.get(i + 1).map(String::as_str).unwrap_or("");
            let tbl = tables.entry(table).or_default();
            match op {
                "-F" => {
                    if let Some(rules) = tbl.chains.get_mut(chain) {
                        rules.clear();
                        Ok(())
                    } else {
                        Err(NetError::CommandFailed {
                            cmd: "mock".to_string(),
                            message: "no chain".to_string(),
                        })
                    }
                }
                "-X" => {
                    tbl.chains.remove(chain);
                    Ok(())
                }
                "-R" => {
                    let pos: usize = args
                        .get(i + 2)
                        .and_then(|s| s.parse::<usize>().ok())
                        .unwrap_or(1usize)
                        .saturating_sub(1);
                    let spec = args[i + 3..].join(" ");
                    let rules =
                        tbl.chains
                            .get_mut(chain)
                            .ok_or_else(|| NetError::CommandFailed {
                                cmd: "mock".to_string(),
                                message: "no chain".to_string(),
                            })?;
                    if pos < rules.len() {
                        rules[pos] = spec;
                        Ok(())
                    } else {
                        Err(NetError::CommandFailed {
                            cmd: "mock".to_string(),
                            message: "index oob".to_string(),
                        })
                    }
                }
                "-D" => {
                    let spec = args[i + 2..].join(" ");
                    if let Some(rules) = tbl.chains.get_mut(chain) {
                        if let Some(idx) = rules.iter().position(|r| r == &spec) {
                            rules.remove(idx);
                            return Ok(());
                        }
                    }
                    Err(NetError::CommandFailed {
                        cmd: "mock".to_string(),
                        message: "rule not found".to_string(),
                    })
                }
                _ => Ok(()),
            }
        }

        fn probe_tproxy_support(&self) -> bool {
            self.state.borrow().tproxy_supported
        }
    }

    #[derive(Default)]
    struct MockSysState {
        v4_rule: bool,
        v6_rule: bool,
        tun_forward_dev: Option<String>,
        tun_bypass: bool,
        tether_offload_history: Vec<bool>,
        conntrack_flushes: usize,
        ipv6_restored_calls: usize,
        tun_present: bool,
    }

    struct MockSys {
        state: RefCell<MockSysState>,
    }

    impl MockSys {
        fn new() -> Self {
            Self {
                state: RefCell::new(MockSysState::default()),
            }
        }
    }

    impl SysNetOps for MockSys {
        fn dump_route_rules(&self) -> Result<RouteRuleSnapshot, NetError> {
            let st = self.state.borrow();
            let mut v4_rules = String::new();
            let mut v6_rules = String::new();
            let mut v4_table_2024 = String::new();
            let mut v6_table_2024 = String::new();

            if st.v4_rule {
                v4_rules.push_str("2024: from all fwmark 0x1000000/0x1000000 lookup 2024\n");
                v4_table_2024.push_str("local default dev lo scope host\n");
            }
            if st.v6_rule {
                v6_rules.push_str("2024: from all fwmark 0x1000000/0x1000000 lookup 2024\n");
                v6_table_2024.push_str("local default dev lo scope host\n");
            }
            if let Some(dev) = &st.tun_forward_dev {
                for pref in [5000, 5010, 5020, 5025, 5030, 5040, 5050, 6000, 7000] {
                    v4_rules.push_str(&format!("{pref}: from all lookup 2024\n"));
                }
                v4_table_2024.push_str(&format!("default dev {dev} scope link\n"));
            }
            if st.tun_bypass {
                v4_rules.push_str("8990: from all not iif lo goto 9010\n");
                v6_rules.push_str("8990: from all not iif lo goto 9010\n");
            }

            Ok(RouteRuleSnapshot {
                v4_rules,
                v6_rules,
                v4_table_2024,
                v6_table_2024,
            })
        }

        fn ensure_tproxy_route(&self, family: IpFamily) -> Result<(), NetError> {
            let mut st = self.state.borrow_mut();
            match family {
                IpFamily::V4 => st.v4_rule = true,
                IpFamily::V6 => st.v6_rule = true,
            }
            Ok(())
        }

        fn remove_tproxy_route(&self, family: IpFamily) {
            let mut st = self.state.borrow_mut();
            match family {
                IpFamily::V4 => st.v4_rule = false,
                IpFamily::V6 => st.v6_rule = false,
            }
        }

        fn apply_tun_forward_rules(&self, tun_dev: &str, bypass_ap: bool) -> Result<(), NetError> {
            let mut st = self.state.borrow_mut();
            st.tun_forward_dev = None;
            st.tun_bypass = false;
            if bypass_ap {
                st.tun_bypass = true;
            } else {
                st.tun_forward_dev = Some(tun_dev.to_string());
            }
            Ok(())
        }

        fn remove_tun_forward_rules(&self, _tun_dev: &str) {
            let mut st = self.state.borrow_mut();
            st.tun_forward_dev = None;
            st.tun_bypass = false;
        }

        fn list_local_ips(&self) -> (Vec<Ipv4Net>, Vec<Ipv6Net>) {
            (
                vec!["192.168.1.4/24".parse().unwrap()],
                vec!["2409:8a00::4/64".parse().unwrap()],
            )
        }

        fn tun_device_exists(&self, _tun_dev: &str) -> bool {
            self.state.borrow().tun_present
        }

        fn apply_tether_offload(&self, enabled: bool) -> Vec<String> {
            self.state.borrow_mut().tether_offload_history.push(enabled);
            Vec::new()
        }

        fn optimize_kernel_sysctls(&self, tether_offload: bool) -> Vec<String> {
            self.apply_tether_offload(tether_offload)
        }

        fn enable_ip_forward_for_tun(&self) {}

        fn disable_ipv6_interfaces(&self, _ap_list: &[String], _exclude: &[String]) -> Vec<String> {
            vec!["wlan0".to_string()]
        }

        fn restore_ipv6_interfaces(
            &self,
            _ap_list: &[String],
            _exclude: &[String],
            tracked: &[String],
            _full_ndc_reset: bool,
        ) -> Vec<String> {
            self.state.borrow_mut().ipv6_restored_calls += 1;
            tracked.to_vec()
        }

        fn flush_conntrack(&self) -> Result<(), String> {
            self.state.borrow_mut().conntrack_flushes += 1;
            Ok(())
        }
    }

    #[test]
    fn full_lifecycle_tproxy_gate_sync_bypass_and_disable_clean() {
        let cfg = HelmdConfig::default();
        let ctx = FirewallRuntimeContext {
            core_uid_gid: Some((0, 3005)),
            block_uids: vec![10321],
            ..Default::default()
        };
        let mut engine = FirewallEngine::new(MockBackend::new(true), MockSys::new());

        let outcome = engine.enable(&cfg, &ctx).expect("TPROXY 启用应成功");
        assert_eq!(outcome.effective_method, EffectiveMethod::Tproxy);
        assert_eq!(engine.phase(), FirewallPhase::Ready);
        assert_eq!(engine.gate_state(), GateState::Armed);
        assert!(engine.check(&cfg).unwrap().ok);

        // 门控快切 disarm -> arm
        engine.disarm().expect("disarm 应成功");
        assert_eq!(engine.gate_state(), GateState::Disarmed);
        engine.arm().expect("arm 应成功");
        assert_eq!(engine.gate_state(), GateState::Armed);

        // 地址未变化时跳过同步，变化时刷新
        let unchanged = engine
            .sync_local_ips(
                &["192.168.1.4/24".parse().unwrap()],
                &["2409:8a00::4/64".parse().unwrap()],
                false,
            )
            .unwrap();
        assert!(!unchanged);
        let changed = engine
            .sync_local_ips(
                &["192.168.2.9/24".parse().unwrap()],
                &["2409:8a00::9/64".parse().unwrap()],
                false,
            )
            .unwrap();
        assert!(changed);

        // 临时旁路启停
        engine.bypass_enable().expect("bypass_enable 应成功");
        let snap_after_bypass =
            IptablesSnapshot::parse(&engine.backend().dump_save(IpFamily::V4).unwrap());
        assert!(snap_after_bypass
            .has_rule_matching(TableKind::Mangle, "BOX_LOCAL", |r| r.contains("NET_BYPASS")
                && r.contains("-j RETURN")));
        engine.bypass_disable();

        // 完整停用并确认清零 + effective_method 复位 + 恢复 tether_offload=true
        let clean = engine.disable(&cfg).expect("disable 应成功");
        assert!(clean.ok, "卸载后不应有残留：{:?}", clean.issues);
        assert_eq!(engine.phase(), FirewallPhase::Stopped);
        assert_eq!(engine.effective_method(), None);
        assert_eq!(
            engine
                .sys()
                .state
                .borrow()
                .tether_offload_history
                .last()
                .copied(),
            Some(true)
        );
    }

    #[test]
    fn falls_back_to_redirect_when_tproxy_unsupported() {
        let cfg = HelmdConfig::default();
        let ctx = FirewallRuntimeContext {
            core_uid_gid: Some((0, 3005)),
            ..Default::default()
        };
        let mut engine = FirewallEngine::new(MockBackend::new(false), MockSys::new());

        let outcome = engine.enable(&cfg, &ctx).expect("降级 REDIRECT 应成功");
        assert_eq!(outcome.effective_method, EffectiveMethod::RedirectFallback);
        assert!(!outcome.warnings.is_empty());
        assert!(engine.check(&cfg).unwrap().ok);
    }

    #[test]
    fn rolls_back_atomically_and_restores_tether_offload_on_enable_failure() {
        let cfg = HelmdConfig::default();
        let ctx = FirewallRuntimeContext {
            core_uid_gid: Some((0, 3005)),
            ..Default::default()
        };
        let backend = MockBackend::new(true);
        backend.set_fail_v6_restore(true);
        let mut engine = FirewallEngine::new(backend, MockSys::new());

        let err = engine
            .enable(&cfg, &ctx)
            .expect_err("注入 IPv6 下发失败时必须报错");
        assert!(matches!(err, NetError::CommandFailed { .. }));
        assert_eq!(engine.phase(), FirewallPhase::Failed);

        // 必须自动清理掉先前成功下发的 IPv4 规则和路由，并恢复 tether_offload=true
        let clean = engine.check_is_clean(&cfg).unwrap();
        assert!(clean.ok, "回滚后必须零残留：{:?}", clean.issues);
        assert_eq!(
            engine.sys().state.borrow().tether_offload_history,
            vec![false, true]
        );
    }

    #[test]
    fn repair_skips_when_healthy_and_rebuilds_when_rules_missing() {
        let cfg = HelmdConfig::default();
        let ctx = FirewallRuntimeContext {
            core_uid_gid: Some((0, 3005)),
            ..Default::default()
        };
        let mut engine = FirewallEngine::new(MockBackend::new(true), MockSys::new());

        engine.enable(&cfg, &ctx).expect("初始启用应成功");
        let healthy = engine.repair(&cfg, &ctx).expect("健康态 repair 应成功");
        assert!(!healthy.repaired);
        assert!(healthy.issues_before.is_empty());

        // 模拟策略路由丢失，repair 必须检测到缺失并重建恢复
        engine.sys().state.borrow_mut().v4_rule = false;
        let repaired = engine.repair(&cfg, &ctx).expect("异常态 repair 应自动重建");
        assert!(repaired.repaired);
        assert!(!repaired.issues_before.is_empty());
        assert_eq!(repaired.effective_method, Some(EffectiveMethod::Tproxy));
        assert!(engine.check(&cfg).unwrap().ok);
    }

    #[test]
    fn redirect_disables_ipv6_interfaces_and_restores_when_switching_back_to_tproxy() {
        let mut cfg = HelmdConfig::default();
        cfg.routing.ipv6 = true;
        cfg.proxy.method = ProxyMethod::Redirect;
        let ctx = FirewallRuntimeContext {
            core_uid_gid: Some((0, 3005)),
            ..Default::default()
        };
        let mut engine = FirewallEngine::new(MockBackend::new(true), MockSys::new());

        let out = engine.enable(&cfg, &ctx).expect("REDIRECT 启用应成功");
        assert_eq!(out.effective_method, EffectiveMethod::Redirect);
        assert!(engine.check(&cfg).unwrap().ok);
        assert_eq!(engine.sys().state.borrow().ipv6_restored_calls, 0);
        assert_eq!(engine.disabled_ipv6_ifaces, vec!["wlan0".to_string()]);

        // 切回 TPROXY 后应自动恢复先前因 REDIRECT 禁用的 IPv6 接口
        cfg.proxy.method = ProxyMethod::Tproxy;
        let out2 = engine.enable(&cfg, &ctx).expect("切回 TPROXY 应成功");
        assert_eq!(out2.effective_method, EffectiveMethod::Tproxy);
        assert_eq!(engine.sys().state.borrow().ipv6_restored_calls, 1);
        assert!(engine.disabled_ipv6_ifaces.is_empty());
    }

    #[test]
    fn tether_offload_disables_when_any_share_switch_enabled_and_enables_when_all_off() {
        let ctx = FirewallRuntimeContext {
            core_uid_gid: Some((0, 3005)),
            ..Default::default()
        };

        for ap in [false, true] {
            for usb in [false, true] {
                for bt in [false, true] {
                    let mut cfg = HelmdConfig::default();
                    cfg.hotspot.enable_ap_proxy = ap;
                    cfg.hotspot.enable_usb_proxy = usb;
                    cfg.hotspot.enable_bt_proxy = bt;
                    // 即使配置文件手动写了相反的 tether_offload，引擎也应严格遵循 !(ap || usb || bt)
                    cfg.hotspot.tether_offload = ap || usb || bt;

                    let mut engine = FirewallEngine::new(MockBackend::new(true), MockSys::new());
                    engine.enable(&cfg, &ctx).expect("启用应成功");
                    let expected = !(ap || usb || bt);
                    assert_eq!(
                        engine.sys().state.borrow().tether_offload_history,
                        vec![expected],
                        "ap={ap}, usb={usb}, bt={bt} 期望 tether_offload={expected}"
                    );
                }
            }
        }
    }

    #[test]
    fn core_to_tproxy_switch_cleans_tun_rules_and_routes() {
        let mut core_cfg = HelmdConfig::default();
        core_cfg.proxy.mode = ProxyMode::Core;
        core_cfg.hotspot.enable_ap_proxy = true;
        core_cfg.hotspot.enable_usb_proxy = true;
        core_cfg.hotspot.enable_bt_proxy = true;

        let sys = MockSys::new();
        sys.state.borrow_mut().tun_present = true;
        let mut engine = FirewallEngine::new(MockBackend::new(true), sys);
        let ctx = FirewallRuntimeContext {
            core_uid_gid: Some((0, 3005)),
            ..Default::default()
        };

        // 1. 先启用纯 Core/TUN（零自定义链，仅有 TUN 策略路由 + FORWARD ACCEPT）
        engine.enable(&core_cfg, &ctx).expect("Core 启用应成功");
        assert!(engine.check(&core_cfg).unwrap().ok);
        assert_eq!(
            engine.sys().state.borrow().tun_forward_dev.as_deref(),
            Some("Meta")
        );

        // 2. 切回 TPROXY（模拟旧 TUN 设备尚未消失的竞态），必须先清理全部 TUN 路由与 FORWARD 规则
        let mut tproxy_cfg = core_cfg.clone();
        tproxy_cfg.proxy.mode = ProxyMode::Blacklist;
        tproxy_cfg.proxy.method = ProxyMethod::Tproxy;
        engine
            .enable(&tproxy_cfg, &ctx)
            .expect("从 Core 切回 TPROXY 应成功");

        assert!(engine.check(&tproxy_cfg).unwrap().ok);
        assert_eq!(
            engine.sys().state.borrow().tun_forward_dev,
            None,
            "切回 TPROXY 后不得残留 table 2024 default dev Meta 与 pref 5000..8000"
        );
        let v4_snap = IptablesSnapshot::parse(&engine.backend().dump_save(IpFamily::V4).unwrap());
        let v6_snap = IptablesSnapshot::parse(&engine.backend().dump_save(IpFamily::V6).unwrap());
        assert!(
            !v4_snap.has_rule_matching(TableKind::Filter, "FORWARD", |r| r.contains("Meta")),
            "切回 TPROXY 后 v4 FORWARD 不得残留 TUN 放行规则"
        );
        assert!(
            !v6_snap.has_rule_matching(TableKind::Filter, "FORWARD", |r| r.contains("Meta")),
            "切回 TPROXY 后 v6 FORWARD 不得残留 TUN 放行规则"
        );
    }

    #[test]
    fn core_mode_applies_tether_offload_when_share_proxy_enabled() {
        let mut cfg = HelmdConfig::default();
        cfg.proxy.mode = ProxyMode::Core;
        cfg.hotspot.enable_ap_proxy = true;
        cfg.hotspot.enable_usb_proxy = false;
        cfg.hotspot.enable_bt_proxy = false;

        let sys = MockSys::new();
        sys.state.borrow_mut().tun_present = true;
        let mut engine = FirewallEngine::new(MockBackend::new(true), sys);
        let ctx = FirewallRuntimeContext {
            core_uid_gid: Some((0, 3005)),
            ..Default::default()
        };

        engine.enable(&cfg, &ctx).expect("Core 模式启用应成功");
        assert_eq!(
            engine.sys().state.borrow().tether_offload_history,
            vec![false],
            "纯 Core/TUN 开启共享代理时必须关闭 tether_offload"
        );

        engine.disable(&cfg).expect("Core 模式停用应成功");
        assert_eq!(
            engine.sys().state.borrow().tether_offload_history,
            vec![false, true],
            "停用后必须恢复 tether_offload=true"
        );
    }

    #[test]
    fn emergency_clean_unconditionally_restores_ipv6_and_redirect_disable_restores_ipv6() {
        // 1. 全新引擎实例（无 tracked 状态，且配置 ipv6=true / TPROXY）执行 emergency_clean 也必须恢复 IPv6
        let cfg = HelmdConfig::default();
        let mut fresh = FirewallEngine::new(MockBackend::new(true), MockSys::new());
        let report = fresh.emergency_clean(&cfg).expect("emergency_clean 应成功");
        assert!(report.ok);
        assert_eq!(
            fresh.sys().state.borrow().ipv6_restored_calls,
            1,
            "emergency_clean 必须无条件执行 restore_ipv6_interfaces"
        );

        // 2. REDIRECT 模式下即便 disabled_ipv6_ifaces 为空（如重启后），disable/rollback 也应恢复 IPv6
        let mut redir_cfg = HelmdConfig::default();
        redir_cfg.routing.ipv6 = true;
        redir_cfg.proxy.method = ProxyMethod::Redirect;
        let mut redir_engine = FirewallEngine::new(MockBackend::new(true), MockSys::new());
        redir_engine.disable(&redir_cfg).expect("disable 应成功");
        assert_eq!(
            redir_engine.sys().state.borrow().ipv6_restored_calls,
            1,
            "REDIRECT 模式 disable 必须恢复 IPv6"
        );
        redir_engine.rollback(&redir_cfg);
        assert_eq!(
            redir_engine.sys().state.borrow().ipv6_restored_calls,
            2,
            "REDIRECT 模式 rollback 必须恢复 IPv6"
        );
    }

    #[test]
    fn ipv6_disable_respects_gate_disarm_and_net_bypass() {
        let mut cfg = HelmdConfig::default();
        cfg.routing.ipv6 = false;
        let ctx = FirewallRuntimeContext {
            core_uid_gid: Some((0, 3005)),
            ..Default::default()
        };
        let mut engine = FirewallEngine::new(MockBackend::new(true), MockSys::new());
        engine.enable(&cfg, &ctx).expect("启用应成功");

        engine.disarm().expect("disarm 应覆盖 IPV6_DISABLE 门控");
        let snap6 = IptablesSnapshot::parse(&engine.backend().dump_save(IpFamily::V6).unwrap());
        assert_eq!(
            check_gate_state(
                &snap6,
                &[
                    GateTarget::new(TableKind::Filter, "IPV6_DISABLE"),
                    GateTarget::new(TableKind::Filter, "IPV6_DISABLE_FWD"),
                ]
            ),
            GateState::Disarmed
        );

        engine.arm().expect("arm 应恢复 IPV6_DISABLE 门控");
        engine
            .bypass_enable()
            .expect("bypass_enable 应同时挂接 IPV6_DISABLE/IPV6_DISABLE_FWD");
        let snap6_bypass =
            IptablesSnapshot::parse(&engine.backend().dump_save(IpFamily::V6).unwrap());
        assert!(
            snap6_bypass.has_rule_matching(TableKind::Filter, "IPV6_DISABLE", |r| r
                .contains("NET_BYPASS")
                && r.contains("-j RETURN"))
        );
        assert!(
            snap6_bypass.has_rule_matching(TableKind::Filter, "IPV6_DISABLE_FWD", |r| r
                .contains("NET_BYPASS")
                && r.contains("-j RETURN"))
        );

        engine.bypass_disable();
        let snap6_after =
            IptablesSnapshot::parse(&engine.backend().dump_save(IpFamily::V6).unwrap());
        assert!(
            !snap6_after.has_rule_matching(TableKind::Filter, "IPV6_DISABLE", |r| r
                .contains("NET_BYPASS"))
        );
        assert!(
            !snap6_after.has_rule_matching(TableKind::Filter, "IPV6_DISABLE_FWD", |r| r
                .contains("NET_BYPASS"))
        );
    }
}
