//! 声明式防火墙中间表示（`RulePlan` IR）与 `iptables-restore --noflush` 批处理渲染。
//!
//! 统一覆盖 `TPROXY`（IPv4/IPv6）、`REDIRECT` / `REDIRECT_FALLBACK`、`MIXED`、`TUN(core)`、
//! `CLASH_DNS_*`、`BOX_INPUT_FILTER`、`HELM_BLOCK`、`AP_DNS_BYPASS`、`IPV6_DISABLE` 与 `HELM_GATE_ON/OFF`。

use std::collections::BTreeMap;
use std::net::IpAddr;

use helm_config::{CoreEngine, HelmdConfig, ProxyMode};
use helm_proto::GateState;
use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};

use crate::engine::{EffectiveMethod, FirewallRuntimeContext};

/// TPROXY 策略路由使用的 fwmark（`0x1000000/0x1000000`）。
pub const FWMARK_MASK_DEC: &str = "16777216";
pub const FWMARK_PAIR_DEC: &str = "16777216/16777216";
pub const FWMARK_HEX: &str = "0x1000000/0x1000000";

/// TUN/MIXED 部分共享直连旁路使用的 fwmark（`0x2000000/0x2000000`，独立于 TPROXY mark）。
pub const TUN_BYPASS_FWMARK_PAIR_DEC: &str = "33554432/33554432";
pub const TUN_BYPASS_FWMARK_HEX: &str = "0x2000000/0x2000000";

/// Helm 策略路由表编号与规则优先级（`pref 2024` / `table 2024`）。
pub const ROUTE_TABLE_ID: u32 = 2024;

/// Helm 管理的全部自定义链名（清理与巡检严格限定于此集合，严禁全局 `-F`）。
pub const MANAGED_CHAINS: &[&str] = &[
    "BOX_EXTERNAL",
    "BOX_LOCAL",
    "BOX_BYPASS",
    "BOX_INPUT_FILTER",
    "CLASH_DNS_EXTERNAL",
    "CLASH_DNS_LOCAL",
    "DIVERT",
    "LOCAL_IP_V4",
    "LOCAL_IP_V6",
    "HELM_GATE_ON",
    "HELM_BLOCK",
    "AP_DNS_BYPASS",
    "AP_DNS6_BYPASS",
    "HELM_TUN_BYPASS",
    "IPV6_DISABLE",
    "IPV6_DISABLE_FWD",
    "HELM_REDIR_UDP_REJECT",
    "HELM_REDIR_UDP_REJECT_FWD",
    "HELM_TPROXY_PROBE",
];

/// IP 协议族。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum IpFamily {
    V4,
    V6,
}

/// Netfilter 表类型（固定排序确保渲染稳定可复现）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TableKind {
    Mangle,
    Nat,
    Filter,
}

impl TableKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mangle => "mangle",
            Self::Nat => "nat",
            Self::Filter => "filter",
        }
    }
}

/// 门控目标链（首条规则为 `HELM_GATE_ON` / `HELM_GATE_OFF`）。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct GateTarget {
    pub table: TableKind,
    pub chain: String,
}

impl GateTarget {
    pub fn new(table: TableKind, chain: impl Into<String>) -> Self {
        Self {
            table,
            chain: chain.into(),
        }
    }
}

/// 单张表内的声明式规则批次（对应 `iptables-restore` 的 `*<table> ... COMMIT`）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TablePlan {
    /// 需要声明并清空（`:<CHAIN> - [0:0]`）的自定义链，保持插入顺序。
    pub chains: Vec<String>,
    /// 按执行顺序排列的规则行（不含 `COMMIT`）。
    pub rules: Vec<String>,
}

impl TablePlan {
    pub fn declare_chain(&mut self, chain: impl Into<String>) {
        let name = chain.into();
        if !self.chains.iter().any(|c| c == &name) {
            self.chains.push(name);
        }
    }

    pub fn push_rule(&mut self, rule: impl Into<String>) {
        self.rules.push(rule.into());
    }

    pub fn is_empty(&self) -> bool {
        self.chains.is_empty() && self.rules.is_empty()
    }
}

/// 单协议族的一次完整 `iptables-restore --noflush` 批处理计划。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestoreBatch {
    pub tables: BTreeMap<TableKind, TablePlan>,
}

impl RestoreBatch {
    pub fn table_mut(&mut self, kind: TableKind) -> &mut TablePlan {
        self.tables.entry(kind).or_default()
    }

    pub fn is_empty(&self) -> bool {
        self.tables.values().all(TablePlan::is_empty)
    }

    /// 渲染为标准 `iptables-restore --noflush` 文本，可直接经 stdin 管道提交。
    pub fn render(&self) -> String {
        let mut out = String::new();
        for (kind, plan) in &self.tables {
            if plan.is_empty() {
                continue;
            }
            out.push('*');
            out.push_str(kind.as_str());
            out.push('\n');
            for chain in &plan.chains {
                out.push(':');
                out.push_str(chain);
                out.push_str(" - [0:0]\n");
            }
            for rule in &plan.rules {
                out.push_str(rule);
                out.push('\n');
            }
            out.push_str("COMMIT\n");
        }
        out
    }
}

/// 完整一次 `enable` 的双栈防火墙规则计划与门控元数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RulePlan {
    pub effective_method: EffectiveMethod,
    pub v4: RestoreBatch,
    pub v6: RestoreBatch,
    pub v4_gates: Vec<GateTarget>,
    pub v6_gates: Vec<GateTarget>,
    pub needs_tproxy_v4_route: bool,
    pub needs_tproxy_v6_route: bool,
    pub needs_tun_forward_rules: bool,
    pub needs_tun_bypass_rules: bool,
}

/// 判断是否应挂载 `CLASH_DNS_*` 全局 DNS 劫持链。
pub fn should_enable_dns_forward(cfg: &HelmdConfig) -> bool {
    cfg.core.mihomo_dns_forward
}

/// 计算 IPv6 `CLASH_DNS_EXTERNAL` TPROXY 目标端口：
/// - `meow` 核心原生支持双栈透明 UDP DNS（`[::]:1053`），直送 `clash_dns_port`，避免进入主 TPROXY 口堆积 `DNS_Hijack` 伪连接；
/// - `mihomo` 核心的 DNS 监听口不支持 TPROXY 直送，回退至主 `tproxy_port`（1536）保证兼容不断网。
pub fn ipv6_dns_tproxy_port(cfg: &HelmdConfig) -> u16 {
    match cfg.core.engine {
        CoreEngine::Meow => cfg.ports.clash_dns_port,
        CoreEngine::Mihomo => cfg.ports.tproxy_port,
    }
}

/// 根据强类型配置与运行时上下文（UID/GID、本机 IP、过滤名单、断网名单）构建统一 `RulePlan`。
pub fn build_rule_plan(
    cfg: &HelmdConfig,
    method: EffectiveMethod,
    ctx: &FirewallRuntimeContext,
) -> RulePlan {
    let mut plan = RulePlan {
        effective_method: method,
        v4: RestoreBatch::default(),
        v6: RestoreBatch::default(),
        v4_gates: Vec::new(),
        v6_gates: Vec::new(),
        needs_tproxy_v4_route: false,
        needs_tproxy_v6_route: false,
        needs_tun_forward_rules: false,
        needs_tun_bypass_rules: false,
    };

    let tun_mode_active = cfg.proxy.mode == ProxyMode::Core || method == EffectiveMethod::Mixed;

    if tun_mode_active {
        if cfg.hotspot.any_share_proxy_enabled() {
            plan.needs_tun_forward_rules = true;
        } else {
            plan.needs_tun_bypass_rules = true;
        }
    }

    if cfg.proxy.mode != ProxyMode::Core {
        match method {
            EffectiveMethod::Tproxy => {
                build_tproxy_v4(cfg, ctx, &mut plan);
                if cfg.routing.ipv6 {
                    build_tproxy_v6(cfg, ctx, &mut plan);
                }
            }
            EffectiveMethod::Redirect
            | EffectiveMethod::RedirectFallback
            | EffectiveMethod::Mixed => {
                build_redirect_v4(cfg, ctx, &mut plan);
            }
        }
    }

    // TUN 热点转发 FORWARD 放行（IPv4 + IPv6）
    if plan.needs_tun_forward_rules {
        let dev = &cfg.core.tun_device;
        let f4 = plan.v4.table_mut(TableKind::Filter);
        f4.push_rule(format!("-I FORWARD -o {dev} -j ACCEPT"));
        f4.push_rule(format!("-I FORWARD -i {dev} -j ACCEPT"));

        let f6 = plan.v6.table_mut(TableKind::Filter);
        f6.push_rule(format!("-I FORWARD -o {dev} -j ACCEPT"));
        f6.push_rule(format!("-I FORWARD -i {dev} -j ACCEPT"));
    }

    // 共享直连旁路（未开启代理的 Wi-Fi 热点 / USB / 蓝牙网口组）
    let bypassed_share_ifaces = cfg.hotspot.bypassed_share_ifaces();
    // Core(TUN) / MIXED 部分共享开启、部分关闭时，在 mangle/PREROUTING 对未代理共享口打旁路 mark，
    // 配合 ip rule pref 5025 (fwmark 0x2000000/0x2000000 goto 6000) 精准绕过 TUN，与 AP_DNS_BYPASS 对齐
    if plan.needs_tun_forward_rules && !bypassed_share_ifaces.is_empty() {
        append_tun_share_bypass(&bypassed_share_ifaces, &mut plan.v4);
    }
    if !bypassed_share_ifaces.is_empty() && should_enable_dns_forward(cfg) {
        append_ap_dns_bypass(cfg, &bypassed_share_ifaces, &mut plan);
    }

    let is_pure_redirect = cfg.proxy.mode != ProxyMode::Core
        && matches!(
            method,
            EffectiveMethod::Redirect | EffectiveMethod::RedirectFallback
        );

    // IPv6 禁用保护链（ipv6 = false，或纯 REDIRECT 模式防 Fake-IPv6 黑洞）
    if !cfg.routing.ipv6 || is_pure_redirect {
        append_ipv6_disable_filter(cfg, ctx, &mut plan.v6, &mut plan.v6_gates);
    }

    // 纯 REDIRECT 模式下拒绝发往 Fake-IPv4 的非 53 UDP（如 QUIC/HTTP3），促使客户端快速回落 TCP
    if is_pure_redirect {
        append_redirect_fake_udp_reject(cfg, ctx, &mut plan.v4);
    }

    // UID 断网链（HELM_BLOCK，替代 box.block）
    if !ctx.block_uids.is_empty() {
        append_helm_block(&ctx.block_uids, &mut plan.v4, IpFamily::V4);
        append_helm_block(&ctx.block_uids, &mut plan.v6, IpFamily::V6);
    }

    plan
}

fn build_tproxy_v4(cfg: &HelmdConfig, ctx: &FirewallRuntimeContext, plan: &mut RulePlan) {
    plan.needs_tproxy_v4_route = true;
    let need_bypass = cfg.proxy.mode == ProxyMode::Blacklist && !ctx.proxy_uids.is_empty();
    let need_dns = should_enable_dns_forward(cfg);

    // 1. *mangle
    {
        let m = plan.v4.table_mut(TableKind::Mangle);
        m.declare_chain("BOX_EXTERNAL");
        m.declare_chain("BOX_LOCAL");
        if need_bypass {
            m.declare_chain("BOX_BYPASS");
        }
        m.declare_chain("LOCAL_IP_V4");
        m.declare_chain("DIVERT");
        m.declare_chain("HELM_GATE_ON");

        // LOCAL_IP_V4 初始填充
        for ip in &ctx.local_ipv4s {
            m.push_rule(format!("-A LOCAL_IP_V4 -d {ip} -j ACCEPT"));
        }

        if need_bypass {
            for uid in &ctx.proxy_uids {
                m.push_rule(format!(
                    "-A BOX_BYPASS -m owner --uid-owner {uid} -j ACCEPT"
                ));
            }
        }

        // BOX_EXTERNAL：首条门控 -> 仅在开启 DNS 劫持时放行 UDP/53 给 NAT（TCP/53 走代理防泄露） -> transparent socket -> 内网/本机绕过 -> TPROXY
        m.push_rule("-A BOX_EXTERNAL -m comment --comment HELM_GATE_ON -j HELM_GATE_ON");
        if need_dns {
            m.push_rule("-A BOX_EXTERNAL -p udp --dport 53 -j RETURN");
        }
        m.push_rule(format!(
            "-A BOX_EXTERNAL -p tcp -m socket --transparent -j MARK --set-xmark {FWMARK_PAIR_DEC}"
        ));
        m.push_rule(format!(
            "-A BOX_EXTERNAL -p udp -m socket --transparent -j MARK --set-xmark {FWMARK_PAIR_DEC}"
        ));
        m.push_rule("-A BOX_EXTERNAL -m socket -j RETURN");
        for subnet in &cfg.routing.intranet {
            m.push_rule(format!("-A BOX_EXTERNAL -d {subnet} -j RETURN"));
        }
        m.push_rule("-A BOX_EXTERNAL -j LOCAL_IP_V4");
        m.push_rule(format!(
            "-A BOX_EXTERNAL -p tcp -i lo -j TPROXY --on-port {} --tproxy-mark {FWMARK_PAIR_DEC}",
            cfg.ports.tproxy_port
        ));
        m.push_rule(format!(
            "-A BOX_EXTERNAL -p udp -i lo -j TPROXY --on-port {} --tproxy-mark {FWMARK_PAIR_DEC}",
            cfg.ports.tproxy_port
        ));
        for iface in cfg.hotspot.proxied_share_ifaces() {
            m.push_rule(format!(
                "-A BOX_EXTERNAL -p tcp -i {iface} -j TPROXY --on-port {} --tproxy-mark {FWMARK_PAIR_DEC}",
                cfg.ports.tproxy_port
            ));
            m.push_rule(format!(
                "-A BOX_EXTERNAL -p udp -i {iface} -j TPROXY --on-port {} --tproxy-mark {FWMARK_PAIR_DEC}",
                cfg.ports.tproxy_port
            ));
        }

        // BOX_LOCAL：首条门控 -> IKE/NAT-T -> 核心进程豁免 -> CONNMARK 还原 -> DNS -> 出站豁免 -> 内网/本机 -> 分流打标 -> CONNMARK 保存
        m.push_rule("-A BOX_LOCAL -m comment --comment HELM_GATE_ON -j HELM_GATE_ON");
        if cfg.routing.bypass_ike_natt {
            for port in &cfg.routing.bypass_ike_natt_ports {
                m.push_rule(format!("-A BOX_LOCAL -p udp --dport {port} -j RETURN"));
            }
        }
        if let Some((uid, gid)) = ctx.core_uid_gid {
            m.push_rule(format!(
                "-A BOX_LOCAL -m owner --uid-owner {uid} --gid-owner {gid} -j RETURN"
            ));
        }
        m.push_rule(format!(
            "-A BOX_LOCAL -j CONNMARK --restore-mark --nfmask {FWMARK_MASK_DEC} --ctmask {FWMARK_MASK_DEC}"
        ));
        m.push_rule(format!(
            "-A BOX_LOCAL -m mark --mark {FWMARK_PAIR_DEC} -j ACCEPT"
        ));
        if need_dns {
            m.push_rule("-A BOX_LOCAL -p udp --dport 53 -j RETURN");
        }

        for ignore in &cfg.routing.ignore_out_list {
            m.push_rule(format!("-A BOX_LOCAL -o {ignore} -j RETURN"));
        }
        for subnet in &cfg.routing.intranet {
            m.push_rule(format!("-A BOX_LOCAL -d {subnet} -j RETURN"));
        }
        m.push_rule("-A BOX_LOCAL -j LOCAL_IP_V4");

        append_tproxy_local_filter(cfg, ctx, m, None);

        m.push_rule(format!(
            "-A BOX_LOCAL -j CONNMARK --save-mark --nfmask {FWMARK_MASK_DEC} --ctmask {FWMARK_MASK_DEC}"
        ));

        // DIVERT
        m.push_rule("-A DIVERT -m comment --comment HELM_GATE_ON -j HELM_GATE_ON");
        m.push_rule(format!("-A DIVERT -j MARK --set-xmark {FWMARK_PAIR_DEC}"));
        m.push_rule("-A DIVERT -j ACCEPT");

        // PREROUTING 挂载顺序：先插入 BOX_EXTERNAL 再插入 DIVERT，确保 DIVERT 位于首条
        m.push_rule("-I PREROUTING -j BOX_EXTERNAL");
        m.push_rule("-I PREROUTING -p tcp -m socket -j DIVERT");
        m.push_rule("-I OUTPUT -j BOX_LOCAL");

        plan.v4_gates
            .push(GateTarget::new(TableKind::Mangle, "BOX_EXTERNAL"));
        plan.v4_gates
            .push(GateTarget::new(TableKind::Mangle, "BOX_LOCAL"));
        plan.v4_gates
            .push(GateTarget::new(TableKind::Mangle, "DIVERT"));
    }

    // 2. *nat（IPv4 DNS 劫持 + Fake-IP ICMP DNAT）
    {
        let n = plan.v4.table_mut(TableKind::Nat);
        if need_dns {
            append_nat_dns_chains(cfg, ctx, n, &mut plan.v4_gates);
        }
        n.push_rule(format!(
            "-A OUTPUT -d {} -p icmp -j DNAT --to-destination 127.0.0.1",
            cfg.routing.fake_ip_range_v4
        ));
        n.push_rule(format!(
            "-A PREROUTING -d {} -p icmp -j DNAT --to-destination 127.0.0.1",
            cfg.routing.fake_ip_range_v4
        ));
    }

    // 3. *filter（BOX_INPUT_FILTER）
    append_input_filter(&mut plan.v4, &mut plan.v4_gates, IpFamily::V4);
}

fn build_tproxy_v6(cfg: &HelmdConfig, ctx: &FirewallRuntimeContext, plan: &mut RulePlan) {
    plan.needs_tproxy_v6_route = true;
    let need_bypass = cfg.proxy.mode == ProxyMode::Blacklist && !ctx.proxy_uids.is_empty();
    let need_dns = should_enable_dns_forward(cfg);
    let fake6 = cfg.routing.fake_ip_range6.to_string();

    {
        let m = plan.v6.table_mut(TableKind::Mangle);
        m.declare_chain("BOX_EXTERNAL");
        m.declare_chain("BOX_LOCAL");
        if need_bypass {
            m.declare_chain("BOX_BYPASS");
        }
        m.declare_chain("LOCAL_IP_V6");
        if need_dns {
            m.declare_chain("CLASH_DNS_EXTERNAL");
            m.declare_chain("CLASH_DNS_LOCAL");
        }
        m.declare_chain("DIVERT");
        m.declare_chain("HELM_GATE_ON");

        // LOCAL_IP_V6 初始填充（保留 UDP/53 走代理）
        for ip6 in &ctx.local_ipv6s {
            m.push_rule(format!(
                "-A LOCAL_IP_V6 -d {ip6} -p udp ! --dport 53 -j ACCEPT"
            ));
            m.push_rule(format!("-A LOCAL_IP_V6 -d {ip6} ! -p udp -j ACCEPT"));
        }

        if need_bypass {
            for uid in &ctx.proxy_uids {
                m.push_rule(format!(
                    "-A BOX_BYPASS -m owner --uid-owner {uid} -j ACCEPT"
                ));
            }
        }

        // BOX_EXTERNAL (IPv6)
        m.push_rule("-A BOX_EXTERNAL -m comment --comment HELM_GATE_ON -j HELM_GATE_ON");
        m.push_rule(format!(
            "-A BOX_EXTERNAL -p tcp -m socket --transparent -j MARK --set-xmark {FWMARK_PAIR_DEC}"
        ));
        m.push_rule(format!(
            "-A BOX_EXTERNAL -p udp -m socket --transparent -j MARK --set-xmark {FWMARK_PAIR_DEC}"
        ));
        m.push_rule("-A BOX_EXTERNAL -m socket -j RETURN");
        m.push_rule("-A BOX_EXTERNAL -s fe80::/10 -j RETURN");

        // IPv6 Fake-IP 优先走 TPROXY（避开 fc00::/7 内网绕过）
        m.push_rule(format!(
            "-A BOX_EXTERNAL -d {fake6} -m comment --comment HELM_FAKE6"
        ));
        m.push_rule(format!(
            "-A BOX_EXTERNAL -d {fake6} -p tcp -i lo -j TPROXY --on-port {} --tproxy-mark {FWMARK_PAIR_DEC}",
            cfg.ports.tproxy_port
        ));
        m.push_rule(format!(
            "-A BOX_EXTERNAL -d {fake6} -p udp -i lo -j TPROXY --on-port {} --tproxy-mark {FWMARK_PAIR_DEC}",
            cfg.ports.tproxy_port
        ));
        let proxied_share_ifaces = cfg.hotspot.proxied_share_ifaces();
        for iface in &proxied_share_ifaces {
            m.push_rule(format!(
                "-A BOX_EXTERNAL -d {fake6} -p tcp -i {iface} -j TPROXY --on-port {} --tproxy-mark {FWMARK_PAIR_DEC}",
                cfg.ports.tproxy_port
            ));
            m.push_rule(format!(
                "-A BOX_EXTERNAL -d {fake6} -p udp -i {iface} -j TPROXY --on-port {} --tproxy-mark {FWMARK_PAIR_DEC}",
                cfg.ports.tproxy_port
            ));
        }

        for subnet6 in &cfg.routing.intranet6 {
            m.push_rule(format!(
                "-A BOX_EXTERNAL -d {subnet6} -p udp ! --dport 53 -j RETURN"
            ));
            m.push_rule(format!("-A BOX_EXTERNAL -d {subnet6} ! -p udp -j RETURN"));
        }
        m.push_rule("-A BOX_EXTERNAL -j LOCAL_IP_V6");
        m.push_rule(format!(
            "-A BOX_EXTERNAL -p tcp -i lo -j TPROXY --on-port {} --tproxy-mark {FWMARK_PAIR_DEC}",
            cfg.ports.tproxy_port
        ));
        m.push_rule(format!(
            "-A BOX_EXTERNAL -p udp -i lo -j TPROXY --on-port {} --tproxy-mark {FWMARK_PAIR_DEC}",
            cfg.ports.tproxy_port
        ));
        for iface in &proxied_share_ifaces {
            m.push_rule(format!(
                "-A BOX_EXTERNAL -p tcp -i {iface} -j TPROXY --on-port {} --tproxy-mark {FWMARK_PAIR_DEC}",
                cfg.ports.tproxy_port
            ));
            m.push_rule(format!(
                "-A BOX_EXTERNAL -p udp -i {iface} -j TPROXY --on-port {} --tproxy-mark {FWMARK_PAIR_DEC}",
                cfg.ports.tproxy_port
            ));
        }

        // BOX_LOCAL (IPv6)
        m.push_rule("-A BOX_LOCAL -m comment --comment HELM_GATE_ON -j HELM_GATE_ON");
        if cfg.routing.bypass_ike_natt {
            for port in &cfg.routing.bypass_ike_natt_ports {
                m.push_rule(format!("-A BOX_LOCAL -p udp --dport {port} -j RETURN"));
            }
        }
        if let Some((uid, gid)) = ctx.core_uid_gid {
            m.push_rule(format!(
                "-A BOX_LOCAL -m owner --uid-owner {uid} --gid-owner {gid} -j RETURN"
            ));
        }
        m.push_rule(format!(
            "-A BOX_LOCAL -j CONNMARK --restore-mark --nfmask {FWMARK_MASK_DEC} --ctmask {FWMARK_MASK_DEC}"
        ));
        m.push_rule(format!(
            "-A BOX_LOCAL -m mark --mark {FWMARK_PAIR_DEC} -j ACCEPT"
        ));
        if need_dns {
            m.push_rule("-A BOX_LOCAL -p udp --dport 53 -j RETURN");
        }
        for ignore in &cfg.routing.ignore_out_list {
            m.push_rule(format!("-A BOX_LOCAL -o {ignore} -j RETURN"));
        }
        m.push_rule("-A BOX_LOCAL -s fe80::/10 -j RETURN");

        // IPv6 Fake-IP 在 BOX_LOCAL 中优先分流打标并保存 CONNMARK
        m.push_rule(format!(
            "-A BOX_LOCAL -d {fake6} -m comment --comment HELM_FAKE6"
        ));
        append_tproxy_local_filter(cfg, ctx, m, Some(&fake6));
        m.push_rule(format!(
            "-A BOX_LOCAL -d {fake6} -m mark --mark {FWMARK_PAIR_DEC} -j CONNMARK --save-mark --nfmask {FWMARK_MASK_DEC} --ctmask {FWMARK_MASK_DEC}"
        ));

        for subnet6 in &cfg.routing.intranet6 {
            m.push_rule(format!(
                "-A BOX_LOCAL -d {subnet6} -p udp ! --dport 53 -j RETURN"
            ));
            m.push_rule(format!("-A BOX_LOCAL -d {subnet6} ! -p udp -j RETURN"));
        }
        m.push_rule("-A BOX_LOCAL -j LOCAL_IP_V6");

        append_tproxy_local_filter(cfg, ctx, m, None);

        m.push_rule(format!(
            "-A BOX_LOCAL -j CONNMARK --save-mark --nfmask {FWMARK_MASK_DEC} --ctmask {FWMARK_MASK_DEC}"
        ));

        if need_dns {
            m.push_rule("-A CLASH_DNS_EXTERNAL -m comment --comment HELM_GATE_ON -j HELM_GATE_ON");
            let dns_port = ipv6_dns_tproxy_port(cfg);
            m.push_rule(format!(
                "-A CLASH_DNS_EXTERNAL -i lo -p udp --dport 53 -j TPROXY --on-port {dns_port} --tproxy-mark {FWMARK_PAIR_DEC}"
            ));
            for iface in &proxied_share_ifaces {
                m.push_rule(format!(
                    "-A CLASH_DNS_EXTERNAL -i {iface} -p udp --dport 53 -j TPROXY --on-port {dns_port} --tproxy-mark {FWMARK_PAIR_DEC}"
                ));
            }

            m.push_rule("-A CLASH_DNS_LOCAL -m comment --comment HELM_GATE_ON -j HELM_GATE_ON");
            if let Some((uid, gid)) = ctx.core_uid_gid {
                m.push_rule(format!(
                    "-A CLASH_DNS_LOCAL -m owner --uid-owner {uid} --gid-owner {gid} -j RETURN"
                ));
            }
            m.push_rule(format!(
                "-A CLASH_DNS_LOCAL -p udp --dport 53 -j MARK --set-xmark {FWMARK_PAIR_DEC}"
            ));
        }

        // DIVERT
        m.push_rule("-A DIVERT -m comment --comment HELM_GATE_ON -j HELM_GATE_ON");
        m.push_rule(format!("-A DIVERT -j MARK --set-xmark {FWMARK_PAIR_DEC}"));
        m.push_rule("-A DIVERT -j ACCEPT");

        m.push_rule("-I PREROUTING -j BOX_EXTERNAL");
        if need_dns {
            m.push_rule("-I PREROUTING -j CLASH_DNS_EXTERNAL");
        }
        m.push_rule("-I PREROUTING -p tcp -m socket -j DIVERT");
        // OUTPUT 挂载顺序：先插入 CLASH_DNS_LOCAL 再插入 BOX_LOCAL，确保内核按 BOX_LOCAL -> CLASH_DNS_LOCAL 顺序执行
        if need_dns {
            m.push_rule("-I OUTPUT -j CLASH_DNS_LOCAL");
        }
        m.push_rule("-I OUTPUT -j BOX_LOCAL");

        plan.v6_gates
            .push(GateTarget::new(TableKind::Mangle, "BOX_EXTERNAL"));
        plan.v6_gates
            .push(GateTarget::new(TableKind::Mangle, "BOX_LOCAL"));
        plan.v6_gates
            .push(GateTarget::new(TableKind::Mangle, "DIVERT"));
        if need_dns {
            plan.v6_gates
                .push(GateTarget::new(TableKind::Mangle, "CLASH_DNS_EXTERNAL"));
            plan.v6_gates
                .push(GateTarget::new(TableKind::Mangle, "CLASH_DNS_LOCAL"));
        }
    }

    append_input_filter(&mut plan.v6, &mut plan.v6_gates, IpFamily::V6);
}

fn build_redirect_v4(cfg: &HelmdConfig, ctx: &FirewallRuntimeContext, plan: &mut RulePlan) {
    let need_bypass = cfg.proxy.mode == ProxyMode::Blacklist && !ctx.proxy_uids.is_empty();
    let need_dns = should_enable_dns_forward(cfg);

    {
        let n = plan.v4.table_mut(TableKind::Nat);
        n.declare_chain("BOX_EXTERNAL");
        n.declare_chain("BOX_LOCAL");
        if need_bypass {
            n.declare_chain("BOX_BYPASS");
        }
        n.declare_chain("LOCAL_IP_V4");
        n.declare_chain("HELM_GATE_ON");

        for ip in &ctx.local_ipv4s {
            n.push_rule(format!("-A LOCAL_IP_V4 -d {ip} -j ACCEPT"));
        }

        if need_bypass {
            for uid in &ctx.proxy_uids {
                n.push_rule(format!(
                    "-A BOX_BYPASS -m owner --uid-owner {uid} -j ACCEPT"
                ));
            }
        }

        n.push_rule("-A BOX_EXTERNAL -m comment --comment HELM_GATE_ON -j HELM_GATE_ON");
        for subnet in &cfg.routing.intranet {
            n.push_rule(format!("-A BOX_EXTERNAL -d {subnet} -j RETURN"));
        }
        n.push_rule("-A BOX_EXTERNAL -j LOCAL_IP_V4");
        n.push_rule(format!(
            "-A BOX_EXTERNAL -p tcp -i lo -j REDIRECT --to-ports {}",
            cfg.ports.redir_port
        ));
        for iface in cfg.hotspot.proxied_share_ifaces() {
            n.push_rule(format!(
                "-A BOX_EXTERNAL -p tcp -i {iface} -j REDIRECT --to-ports {}",
                cfg.ports.redir_port
            ));
        }

        n.push_rule("-A BOX_LOCAL -m comment --comment HELM_GATE_ON -j HELM_GATE_ON");
        if let Some((uid, gid)) = ctx.core_uid_gid {
            n.push_rule(format!(
                "-A BOX_LOCAL -m owner --uid-owner {uid} --gid-owner {gid} -j RETURN"
            ));
        }
        if need_dns {
            n.push_rule("-A BOX_LOCAL -p udp --dport 53 -j RETURN");
        }
        for ignore in &cfg.routing.ignore_out_list {
            n.push_rule(format!("-A BOX_LOCAL -o {ignore} -j RETURN"));
        }
        for subnet in &cfg.routing.intranet {
            n.push_rule(format!("-A BOX_LOCAL -d {subnet} -j RETURN"));
        }
        n.push_rule("-A BOX_LOCAL -j LOCAL_IP_V4");

        match cfg.proxy.mode {
            ProxyMode::Blacklist => {
                for gid in &cfg.proxy.gid_list {
                    n.push_rule(format!("-A BOX_LOCAL -m owner --gid-owner {gid} -j RETURN"));
                }
                if need_bypass {
                    n.push_rule("-A BOX_LOCAL -j BOX_BYPASS");
                }
                n.push_rule(format!(
                    "-A BOX_LOCAL -p tcp -j REDIRECT --to-ports {}",
                    cfg.ports.redir_port
                ));
            }
            ProxyMode::Whitelist => {
                for uid in &ctx.proxy_uids {
                    n.push_rule(format!(
                        "-A BOX_LOCAL -p tcp -m owner --uid-owner {uid} -j REDIRECT --to-ports {}",
                        cfg.ports.redir_port
                    ));
                }
                for gid in &cfg.proxy.gid_list {
                    n.push_rule(format!(
                        "-A BOX_LOCAL -p tcp -m owner --gid-owner {gid} -j REDIRECT --to-ports {}",
                        cfg.ports.redir_port
                    ));
                }
            }
            ProxyMode::Core => {}
        }

        n.push_rule("-I PREROUTING -j BOX_EXTERNAL");
        n.push_rule("-I OUTPUT -j BOX_LOCAL");

        plan.v4_gates
            .push(GateTarget::new(TableKind::Nat, "BOX_EXTERNAL"));
        plan.v4_gates
            .push(GateTarget::new(TableKind::Nat, "BOX_LOCAL"));

        if need_dns {
            append_nat_dns_chains(cfg, ctx, n, &mut plan.v4_gates);
        }

        n.push_rule(format!(
            "-A OUTPUT -d {} -p icmp -j DNAT --to-destination 127.0.0.1",
            cfg.routing.fake_ip_range_v4
        ));
        n.push_rule(format!(
            "-A PREROUTING -d {} -p icmp -j DNAT --to-destination 127.0.0.1",
            cfg.routing.fake_ip_range_v4
        ));
    }

    append_input_filter(&mut plan.v4, &mut plan.v4_gates, IpFamily::V4);
}

fn append_tproxy_local_filter(
    cfg: &HelmdConfig,
    ctx: &FirewallRuntimeContext,
    m: &mut TablePlan,
    dst_filter: Option<&str>,
) {
    let dst = dst_filter.map(|d| format!("-d {d} ")).unwrap_or_default();
    match cfg.proxy.mode {
        ProxyMode::Blacklist => {
            for gid in &cfg.proxy.gid_list {
                m.push_rule(format!(
                    "-A BOX_LOCAL {dst}-m owner --gid-owner {gid} -j RETURN"
                ));
            }
            if !ctx.proxy_uids.is_empty() {
                m.push_rule(format!("-A BOX_LOCAL {dst}-j BOX_BYPASS"));
            }
            m.push_rule(format!(
                "-A BOX_LOCAL {dst}-p tcp -j MARK --set-xmark {FWMARK_PAIR_DEC}"
            ));
            m.push_rule(format!(
                "-A BOX_LOCAL {dst}-p udp -j MARK --set-xmark {FWMARK_PAIR_DEC}"
            ));
        }
        ProxyMode::Whitelist => {
            for uid in &ctx.proxy_uids {
                m.push_rule(format!(
                    "-A BOX_LOCAL {dst}-p tcp -m owner --uid-owner {uid} -j MARK --set-xmark {FWMARK_PAIR_DEC}"
                ));
                m.push_rule(format!(
                    "-A BOX_LOCAL {dst}-p udp -m owner --uid-owner {uid} -j MARK --set-xmark {FWMARK_PAIR_DEC}"
                ));
            }
            for gid in &cfg.proxy.gid_list {
                m.push_rule(format!(
                    "-A BOX_LOCAL {dst}-p tcp -m owner --gid-owner {gid} -j MARK --set-xmark {FWMARK_PAIR_DEC}"
                ));
                m.push_rule(format!(
                    "-A BOX_LOCAL {dst}-p udp -m owner --gid-owner {gid} -j MARK --set-xmark {FWMARK_PAIR_DEC}"
                ));
            }
        }
        ProxyMode::Core => {}
    }
}

fn append_nat_dns_chains(
    cfg: &HelmdConfig,
    ctx: &FirewallRuntimeContext,
    n: &mut TablePlan,
    gates: &mut Vec<GateTarget>,
) {
    n.declare_chain("CLASH_DNS_EXTERNAL");
    n.declare_chain("CLASH_DNS_LOCAL");
    n.declare_chain("HELM_GATE_ON");

    n.push_rule("-A CLASH_DNS_EXTERNAL -m comment --comment HELM_GATE_ON -j HELM_GATE_ON");
    n.push_rule(format!(
        "-A CLASH_DNS_EXTERNAL -i lo -p udp --dport 53 -j REDIRECT --to-ports {}",
        cfg.ports.clash_dns_port
    ));
    for iface in cfg.hotspot.proxied_share_ifaces() {
        n.push_rule(format!(
            "-A CLASH_DNS_EXTERNAL -i {iface} -p udp --dport 53 -j REDIRECT --to-ports {}",
            cfg.ports.clash_dns_port
        ));
    }
    n.push_rule("-I PREROUTING -j CLASH_DNS_EXTERNAL");

    n.push_rule("-A CLASH_DNS_LOCAL -m comment --comment HELM_GATE_ON -j HELM_GATE_ON");
    if let Some((uid, gid)) = ctx.core_uid_gid {
        n.push_rule(format!(
            "-A CLASH_DNS_LOCAL -m owner --uid-owner {uid} --gid-owner {gid} -j RETURN"
        ));
    }
    n.push_rule(format!(
        "-A CLASH_DNS_LOCAL -p udp --dport 53 -j REDIRECT --to-ports {}",
        cfg.ports.clash_dns_port
    ));
    n.push_rule("-I OUTPUT -j CLASH_DNS_LOCAL");

    gates.push(GateTarget::new(TableKind::Nat, "CLASH_DNS_EXTERNAL"));
    gates.push(GateTarget::new(TableKind::Nat, "CLASH_DNS_LOCAL"));
}

fn append_input_filter(batch: &mut RestoreBatch, gates: &mut Vec<GateTarget>, family: IpFamily) {
    let (localhost, icmp_proto) = match family {
        IpFamily::V4 => ("127.0.0.1", "icmp"),
        IpFamily::V6 => ("::1", "ipv6-icmp"),
    };
    let f = batch.table_mut(TableKind::Filter);
    f.declare_chain("BOX_INPUT_FILTER");
    f.declare_chain("HELM_GATE_ON");
    f.push_rule("-A BOX_INPUT_FILTER -m comment --comment HELM_GATE_ON -j HELM_GATE_ON");
    f.push_rule("-A BOX_INPUT_FILTER -i lo -j RETURN");
    f.push_rule(format!("-A BOX_INPUT_FILTER -p {icmp_proto} -j RETURN"));
    f.push_rule(format!("-A BOX_INPUT_FILTER -d {localhost} -j DROP"));
    f.push_rule("-I INPUT -j BOX_INPUT_FILTER");

    gates.push(GateTarget::new(TableKind::Filter, "BOX_INPUT_FILTER"));
}

fn append_tun_share_bypass(bypassed_ifaces: &[String], batch_v4: &mut RestoreBatch) {
    let m = batch_v4.table_mut(TableKind::Mangle);
    m.declare_chain("HELM_TUN_BYPASS");
    for iface in bypassed_ifaces {
        m.push_rule(format!(
            "-A HELM_TUN_BYPASS -i {iface} -j MARK --set-xmark {TUN_BYPASS_FWMARK_PAIR_DEC}"
        ));
    }
    m.push_rule("-I PREROUTING -j HELM_TUN_BYPASS");
}

fn append_ap_dns_bypass(cfg: &HelmdConfig, bypassed_ifaces: &[String], plan: &mut RulePlan) {
    let n = plan.v4.table_mut(TableKind::Nat);
    n.declare_chain("AP_DNS_BYPASS");
    if let Some(IpAddr::V4(dns_v4)) = cfg.hotspot.ap_bypass_dns {
        for iface in bypassed_ifaces {
            for priv_cidr in ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"] {
                n.push_rule(format!(
                    "-A AP_DNS_BYPASS -i {iface} -d {priv_cidr} -p udp --dport 53 -j DNAT --to-destination {dns_v4}:53"
                ));
                n.push_rule(format!(
                    "-A AP_DNS_BYPASS -i {iface} -d {priv_cidr} -p tcp --dport 53 -j DNAT --to-destination {dns_v4}:53"
                ));
            }
        }
    }
    n.push_rule("-I PREROUTING 1 -j AP_DNS_BYPASS");

    if cfg.routing.ipv6 {
        let f6 = plan.v6.table_mut(TableKind::Filter);
        f6.declare_chain("AP_DNS6_BYPASS");
        for iface in bypassed_ifaces {
            f6.push_rule(format!(
                "-A AP_DNS6_BYPASS -i {iface} -p udp --dport 53 -j REJECT --reject-with icmp6-port-unreachable"
            ));
            f6.push_rule(format!(
                "-A AP_DNS6_BYPASS -i {iface} -p tcp --dport 53 -j REJECT --reject-with tcp-reset"
            ));
        }
        f6.push_rule("-I INPUT 1 -j AP_DNS6_BYPASS");
    }
}

fn append_ipv6_disable_filter(
    cfg: &HelmdConfig,
    ctx: &FirewallRuntimeContext,
    batch_v6: &mut RestoreBatch,
    v6_gates: &mut Vec<GateTarget>,
) {
    let fake6 = cfg.routing.fake_ip_range6;
    let f6 = batch_v6.table_mut(TableKind::Filter);
    f6.declare_chain("HELM_GATE_ON");
    f6.declare_chain("IPV6_DISABLE");
    f6.push_rule("-A IPV6_DISABLE -m comment --comment HELM_GATE_ON -j HELM_GATE_ON");
    f6.push_rule("-A IPV6_DISABLE -o lo -j RETURN");
    if let Some((uid, gid)) = ctx.core_uid_gid {
        f6.push_rule(format!(
            "-A IPV6_DISABLE -m owner --uid-owner {uid} --gid-owner {gid} -j RETURN"
        ));
    }
    f6.push_rule(format!(
        "-A IPV6_DISABLE -d {fake6} -p tcp -j REJECT --reject-with tcp-reset"
    ));
    f6.push_rule(format!(
        "-A IPV6_DISABLE -d {fake6} -j REJECT --reject-with icmp6-port-unreachable"
    ));
    f6.push_rule("-A IPV6_DISABLE -m owner --uid-owner 0-9999 -j RETURN");
    f6.push_rule("-A IPV6_DISABLE -p tcp -j REJECT --reject-with tcp-reset");
    f6.push_rule("-A IPV6_DISABLE -j REJECT --reject-with icmp6-port-unreachable");
    f6.push_rule("-I OUTPUT 1 -j IPV6_DISABLE");

    f6.declare_chain("IPV6_DISABLE_FWD");
    f6.push_rule("-A IPV6_DISABLE_FWD -m comment --comment HELM_GATE_ON -j HELM_GATE_ON");
    f6.push_rule("-A IPV6_DISABLE_FWD -j REJECT --reject-with icmp6-port-unreachable");
    for iface in cfg.hotspot.all_share_ifaces() {
        f6.push_rule(format!("-I FORWARD 1 -i {iface} -j IPV6_DISABLE_FWD"));
    }

    v6_gates.push(GateTarget::new(TableKind::Filter, "IPV6_DISABLE"));
    v6_gates.push(GateTarget::new(TableKind::Filter, "IPV6_DISABLE_FWD"));
}

fn append_redirect_fake_udp_reject(
    cfg: &HelmdConfig,
    ctx: &FirewallRuntimeContext,
    batch_v4: &mut RestoreBatch,
) {
    let f4 = batch_v4.table_mut(TableKind::Filter);
    f4.declare_chain("HELM_REDIR_UDP_REJECT");
    if let Some((uid, gid)) = ctx.core_uid_gid {
        f4.push_rule(format!(
            "-A HELM_REDIR_UDP_REJECT -m owner --uid-owner {uid} --gid-owner {gid} -j RETURN"
        ));
    }
    f4.push_rule(format!(
        "-A HELM_REDIR_UDP_REJECT -d {} -p udp ! --dport 53 -j REJECT --reject-with icmp-port-unreachable",
        cfg.routing.fake_ip_range_v4
    ));
    f4.push_rule("-I OUTPUT 1 -j HELM_REDIR_UDP_REJECT");

    // FORWARD 链严禁引用含 -m owner 的自定义链（内核 xt_owner 仅允许 OUTPUT/POSTROUTING），拆分独立链承接热点转发
    f4.declare_chain("HELM_REDIR_UDP_REJECT_FWD");
    f4.push_rule(format!(
        "-A HELM_REDIR_UDP_REJECT_FWD -d {} -p udp ! --dport 53 -j REJECT --reject-with icmp-port-unreachable",
        cfg.routing.fake_ip_range_v4
    ));
    f4.push_rule("-I FORWARD 1 -j HELM_REDIR_UDP_REJECT_FWD");
}

fn append_helm_block(uids: &[u32], batch: &mut RestoreBatch, family: IpFamily) {
    let icmp_reject = match family {
        IpFamily::V4 => "icmp-port-unreachable",
        IpFamily::V6 => "icmp6-port-unreachable",
    };
    let f = batch.table_mut(TableKind::Filter);
    f.declare_chain("HELM_BLOCK");
    for uid in uids {
        f.push_rule(format!(
            "-A HELM_BLOCK -m owner --uid-owner {uid} -p tcp -j REJECT --reject-with tcp-reset"
        ));
        f.push_rule(format!(
            "-A HELM_BLOCK -m owner --uid-owner {uid} -j REJECT --reject-with {icmp_reject}"
        ));
    }
    f.push_rule("-I OUTPUT 1 -j HELM_BLOCK");
}

/// 生成动态同步 `LOCAL_IP_V4` / `LOCAL_IP_V6` 的 `iptables-restore --noflush` 批处理文本。
pub fn render_local_ip_sync_batch(
    v4_mangle: bool,
    v4_nat: bool,
    v6_mangle: bool,
    local_v4: &[Ipv4Net],
    local_v6: &[Ipv6Net],
) -> (Option<String>, Option<String>) {
    let mut b4 = RestoreBatch::default();
    if v4_mangle {
        let t = b4.table_mut(TableKind::Mangle);
        t.declare_chain("LOCAL_IP_V4");
        for ip in local_v4 {
            t.push_rule(format!("-A LOCAL_IP_V4 -d {ip} -j ACCEPT"));
        }
    }
    if v4_nat {
        let t = b4.table_mut(TableKind::Nat);
        t.declare_chain("LOCAL_IP_V4");
        for ip in local_v4 {
            t.push_rule(format!("-A LOCAL_IP_V4 -d {ip} -j ACCEPT"));
        }
    }

    let mut b6 = RestoreBatch::default();
    if v6_mangle {
        let t = b6.table_mut(TableKind::Mangle);
        t.declare_chain("LOCAL_IP_V6");
        for ip6 in local_v6 {
            t.push_rule(format!(
                "-A LOCAL_IP_V6 -d {ip6} -p udp ! --dport 53 -j ACCEPT"
            ));
            t.push_rule(format!("-A LOCAL_IP_V6 -d {ip6} ! -p udp -j ACCEPT"));
        }
    }

    (
        (!b4.is_empty()).then(|| b4.render()),
        (!b6.is_empty()).then(|| b6.render()),
    )
}

/// 生成 `arm` / `disarm` 门控替换命令参数列表（精准替换每条门控链的第 1 条规则）。
pub fn render_gate_switch_commands(targets: &[GateTarget], desired: GateState) -> Vec<Vec<String>> {
    let (marker, jump) = match desired {
        GateState::Armed => ("HELM_GATE_ON", "HELM_GATE_ON"),
        GateState::Disarmed | GateState::Unknown => ("HELM_GATE_OFF", "RETURN"),
    };

    targets
        .iter()
        .map(|g| {
            vec![
                "-t".to_string(),
                g.table.as_str().to_string(),
                "-R".to_string(),
                g.chain.clone(),
                "1".to_string(),
                "-m".to_string(),
                "comment".to_string(),
                "--comment".to_string(),
                marker.to_string(),
                "-j".to_string(),
                jump.to_string(),
            ]
        })
        .collect()
}

/// 生成 `NET_BYPASS` 临时旁路批处理（针对当前存在的目标链在第 2 位插入 `RETURN` 语义旁路规则，
/// 既放行目标链剩余规则又不跳过内置链上的 OEM 后续链）。
pub fn render_net_bypass_batch(existing_targets: &[GateTarget]) -> Option<String> {
    let mut batch = RestoreBatch::default();
    for g in existing_targets {
        if !matches!(
            g.chain.as_str(),
            "BOX_LOCAL"
                | "BOX_EXTERNAL"
                | "CLASH_DNS_LOCAL"
                | "CLASH_DNS_EXTERNAL"
                | "IPV6_DISABLE"
                | "IPV6_DISABLE_FWD"
        ) {
            continue;
        }
        let tbl = batch.table_mut(g.table);
        // 插入第 2 位（位于第 1 条 HELM_GATE_ON/OFF 门控之后），避免挤走门控位导致 arm/disarm 报 GateNotReady
        tbl.push_rule(format!(
            "-I {} 2 -m comment --comment NET_BYPASS -j RETURN",
            g.chain
        ));
    }
    (!batch.is_empty()).then(|| batch.render())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_ctx() -> FirewallRuntimeContext {
        FirewallRuntimeContext {
            core_uid_gid: Some((0, 3005)),
            proxy_uids: vec![10139, 99_910_139],
            block_uids: vec![10321],
            local_ipv4s: vec!["192.168.1.4/24".parse().unwrap()],
            local_ipv6s: vec!["2409:8a00::1/64".parse().unwrap()],
            tun_device_present: false,
        }
    }

    #[test]
    fn renders_tproxy_dual_stack_with_fake6_gate_and_block() {
        let cfg = HelmdConfig::default();
        let plan = build_rule_plan(&cfg, EffectiveMethod::Tproxy, &sample_ctx());
        let v4 = plan.v4.render();
        let v6 = plan.v6.render();

        assert!(plan.needs_tproxy_v4_route);
        assert!(plan.needs_tproxy_v6_route);
        assert!(v4.contains("*mangle\n"));
        assert!(v4.contains("*nat\n"));
        assert!(v4.contains("*filter\n"));
        assert!(v4.contains("-A BOX_EXTERNAL -m comment --comment HELM_GATE_ON -j HELM_GATE_ON"));
        assert!(v4.contains("-A BOX_BYPASS -m owner --uid-owner 10139 -j ACCEPT"));
        assert!(v4.contains("-A LOCAL_IP_V4 -d 192.168.1.4/24 -j ACCEPT"));
        assert!(v4.contains(
            "-A HELM_BLOCK -m owner --uid-owner 10321 -p tcp -j REJECT --reject-with tcp-reset"
        ));

        // IPv6 必须包含 HELM_FAKE6 优先规则且先于 fc00::/7
        let fake6_pos = v6.find("HELM_FAKE6").expect("IPv6 应包含 HELM_FAKE6");
        let fc00_pos = v6.find("-d fc00::/7").expect("IPv6 应包含 fc00::/7");
        assert!(
            fake6_pos < fc00_pos,
            "HELM_FAKE6 必须排在 fc00::/7 绕过之前"
        );
        assert!(v6.contains("CLASH_DNS_EXTERNAL"));
        assert!(v6.contains("icmp6-port-unreachable"));
    }

    #[test]
    fn renders_redirect_and_ap_dns_bypass_when_ap_proxy_disabled() {
        let mut cfg = HelmdConfig::default();
        cfg.hotspot.enable_ap_proxy = false;
        cfg.routing.ipv6 = false;
        let plan = build_rule_plan(&cfg, EffectiveMethod::Redirect, &sample_ctx());
        let v4 = plan.v4.render();
        let v6 = plan.v6.render();

        assert!(!plan.needs_tproxy_v4_route);
        assert!(v4.contains("-A BOX_EXTERNAL -p tcp -i lo -j REDIRECT --to-ports 7891"));
        assert!(!v4.contains("-i wlan+ -j REDIRECT"));
        assert!(v4.contains(":AP_DNS_BYPASS - [0:0]"));
        assert!(v4.contains("--to-destination 223.5.5.5:53"));
        // IPv6 禁用时应注入 IPV6_DISABLE 与 IPV6_DISABLE_FWD，且链首放行 lo 防 [::1] RST 卡死
        assert!(v6.contains(":IPV6_DISABLE - [0:0]"));
        assert!(v6.contains(":IPV6_DISABLE_FWD - [0:0]"));
        let lo_pos = v6
            .find("-A IPV6_DISABLE -o lo -j RETURN")
            .expect("IPV6_DISABLE 链首必须放行 -o lo");
        let uid_pos = v6
            .find("-A IPV6_DISABLE -m owner --uid-owner 0-9999 -j RETURN")
            .expect("IPV6_DISABLE 应包含 uid-owner 豁免");
        let reject_pos = v6
            .find("-A IPV6_DISABLE -p tcp -j REJECT --reject-with tcp-reset")
            .expect("IPV6_DISABLE 应包含 tcp-reset 拒绝规则");
        assert!(
            lo_pos < uid_pos && lo_pos < reject_pos,
            "-o lo -j RETURN 必须排在 IPV6_DISABLE 链首"
        );
    }

    #[test]
    fn renders_core_tun_mode_and_gate_switch_commands() {
        let mut cfg = HelmdConfig::default();
        cfg.proxy.mode = ProxyMode::Core;
        let plan = build_rule_plan(&cfg, EffectiveMethod::Tproxy, &sample_ctx());
        assert!(plan.needs_tun_forward_rules);
        assert!(!plan.needs_tproxy_v4_route);
        assert!(plan.v4.render().contains("-I FORWARD -o Meta -j ACCEPT"));
        assert!(plan.v6.render().contains("-I FORWARD -i Meta -j ACCEPT"));

        let cmds = render_gate_switch_commands(
            &[GateTarget::new(TableKind::Mangle, "BOX_EXTERNAL")],
            GateState::Disarmed,
        );
        assert_eq!(
            cmds[0],
            vec![
                "-t",
                "mangle",
                "-R",
                "BOX_EXTERNAL",
                "1",
                "-m",
                "comment",
                "--comment",
                "HELM_GATE_OFF",
                "-j",
                "RETURN",
            ]
        );
    }

    #[test]
    fn pure_redirect_enables_ipv6_disable_and_fake_udp_reject_even_when_ipv6_true() {
        let mut cfg = HelmdConfig::default();
        cfg.routing.ipv6 = true;
        let plan = build_rule_plan(&cfg, EffectiveMethod::Redirect, &sample_ctx());
        let v4 = plan.v4.render();
        let v6 = plan.v6.render();

        assert!(v6.contains(":IPV6_DISABLE - [0:0]"));
        assert!(v6.contains("-I OUTPUT 1 -j IPV6_DISABLE"));
        let core_pos = v6
            .find("-A IPV6_DISABLE -m owner --uid-owner 0 --gid-owner 3005 -j RETURN")
            .expect("IPV6_DISABLE 应精确豁免核心 uid+gid");
        let fake6_tcp_pos = v6
            .find("-A IPV6_DISABLE -d fdfe:dcba:9876::/64 -p tcp -j REJECT --reject-with tcp-reset")
            .expect("IPV6_DISABLE 应拦截 Fake-IPv6 TCP");
        let fake6_any_pos = v6
            .find("-A IPV6_DISABLE -d fdfe:dcba:9876::/64 -j REJECT --reject-with icmp6-port-unreachable")
            .expect("IPV6_DISABLE 应拦截 Fake-IPv6 非 TCP");
        let sys_uid_pos = v6
            .find("-A IPV6_DISABLE -m owner --uid-owner 0-9999 -j RETURN")
            .expect("IPV6_DISABLE 应保留 0-9999 系统放行");
        assert!(
            core_pos < fake6_tcp_pos
                && fake6_tcp_pos < fake6_any_pos
                && fake6_any_pos < sys_uid_pos,
            "IPV6_DISABLE 顺序必须满足：核心豁免 < Fake-IPv6 REJECT < 0-9999 系统放行"
        );

        assert!(v4.contains(":HELM_REDIR_UDP_REJECT - [0:0]"));
        assert!(v4.contains(":HELM_REDIR_UDP_REJECT_FWD - [0:0]"));
        assert!(v4.contains(
            "-A HELM_REDIR_UDP_REJECT -d 198.18.0.0/16 -p udp ! --dport 53 -j REJECT --reject-with icmp-port-unreachable"
        ));
        assert!(v4.contains(
            "-A HELM_REDIR_UDP_REJECT_FWD -d 198.18.0.0/16 -p udp ! --dport 53 -j REJECT --reject-with icmp-port-unreachable"
        ));
        assert!(v4.contains("-I OUTPUT 1 -j HELM_REDIR_UDP_REJECT"));
        assert!(v4.contains("-I FORWARD 1 -j HELM_REDIR_UDP_REJECT_FWD"));
        assert!(
            !v4.contains("-I FORWARD 1 -j HELM_REDIR_UDP_REJECT\n"),
            "FORWARD 不得挂载含 -m owner 的 HELM_REDIR_UDP_REJECT"
        );
        assert!(
            !v4.lines()
                .any(|l| l.starts_with("-A HELM_REDIR_UDP_REJECT_FWD ") && l.contains("-m owner")),
            "HELM_REDIR_UDP_REJECT_FWD 不得包含 -m owner"
        );
        assert!(v4.contains("-A BOX_LOCAL -p udp --dport 53 -j RETURN"));
        assert!(!v4.contains("-p tcp --dport 53 -j RETURN"));

        // MIXED 模式由 TUN 承接 UDP/IPv6，不应挂载 HELM_REDIR_UDP_REJECT 或强制禁用 IPv6
        let mixed = build_rule_plan(&cfg, EffectiveMethod::Mixed, &sample_ctx());
        let mv4 = mixed.v4.render();
        let mv6 = mixed.v6.render();
        assert!(!mv4.contains("HELM_REDIR_UDP_REJECT"));
        assert!(!mv6.contains("IPV6_DISABLE"));
    }

    #[test]
    fn no_forward_input_or_prerouting_chain_uses_xt_owner() {
        use std::collections::{BTreeMap, BTreeSet, VecDeque};

        fn assert_batch_hook_safe(label: &str, batch: &RestoreBatch) {
            for (table_kind, plan) in &batch.tables {
                let mut chain_rules: BTreeMap<String, Vec<String>> = BTreeMap::new();
                for rule in &plan.rules {
                    let tokens: Vec<&str> = rule.split_whitespace().collect();
                    if tokens.len() < 2 {
                        continue;
                    }
                    let chain = match tokens[0] {
                        "-A" | "-I" => tokens[1].to_string(),
                        _ => continue,
                    };
                    chain_rules.entry(chain).or_default().push(rule.clone());
                }

                let mut visited = BTreeSet::new();
                let mut queue = VecDeque::new();
                for hook in ["PREROUTING", "INPUT", "FORWARD"] {
                    if chain_rules.contains_key(hook) {
                        visited.insert(hook.to_string());
                        queue.push_back(hook.to_string());
                    }
                }

                while let Some(chain) = queue.pop_front() {
                    if let Some(rules) = chain_rules.get(&chain) {
                        for rule in rules {
                            assert!(
                                !rule.contains("-m owner"),
                                "[{label}][{:?}] 非 OUTPUT/POSTROUTING 可达链 `{chain}` 不得包含 -m owner：{rule}",
                                table_kind
                            );
                            let tokens: Vec<&str> = rule.split_whitespace().collect();
                            for win in tokens.windows(2) {
                                if win[0] == "-j" {
                                    let target = win[1];
                                    if chain_rules.contains_key(target)
                                        && visited.insert(target.to_string())
                                    {
                                        queue.push_back(target.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        let ctx = sample_ctx();
        for ipv6 in [false, true] {
            for enable_ap_proxy in [false, true] {
                for mode in [ProxyMode::Blacklist, ProxyMode::Whitelist, ProxyMode::Core] {
                    for method in [
                        EffectiveMethod::Tproxy,
                        EffectiveMethod::Redirect,
                        EffectiveMethod::RedirectFallback,
                        EffectiveMethod::Mixed,
                    ] {
                        let mut cfg = HelmdConfig::default();
                        cfg.routing.ipv6 = ipv6;
                        cfg.hotspot.enable_ap_proxy = enable_ap_proxy;
                        cfg.proxy.mode = mode;
                        let plan = build_rule_plan(&cfg, method, &ctx);
                        let label = format!(
                            "ipv6={ipv6},ap={enable_ap_proxy},mode={mode:?},method={method:?}"
                        );
                        assert_batch_hook_safe(&format!("{label},v4"), &plan.v4);
                        assert_batch_hook_safe(&format!("{label},v6"), &plan.v6);
                    }
                }
            }
        }
    }

    #[test]
    fn splits_wifi_usb_and_bluetooth_share_rules_independently() {
        // 场景 1：仅开 USB 共享代理，关闭 Wi-Fi 热点与蓝牙共享
        let mut cfg = HelmdConfig::default();
        cfg.hotspot.enable_ap_proxy = false;
        cfg.hotspot.enable_usb_proxy = true;
        cfg.hotspot.enable_bt_proxy = false;
        let plan = build_rule_plan(&cfg, EffectiveMethod::Tproxy, &sample_ctx());
        let v4 = plan.v4.render();
        let v6 = plan.v6.render();

        // USB 网口进入 TPROXY 与 CLASH_DNS_EXTERNAL 白名单，且不应出现在直连旁路链
        assert!(v4.contains("-A BOX_EXTERNAL -p tcp -i rndis+ -j TPROXY"));
        assert!(v4.contains("-A BOX_EXTERNAL -p tcp -i usb+ -j TPROXY"));
        assert!(v4.contains("-A CLASH_DNS_EXTERNAL -i lo -p udp --dport 53 -j REDIRECT"));
        assert!(v4.contains("-A CLASH_DNS_EXTERNAL -i rndis+ -p udp --dport 53 -j REDIRECT"));
        assert!(!v4.contains("-A AP_DNS_BYPASS -i rndis+ "));

        // Wi-Fi 热点与蓝牙网口不进入 TPROXY 与 CLASH_DNS_EXTERNAL，进入 DNS 直连旁路
        assert!(!v4.contains("-A BOX_EXTERNAL -p tcp -i wlan+ -j TPROXY"));
        assert!(!v4.contains("-A BOX_EXTERNAL -p tcp -i bt-pan+ -j TPROXY"));
        assert!(!v4.contains("-A CLASH_DNS_EXTERNAL -i wlan+ -p udp --dport 53"));
        assert!(!v4.contains("-A CLASH_DNS_EXTERNAL -i bt-pan+ -p udp --dport 53"));
        assert!(v4.contains("-A AP_DNS_BYPASS -i wlan+ "));
        assert!(v4.contains("-A AP_DNS_BYPASS -i bt-pan+ "));
        assert!(v6.contains("-A AP_DNS6_BYPASS -i bt-pan+ "));

        // 场景 2：仅开蓝牙共享代理（bt-pan+ / bnep+），关闭热点与 USB
        cfg.hotspot.enable_usb_proxy = false;
        cfg.hotspot.enable_bt_proxy = true;
        let bt_plan = build_rule_plan(&cfg, EffectiveMethod::Tproxy, &sample_ctx());
        let bt_v4 = bt_plan.v4.render();
        let bt_v6 = bt_plan.v6.render();
        assert!(bt_v4.contains("-A BOX_EXTERNAL -p tcp -i bt-pan+ -j TPROXY"));
        assert!(bt_v4.contains("-A BOX_EXTERNAL -p udp -i bnep+ -j TPROXY"));
        assert!(bt_v6.contains("-A BOX_EXTERNAL -p tcp -i bt-pan+ -j TPROXY"));
        assert!(!bt_v4.contains("-A BOX_EXTERNAL -p tcp -i rndis+ -j TPROXY"));
        assert!(!bt_v4.contains("-A CLASH_DNS_EXTERNAL -i rndis+ -p udp --dport 53"));
        assert!(bt_v4.contains("-A CLASH_DNS_EXTERNAL -i bt-pan+ -p udp --dport 53 -j REDIRECT"));

        // 场景 3：三开关全关且处于 Core/TUN 模式 -> 启用 TUN 旁路而非转发
        cfg.hotspot.enable_ap_proxy = false;
        cfg.hotspot.enable_usb_proxy = false;
        cfg.hotspot.enable_bt_proxy = false;
        cfg.proxy.mode = ProxyMode::Core;
        let tun_bypass_plan = build_rule_plan(&cfg, EffectiveMethod::Tproxy, &sample_ctx());
        assert!(tun_bypass_plan.needs_tun_bypass_rules);
        assert!(!tun_bypass_plan.needs_tun_forward_rules);
    }

    #[test]
    fn ipv6_dns_external_targets_dns_port_for_meow_and_tproxy_port_for_mihomo() {
        let mut mihomo_cfg = HelmdConfig::default();
        mihomo_cfg.core.engine = CoreEngine::Mihomo;
        let mihomo_v6 = build_rule_plan(&mihomo_cfg, EffectiveMethod::Tproxy, &sample_ctx())
            .v6
            .render();
        assert!(mihomo_v6.contains(&format!(
            "-A CLASH_DNS_EXTERNAL -i lo -p udp --dport 53 -j TPROXY --on-port {} --tproxy-mark {FWMARK_PAIR_DEC}",
            mihomo_cfg.ports.tproxy_port
        )));

        let mut meow_cfg = HelmdConfig::default();
        meow_cfg.core.engine = CoreEngine::Meow;
        let meow_v6 = build_rule_plan(&meow_cfg, EffectiveMethod::Tproxy, &sample_ctx())
            .v6
            .render();
        assert!(meow_v6.contains(&format!(
            "-A CLASH_DNS_EXTERNAL -i lo -p udp --dport 53 -j TPROXY --on-port {} --tproxy-mark {FWMARK_PAIR_DEC}",
            meow_cfg.ports.clash_dns_port
        )));
    }

    #[test]
    fn ipv6_mangle_output_runs_box_local_before_clash_dns_local_and_returns_udp53() {
        let mut cfg = HelmdConfig::default();
        cfg.proxy.mode = ProxyMode::Whitelist;
        cfg.routing.ipv6 = true;
        let plan = build_rule_plan(&cfg, EffectiveMethod::Tproxy, &sample_ctx());
        let v6 = plan.v6.render();

        // 因 -I 为头插法，脚本中 CLASH_DNS_LOCAL 必须先于 BOX_LOCAL 插入，内核才会先执行 BOX_LOCAL 再执行 CLASH_DNS_LOCAL
        let dns_insert = v6
            .find("-I OUTPUT -j CLASH_DNS_LOCAL")
            .expect("IPv6 OUTPUT 应挂载 CLASH_DNS_LOCAL");
        let box_insert = v6
            .find("-I OUTPUT -j BOX_LOCAL")
            .expect("IPv6 OUTPUT 应挂载 BOX_LOCAL");
        assert!(
            dns_insert < box_insert,
            "必须先 -I OUTPUT -j CLASH_DNS_LOCAL 再 -I OUTPUT -j BOX_LOCAL，防止 CONNMARK 清零 DNS fwmark"
        );

        // BOX_LOCAL 中 UDP/53 必须在 CONNMARK --restore-mark & ACCEPT 之后、打标/分流之前 RETURN
        let accept_pos = v6
            .find(&format!(
                "-A BOX_LOCAL -m mark --mark {FWMARK_PAIR_DEC} -j ACCEPT"
            ))
            .expect("BOX_LOCAL 应含已打标放行规则");
        let udp53_return_pos = v6
            .find("-A BOX_LOCAL -p udp --dport 53 -j RETURN")
            .expect("IPv6 BOX_LOCAL 必须放行 UDP/53 交由 CLASH_DNS_LOCAL 统一打标");
        let fake6_local_pos = v6
            .find("-A BOX_LOCAL -d fdfe:dcba:9876::/64 -m comment --comment HELM_FAKE6")
            .expect("BOX_LOCAL 应含 HELM_FAKE6 规则");
        assert!(
            accept_pos < udp53_return_pos && udp53_return_pos < fake6_local_pos,
            "UDP/53 RETURN 必须排在 CONNMARK 还原放行之后、出站分流打标之前"
        );
        // 白名单模式下 CLASH_DNS_LOCAL 仍保留本机 UDP/53 fwmark 打标
        assert!(v6.contains(&format!(
            "-A CLASH_DNS_LOCAL -p udp --dport 53 -j MARK --set-xmark {FWMARK_PAIR_DEC}"
        )));
    }

    #[test]
    fn tproxy_and_redirect_ignore_stray_tun_device_present() {
        let mut ctx = sample_ctx();
        ctx.tun_device_present = true;

        for method in [EffectiveMethod::Tproxy, EffectiveMethod::Redirect] {
            let cfg = HelmdConfig::default();
            let plan = build_rule_plan(&cfg, method, &ctx);
            assert!(
                !plan.needs_tun_forward_rules,
                "{method:?} 下残留 TUN 网卡不得触发 needs_tun_forward_rules"
            );
            assert!(
                !plan.needs_tun_bypass_rules,
                "{method:?} 下残留 TUN 网卡不得触发 needs_tun_bypass_rules"
            );
            assert!(!plan.v4.render().contains("-I FORWARD -o Meta -j ACCEPT"));
            assert!(!plan.v6.render().contains("-I FORWARD -o Meta -j ACCEPT"));
        }
    }

    #[test]
    fn tun_and_mixed_partial_share_installs_tun_bypass_chain_aligned_with_ap_dns_bypass() {
        for (mode, method) in [
            (ProxyMode::Core, EffectiveMethod::Tproxy),
            (ProxyMode::Blacklist, EffectiveMethod::Mixed),
        ] {
            let mut cfg = HelmdConfig::default();
            cfg.proxy.mode = mode;
            cfg.hotspot.enable_ap_proxy = true;
            cfg.hotspot.enable_usb_proxy = false;
            cfg.hotspot.enable_bt_proxy = false;

            let plan = build_rule_plan(&cfg, method, &sample_ctx());
            let v4 = plan.v4.render();

            assert!(plan.needs_tun_forward_rules);
            assert!(v4.contains(":HELM_TUN_BYPASS - [0:0]"));
            assert!(v4.contains("-I PREROUTING -j HELM_TUN_BYPASS"));
            assert!(v4.contains(&format!(
                "-A HELM_TUN_BYPASS -i rndis+ -j MARK --set-xmark {TUN_BYPASS_FWMARK_PAIR_DEC}"
            )));
            assert!(v4.contains(&format!(
                "-A HELM_TUN_BYPASS -i bt-pan+ -j MARK --set-xmark {TUN_BYPASS_FWMARK_PAIR_DEC}"
            )));
            assert!(!v4.contains("-A HELM_TUN_BYPASS -i wlan+ "));
            assert!(v4.contains("-A AP_DNS_BYPASS -i rndis+ "));
            assert!(!v4.contains("-A AP_DNS_BYPASS -i wlan+ "));

            // 全开共享时不应挂载 HELM_TUN_BYPASS
            cfg.hotspot.enable_usb_proxy = true;
            cfg.hotspot.enable_bt_proxy = true;
            let all_on = build_rule_plan(&cfg, method, &sample_ctx());
            assert!(!all_on.v4.render().contains("HELM_TUN_BYPASS"));
        }
    }

    #[test]
    fn ipv4_never_returns_tcp53_and_gates_udp53_on_dns_forward() {
        let mut cfg = HelmdConfig::default();
        // 默认 bin_name = "clash"，关闭 mihomo_dns_forward 后不得再被 bin_name 短路
        cfg.core.bin_name = "clash".to_string();
        cfg.core.mihomo_dns_forward = false;
        assert!(!should_enable_dns_forward(&cfg));

        for method in [EffectiveMethod::Tproxy, EffectiveMethod::Redirect] {
            let plan = build_rule_plan(&cfg, method, &sample_ctx());
            let v4 = plan.v4.render();
            assert!(!v4.contains("-p tcp --dport 53 -j RETURN"));
            assert!(!v4.contains("-p udp --dport 53 -j RETURN"));
            assert!(!v4.contains("CLASH_DNS_EXTERNAL"));
            assert!(!v4.contains("CLASH_DNS_LOCAL"));
        }

        // 开启 mihomo_dns_forward 时仅放行 UDP/53，TCP/53 仍不放行
        cfg.core.mihomo_dns_forward = true;
        assert!(should_enable_dns_forward(&cfg));
        for method in [EffectiveMethod::Tproxy, EffectiveMethod::Redirect] {
            let plan = build_rule_plan(&cfg, method, &sample_ctx());
            let v4 = plan.v4.render();
            assert!(!v4.contains("-p tcp --dport 53 -j RETURN"));
            assert!(v4.contains("-p udp --dport 53 -j RETURN"));
        }
    }

    #[test]
    fn ipv6_disable_chains_have_gate_on_and_support_net_bypass() {
        let mut cfg = HelmdConfig::default();
        cfg.routing.ipv6 = false;
        let plan = build_rule_plan(&cfg, EffectiveMethod::Tproxy, &sample_ctx());
        let v6 = plan.v6.render();

        assert!(v6.contains(":HELM_GATE_ON - [0:0]"));
        assert!(v6.contains("-A IPV6_DISABLE -m comment --comment HELM_GATE_ON -j HELM_GATE_ON"));
        assert!(
            v6.contains("-A IPV6_DISABLE_FWD -m comment --comment HELM_GATE_ON -j HELM_GATE_ON")
        );
        assert!(plan
            .v6_gates
            .contains(&GateTarget::new(TableKind::Filter, "IPV6_DISABLE")));
        assert!(plan
            .v6_gates
            .contains(&GateTarget::new(TableKind::Filter, "IPV6_DISABLE_FWD")));

        let bypass_v6 = render_net_bypass_batch(&plan.v6_gates).expect("v6 应生成 NET_BYPASS");
        assert!(bypass_v6.contains("*filter\n"));
        assert!(bypass_v6.contains("-I IPV6_DISABLE 2 -m comment --comment NET_BYPASS -j RETURN"));
        assert!(
            bypass_v6.contains("-I IPV6_DISABLE_FWD 2 -m comment --comment NET_BYPASS -j RETURN")
        );
    }
}
