//! `iptables-save` / `ip6tables-save` / `ip rule` / `ip route` 内存快照解析与高速巡检。
//!
//! 彻底替代原 `box.iptables` 中 `check_rules`（30+ 次 fork）与 `check_clean`（50+ 次 fork），
//! 单次读取文本后全在内存完成规则与门控一致性校验。

use std::collections::{BTreeMap, BTreeSet};

use surf_config::{ProxyMode, SurfdConfig};
use surf_proto::GateState;

use crate::engine::EffectiveMethod;
use crate::plan::{
    should_enable_dns_forward, GateTarget, TableKind, FWMARK_HEX, FWMARK_PAIR_DEC, MANAGED_CHAINS,
    ROUTE_TABLE_ID,
};

/// 单张 Netfilter 表的内存快照。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TableSnapshot {
    pub chains: BTreeSet<String>,
    /// 链名 -> 按顺序排列的规则行（已去除 `-A <CHAIN> ` 前缀）。
    pub rules_by_chain: BTreeMap<String, Vec<String>>,
}

impl TableSnapshot {
    pub fn has_chain(&self, chain: &str) -> bool {
        self.chains.contains(chain)
    }

    pub fn chain_rules(&self, chain: &str) -> &[String] {
        self.rules_by_chain
            .get(chain)
            .map(Vec::as_slice)
            .unwrap_or(&[])
    }

    /// 检查 `chain` 中是否存在跳转至 `target` 的钩子规则（`-j <target>`）。
    pub fn has_jump(&self, chain: &str, target: &str) -> bool {
        self.chain_rules(chain)
            .iter()
            .any(|r| rule_has_target(r, target))
    }
}

/// 单协议族 `iptables-save` / `ip6tables-save` 的内存快照。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct IptablesSnapshot {
    pub tables: BTreeMap<TableKind, TableSnapshot>,
}

impl IptablesSnapshot {
    /// 解析 `iptables-save` 或 `ip6tables-save` 标准文本。
    pub fn parse(dump: &str) -> Self {
        let mut tables: BTreeMap<TableKind, TableSnapshot> = BTreeMap::new();
        let mut current: Option<TableKind> = None;

        for raw_line in dump.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some(tbl_name) = line.strip_prefix('*') {
                current = match tbl_name.trim() {
                    "mangle" => Some(TableKind::Mangle),
                    "nat" => Some(TableKind::Nat),
                    "filter" => Some(TableKind::Filter),
                    _ => None,
                };
                continue;
            }
            if line == "COMMIT" {
                current = None;
                continue;
            }
            let Some(kind) = current else {
                continue;
            };
            let entry = tables.entry(kind).or_default();

            if let Some(rest) = line.strip_prefix(':') {
                if let Some(chain_name) = rest.split_whitespace().next() {
                    entry.chains.insert(chain_name.to_string());
                }
            } else if let Some(rest) = line.strip_prefix("-A ") {
                if let Some((chain, spec)) = rest.split_once(' ') {
                    entry.chains.insert(chain.to_string());
                    entry
                        .rules_by_chain
                        .entry(chain.to_string())
                        .or_default()
                        .push(spec.trim().to_string());
                }
            }
        }

        Self { tables }
    }

    pub fn table(&self, kind: TableKind) -> Option<&TableSnapshot> {
        self.tables.get(&kind)
    }

    pub fn has_chain(&self, kind: TableKind, chain: &str) -> bool {
        self.table(kind).is_some_and(|t| t.has_chain(chain))
    }

    pub fn has_jump(&self, kind: TableKind, chain: &str, target: &str) -> bool {
        self.table(kind).is_some_and(|t| t.has_jump(chain, target))
    }

    pub fn has_rule_matching<F>(&self, kind: TableKind, chain: &str, predicate: F) -> bool
    where
        F: Fn(&str) -> bool,
    {
        self.table(kind)
            .is_some_and(|t| t.chain_rules(chain).iter().any(|r| predicate(r)))
    }
}

/// `ip rule show` 与 `ip route show table 2024` 的内存快照。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RouteRuleSnapshot {
    pub v4_rules: String,
    pub v6_rules: String,
    pub v4_table_2024: String,
    pub v6_table_2024: String,
}

impl RouteRuleSnapshot {
    pub fn has_mark_rule(&self, v6: bool) -> bool {
        let text = if v6 { &self.v6_rules } else { &self.v4_rules };
        let table_needle = format!("lookup {ROUTE_TABLE_ID}");
        text.lines().any(|line| {
            line.contains(&table_needle)
                && (line.contains(FWMARK_HEX) || line.contains(FWMARK_PAIR_DEC))
        })
    }

    pub fn has_mark_route(&self, v6: bool) -> bool {
        let text = if v6 {
            &self.v6_table_2024
        } else {
            &self.v4_table_2024
        };
        text.lines()
            .any(|line| line.contains("local default") && line.contains("dev lo"))
    }

    pub fn has_v4_rule_pref(&self, pref: u32) -> bool {
        let prefix = format!("{pref}:");
        self.v4_rules
            .lines()
            .any(|line| line.trim_start().starts_with(&prefix))
    }
}

/// 一次完整网络状态快照（供 `check_rules` 与 `check_clean` 在内存中校验）。
#[derive(Debug, Clone, Default)]
pub struct NetStateDump {
    pub v4: IptablesSnapshot,
    pub v6: IptablesSnapshot,
    pub routes: RouteRuleSnapshot,
    pub tun_device_present: bool,
}

/// 规则自检 / 清理巡检报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckReport {
    pub ok: bool,
    pub issues: Vec<String>,
}

impl CheckReport {
    pub fn from_issues(issues: Vec<String>) -> Self {
        Self {
            ok: issues.is_empty(),
            issues,
        }
    }
}

/// 快速判断当前系统是否存在任何 Surfing 管理的自定义链。
pub fn has_surfing_rules(v4: &IptablesSnapshot, v6: &IptablesSnapshot) -> bool {
    for snap in [v4, v6] {
        for tbl in snap.tables.values() {
            if MANAGED_CHAINS.iter().any(|c| tbl.has_chain(c)) {
                return true;
            }
        }
    }
    false
}

/// 检测门控链顶部首条规则的当前门控状态。
pub fn check_gate_state(snapshot: &IptablesSnapshot, gates: &[GateTarget]) -> GateState {
    if gates.is_empty() {
        return GateState::Unknown;
    }
    let mut all_armed = true;
    let mut all_disarmed = true;

    for g in gates {
        let Some(first_rule) = snapshot
            .table(g.table)
            .and_then(|t| t.chain_rules(&g.chain).first())
        else {
            return GateState::Unknown;
        };
        if first_rule.contains("SURF_GATE_ON") && rule_has_target(first_rule, "SURF_GATE_ON") {
            all_disarmed = false;
        } else if first_rule.contains("SURF_GATE_OFF") && rule_has_target(first_rule, "RETURN") {
            all_armed = false;
        } else {
            return GateState::Unknown;
        }
    }

    if all_armed {
        GateState::Armed
    } else if all_disarmed {
        GateState::Disarmed
    } else {
        GateState::Unknown
    }
}

/// 内存级完整规则自检（精准对齐 `box.iptables:1590-1680`）。
pub fn check_rules(cfg: &SurfdConfig, method: EffectiveMethod, dump: &NetStateDump) -> CheckReport {
    let mut missing = Vec::new();
    let check_v6 = cfg.routing.ipv6;
    let dev = &cfg.core.tun_device;

    if cfg.proxy.mode == ProxyMode::Core {
        if !dump.tun_device_present {
            missing.push(format!("tun:{dev}"));
        }
        if cfg.hotspot.enable_ap_proxy {
            for pref in [5000, 5010, 5020, 5030, 5040, 5050, 6000, 7000, 8000] {
                if !dump.routes.has_v4_rule_pref(pref) {
                    missing.push(format!("tun-ip-{pref}"));
                }
            }
            check_tun_forward_present(&dump.v4, &dump.v6, dev, &mut missing);
        } else if !dump.routes.has_v4_rule_pref(8990) {
            missing.push("tun-ip-8990".to_string());
        }
        return CheckReport::from_issues(missing);
    }

    match method {
        EffectiveMethod::Tproxy => {
            if !dump
                .v4
                .has_jump(TableKind::Mangle, "PREROUTING", "BOX_EXTERNAL")
            {
                missing.push("mangle/PREROUTING/BOX_EXTERNAL".to_string());
            }
            if !dump.v4.has_jump(TableKind::Mangle, "OUTPUT", "BOX_LOCAL") {
                missing.push("mangle/OUTPUT/BOX_LOCAL".to_string());
            }
            if !dump.routes.has_mark_rule(false) {
                missing.push("ip-rule-2024".to_string());
            }
            if !dump.routes.has_mark_route(false) {
                missing.push("ip-route-2024".to_string());
            }
            let tport = cfg.ports.tproxy_port;
            if !dump
                .v4
                .has_rule_matching(TableKind::Mangle, "BOX_EXTERNAL", |r| {
                    rule_has_proto(r, "tcp")
                        && rule_has_in_iface(r, "lo")
                        && rule_has_tproxy(r, tport)
                })
            {
                missing.push("tproxy-v4-tcp".to_string());
            }
            if !dump
                .v4
                .has_rule_matching(TableKind::Mangle, "BOX_EXTERNAL", |r| {
                    rule_has_proto(r, "udp")
                        && rule_has_in_iface(r, "lo")
                        && rule_has_tproxy(r, tport)
                })
            {
                missing.push("tproxy-v4-udp".to_string());
            }
            if cfg.proxy.mode != ProxyMode::Whitelist {
                if !dump
                    .v4
                    .has_rule_matching(TableKind::Mangle, "BOX_LOCAL", |r| {
                        rule_has_proto(r, "tcp") && rule_has_xmark(r)
                    })
                {
                    missing.push("mark-v4-tcp".to_string());
                }
                if !dump
                    .v4
                    .has_rule_matching(TableKind::Mangle, "BOX_LOCAL", |r| {
                        rule_has_proto(r, "udp") && rule_has_xmark(r)
                    })
                {
                    missing.push("mark-v4-udp".to_string());
                }
            }

            if check_v6 {
                if !dump
                    .v6
                    .has_jump(TableKind::Mangle, "PREROUTING", "BOX_EXTERNAL")
                {
                    missing.push("ip6/mangle/PREROUTING/BOX_EXTERNAL".to_string());
                }
                if !dump.v6.has_jump(TableKind::Mangle, "OUTPUT", "BOX_LOCAL") {
                    missing.push("ip6/mangle/OUTPUT/BOX_LOCAL".to_string());
                }
                if !dump.routes.has_mark_rule(true) {
                    missing.push("ip6-rule-2024".to_string());
                }
                if !dump.routes.has_mark_route(true) {
                    missing.push("ip6-route-2024".to_string());
                }
                if !dump
                    .v6
                    .has_rule_matching(TableKind::Mangle, "BOX_EXTERNAL", |r| {
                        r.contains("SURF_FAKE6")
                    })
                {
                    missing.push("ip6-fake6-external".to_string());
                }
                if !dump
                    .v6
                    .has_rule_matching(TableKind::Mangle, "BOX_LOCAL", |r| r.contains("SURF_FAKE6"))
                {
                    missing.push("ip6-fake6-local".to_string());
                }
                if !dump
                    .v6
                    .has_rule_matching(TableKind::Mangle, "BOX_EXTERNAL", |r| {
                        rule_has_proto(r, "tcp")
                            && rule_has_in_iface(r, "lo")
                            && rule_has_tproxy(r, tport)
                    })
                {
                    missing.push("tproxy-v6-tcp".to_string());
                }
                if !dump
                    .v6
                    .has_rule_matching(TableKind::Mangle, "BOX_EXTERNAL", |r| {
                        rule_has_proto(r, "udp")
                            && rule_has_in_iface(r, "lo")
                            && rule_has_tproxy(r, tport)
                    })
                {
                    missing.push("tproxy-v6-udp".to_string());
                }
                if cfg.proxy.mode != ProxyMode::Whitelist {
                    if !dump
                        .v6
                        .has_rule_matching(TableKind::Mangle, "BOX_LOCAL", |r| {
                            rule_has_proto(r, "tcp") && rule_has_xmark(r)
                        })
                    {
                        missing.push("mark-v6-tcp".to_string());
                    }
                    if !dump
                        .v6
                        .has_rule_matching(TableKind::Mangle, "BOX_LOCAL", |r| {
                            rule_has_proto(r, "udp") && rule_has_xmark(r)
                        })
                    {
                        missing.push("mark-v6-udp".to_string());
                    }
                }
            }
        }
        EffectiveMethod::Redirect | EffectiveMethod::RedirectFallback | EffectiveMethod::Mixed => {
            let rport = cfg.ports.redir_port;
            if !dump
                .v4
                .has_jump(TableKind::Nat, "PREROUTING", "BOX_EXTERNAL")
            {
                missing.push("nat/PREROUTING/BOX_EXTERNAL".to_string());
            }
            if !dump.v4.has_jump(TableKind::Nat, "OUTPUT", "BOX_LOCAL") {
                missing.push("nat/OUTPUT/BOX_LOCAL".to_string());
            }
            if !dump
                .v4
                .has_rule_matching(TableKind::Nat, "BOX_EXTERNAL", |r| {
                    rule_has_proto(r, "tcp")
                        && rule_has_in_iface(r, "lo")
                        && rule_has_redirect(r, rport)
                })
            {
                missing.push("redirect-v4-tcp".to_string());
            }
            if cfg.proxy.mode != ProxyMode::Whitelist
                && !dump.v4.has_rule_matching(TableKind::Nat, "BOX_LOCAL", |r| {
                    rule_has_proto(r, "tcp") && rule_has_redirect(r, rport)
                })
            {
                missing.push("redirect-v4-local".to_string());
            }
            if method == EffectiveMethod::Mixed && cfg.hotspot.enable_ap_proxy {
                if !dump.tun_device_present {
                    missing.push(format!("tun:{dev}"));
                }
                check_tun_forward_present(&dump.v4, &dump.v6, dev, &mut missing);
            }
        }
    }

    // BOX_INPUT_FILTER 检查
    if !dump
        .v4
        .has_rule_matching(TableKind::Filter, "BOX_INPUT_FILTER", |r| {
            rule_has_in_iface(r, "lo") && rule_has_target(r, "RETURN")
        })
    {
        missing.push("box-input-lo".to_string());
    }
    if !dump
        .v4
        .has_rule_matching(TableKind::Filter, "BOX_INPUT_FILTER", |r| {
            rule_has_proto(r, "icmp") && rule_has_target(r, "RETURN")
        })
    {
        missing.push("box-input-icmp".to_string());
    }
    if !dump
        .v4
        .has_rule_matching(TableKind::Filter, "BOX_INPUT_FILTER", |r| {
            (r.contains("-d 127.0.0.1/32") || r.contains("-d 127.0.0.1 "))
                && rule_has_target(r, "DROP")
        })
    {
        missing.push("box-input-v4-drop".to_string());
    }

    if check_v6 && method == EffectiveMethod::Tproxy {
        if !dump
            .v6
            .has_rule_matching(TableKind::Filter, "BOX_INPUT_FILTER", |r| {
                rule_has_in_iface(r, "lo") && rule_has_target(r, "RETURN")
            })
        {
            missing.push("ip6-box-input-lo".to_string());
        }
        if !dump
            .v6
            .has_rule_matching(TableKind::Filter, "BOX_INPUT_FILTER", |r| {
                rule_has_proto(r, "ipv6-icmp") && rule_has_target(r, "RETURN")
            })
        {
            missing.push("ip6-box-input-icmp".to_string());
        }
        if !dump
            .v6
            .has_rule_matching(TableKind::Filter, "BOX_INPUT_FILTER", |r| {
                (r.contains("-d ::1/128") || r.contains("-d ::1 ")) && rule_has_target(r, "DROP")
            })
        {
            missing.push("box-input-v6-drop".to_string());
        }
    }

    // DNS 劫持链检查
    if should_enable_dns_forward(cfg) {
        let dns_port = cfg.ports.clash_dns_port;
        if !dump
            .v4
            .has_jump(TableKind::Nat, "OUTPUT", "CLASH_DNS_LOCAL")
        {
            missing.push("nat/OUTPUT/CLASH_DNS_LOCAL".to_string());
        }
        if !dump
            .v4
            .has_jump(TableKind::Nat, "PREROUTING", "CLASH_DNS_EXTERNAL")
        {
            missing.push("nat/PREROUTING/CLASH_DNS_EXTERNAL".to_string());
        }
        if !dump
            .v4
            .has_rule_matching(TableKind::Nat, "CLASH_DNS_EXTERNAL", |r| {
                rule_has_proto(r, "udp")
                    && r.contains("--dport 53")
                    && rule_has_redirect(r, dns_port)
            })
        {
            missing.push("dns-v4-external".to_string());
        }
        if !dump
            .v4
            .has_rule_matching(TableKind::Nat, "CLASH_DNS_LOCAL", |r| {
                rule_has_proto(r, "udp")
                    && r.contains("--dport 53")
                    && rule_has_redirect(r, dns_port)
            })
        {
            missing.push("dns-v4-local".to_string());
        }

        if check_v6 && method == EffectiveMethod::Tproxy {
            let tport = cfg.ports.tproxy_port;
            if !dump
                .v6
                .has_jump(TableKind::Mangle, "OUTPUT", "CLASH_DNS_LOCAL")
            {
                missing.push("ip6/mangle/OUTPUT/CLASH_DNS_LOCAL".to_string());
            }
            if !dump
                .v6
                .has_jump(TableKind::Mangle, "PREROUTING", "CLASH_DNS_EXTERNAL")
            {
                missing.push("ip6/mangle/PREROUTING/CLASH_DNS_EXTERNAL".to_string());
            }
            if !dump
                .v6
                .has_rule_matching(TableKind::Mangle, "CLASH_DNS_EXTERNAL", |r| {
                    rule_has_proto(r, "udp")
                        && r.contains("--dport 53")
                        && rule_has_tproxy(r, tport)
                })
            {
                missing.push("dns-v6-external".to_string());
            }
            if !dump
                .v6
                .has_rule_matching(TableKind::Mangle, "CLASH_DNS_LOCAL", |r| {
                    rule_has_proto(r, "udp") && r.contains("--dport 53") && rule_has_xmark(r)
                })
            {
                missing.push("dns-v6-local".to_string());
            }
        }
    }

    CheckReport::from_issues(missing)
}

/// 内存级清理检查（确认全部 Surfing 自定义链、钩子、策略路由与 TUN FORWARD 均已清零）。
pub fn check_clean(cfg: &SurfdConfig, dump: &NetStateDump) -> CheckReport {
    let mut bad = Vec::new();
    let dev = &cfg.core.tun_device;

    for (prefix, snap) in [("v4", &dump.v4), ("v6", &dump.v6)] {
        for kind in [TableKind::Mangle, TableKind::Nat, TableKind::Filter] {
            let Some(tbl) = snap.table(kind) else {
                continue;
            };
            for &chain in MANAGED_CHAINS {
                if tbl.has_chain(chain) {
                    bad.push(format!("{prefix}/{}/{chain}", kind.as_str()));
                }
            }
            for builtin in ["PREROUTING", "OUTPUT", "INPUT", "FORWARD"] {
                for &target in MANAGED_CHAINS {
                    if tbl.has_jump(builtin, target) {
                        bad.push(format!("{prefix}/{}/{builtin}->{target}", kind.as_str()));
                    }
                }
            }
        }
    }

    if dump.routes.has_mark_rule(false) {
        bad.push("ip-rule-2024".to_string());
    }
    if dump.routes.has_mark_route(false) {
        bad.push("ip-route-2024".to_string());
    }
    if dump.routes.has_mark_rule(true) {
        bad.push("ip6-rule-2024".to_string());
    }
    if dump.routes.has_mark_route(true) {
        bad.push("ip6-route-2024".to_string());
    }

    if dump
        .v4
        .has_rule_matching(TableKind::Filter, "FORWARD", |r| {
            rule_has_out_iface(r, dev) && rule_has_target(r, "ACCEPT")
        })
    {
        bad.push("tun-forward-out".to_string());
    }
    if dump
        .v4
        .has_rule_matching(TableKind::Filter, "FORWARD", |r| {
            rule_has_in_iface(r, dev) && rule_has_target(r, "ACCEPT")
        })
    {
        bad.push("tun-forward-in".to_string());
    }
    if dump
        .v6
        .has_rule_matching(TableKind::Filter, "FORWARD", |r| {
            rule_has_out_iface(r, dev) && rule_has_target(r, "ACCEPT")
        })
    {
        bad.push("ip6-tun-forward-out".to_string());
    }
    if dump
        .v6
        .has_rule_matching(TableKind::Filter, "FORWARD", |r| {
            rule_has_in_iface(r, dev) && rule_has_target(r, "ACCEPT")
        })
    {
        bad.push("ip6-tun-forward-in".to_string());
    }

    CheckReport::from_issues(bad)
}

fn check_tun_forward_present(
    v4: &IptablesSnapshot,
    v6: &IptablesSnapshot,
    dev: &str,
    missing: &mut Vec<String>,
) {
    if !v4.has_rule_matching(TableKind::Filter, "FORWARD", |r| {
        rule_has_out_iface(r, dev) && rule_has_target(r, "ACCEPT")
    }) {
        missing.push("tun-forward-out".to_string());
    }
    if !v4.has_rule_matching(TableKind::Filter, "FORWARD", |r| {
        rule_has_in_iface(r, dev) && rule_has_target(r, "ACCEPT")
    }) {
        missing.push("tun-forward-in".to_string());
    }
    if !v6.has_rule_matching(TableKind::Filter, "FORWARD", |r| {
        rule_has_out_iface(r, dev) && rule_has_target(r, "ACCEPT")
    }) {
        missing.push("ip6-tun-forward-out".to_string());
    }
    if !v6.has_rule_matching(TableKind::Filter, "FORWARD", |r| {
        rule_has_in_iface(r, dev) && rule_has_target(r, "ACCEPT")
    }) {
        missing.push("ip6-tun-forward-in".to_string());
    }
}

fn has_flag_pair(rule: &str, flag: &str, value: &str) -> bool {
    let mut prev: Option<&str> = None;
    for tok in rule.split_whitespace() {
        if prev == Some(flag) && tok == value {
            return true;
        }
        prev = Some(tok);
    }
    false
}

fn rule_has_target(rule: &str, target: &str) -> bool {
    has_flag_pair(rule, "-j", target)
}

fn rule_has_proto(rule: &str, proto: &str) -> bool {
    has_flag_pair(rule, "-p", proto)
}

fn rule_has_in_iface(rule: &str, iface: &str) -> bool {
    has_flag_pair(rule, "-i", iface)
}

fn rule_has_out_iface(rule: &str, iface: &str) -> bool {
    has_flag_pair(rule, "-o", iface)
}

fn rule_has_tproxy(rule: &str, port: u16) -> bool {
    let port_str = port.to_string();
    rule_has_target(rule, "TPROXY")
        && has_flag_pair(rule, "--on-port", &port_str)
        && (has_flag_pair(rule, "--tproxy-mark", FWMARK_HEX)
            || has_flag_pair(rule, "--tproxy-mark", FWMARK_PAIR_DEC))
}

fn rule_has_xmark(rule: &str) -> bool {
    rule_has_target(rule, "MARK")
        && (has_flag_pair(rule, "--set-xmark", FWMARK_HEX)
            || has_flag_pair(rule, "--set-xmark", FWMARK_PAIR_DEC))
}

fn rule_has_redirect(rule: &str, port: u16) -> bool {
    let port_str = port.to_string();
    rule_has_target(rule, "REDIRECT") && has_flag_pair(rule, "--to-ports", &port_str)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::FirewallRuntimeContext;
    use crate::plan::build_rule_plan;

    /// 将 `iptables-restore` 渲染脚本模拟转化为 `iptables-save` 输出（含 `-I` 变 `-A`、hex mark、`/32` 后缀）
    fn simulate_iptables_save_from_restore(restore: &str) -> String {
        let mut out = String::new();
        for line in restore.lines() {
            let converted = if let Some(rest) = line.strip_prefix("-I ") {
                format!("-A {rest}")
            } else {
                line.to_string()
            };
            let normalized = converted
                .replace("16777216/16777216", "0x1000000/0x1000000")
                .replace("-d 127.0.0.1 ", "-d 127.0.0.1/32 ")
                .replace("-d ::1 ", "-d ::1/128 ");
            out.push_str(&normalized);
            out.push('\n');
        }
        out
    }

    #[test]
    fn check_rules_passes_on_simulated_tproxy_dual_stack_save() {
        let cfg = SurfdConfig::default();
        let ctx = FirewallRuntimeContext {
            core_uid_gid: Some((0, 3005)),
            ..Default::default()
        };
        let plan = build_rule_plan(&cfg, EffectiveMethod::Tproxy, &ctx);

        let v4_save = simulate_iptables_save_from_restore(&plan.v4.render());
        let v6_save = simulate_iptables_save_from_restore(&plan.v6.render());

        let dump = NetStateDump {
            v4: IptablesSnapshot::parse(&v4_save),
            v6: IptablesSnapshot::parse(&v6_save),
            routes: RouteRuleSnapshot {
                v4_rules: "2024:\tfrom all fwmark 0x1000000/0x1000000 lookup 2024\n".to_string(),
                v6_rules: "2024:\tfrom all fwmark 0x1000000/0x1000000 lookup 2024\n".to_string(),
                v4_table_2024: "local default dev lo scope host\n".to_string(),
                v6_table_2024: "local default dev lo scope host\n".to_string(),
            },
            tun_device_present: false,
        };

        let report = check_rules(&cfg, EffectiveMethod::Tproxy, &dump);
        assert!(report.ok, "规则自检应通过，实际缺失：{:?}", report.issues);
        assert_eq!(check_gate_state(&dump.v4, &plan.v4_gates), GateState::Armed);
        assert_eq!(check_gate_state(&dump.v6, &plan.v6_gates), GateState::Armed);
        assert!(has_surfing_rules(&dump.v4, &dump.v6));
    }

    #[test]
    fn check_clean_passes_on_clean_system_and_catches_leftovers() {
        let cfg = SurfdConfig::default();
        let clean_dump = NetStateDump {
            v4: IptablesSnapshot::parse("*filter\n:INPUT ACCEPT [0:0]\n:oem_in - [0:0]\nCOMMIT\n"),
            v6: IptablesSnapshot::parse("*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n"),
            routes: RouteRuleSnapshot::default(),
            tun_device_present: false,
        };
        let clean_report = check_clean(&cfg, &clean_dump);
        assert!(
            clean_report.ok,
            "干净系统不应误报：{:?}",
            clean_report.issues
        );

        let dirty_dump = NetStateDump {
            v4: IptablesSnapshot::parse(
                "*mangle\n:BOX_LOCAL - [0:0]\nCOMMIT\n*filter\n:SURF_BLOCK - [0:0]\nCOMMIT\n",
            ),
            v6: IptablesSnapshot::default(),
            routes: RouteRuleSnapshot {
                v4_rules: "2024: from all fwmark 0x1000000/0x1000000 lookup 2024\n".to_string(),
                ..Default::default()
            },
            tun_device_present: false,
        };
        let dirty_report = check_clean(&cfg, &dirty_dump);
        assert!(!dirty_report.ok);
        assert!(dirty_report
            .issues
            .iter()
            .any(|i| i == "v4/mangle/BOX_LOCAL"));
        assert!(dirty_report
            .issues
            .iter()
            .any(|i| i == "v4/filter/SURF_BLOCK"));
        assert!(dirty_report.issues.iter().any(|i| i == "ip-rule-2024"));
    }
}
