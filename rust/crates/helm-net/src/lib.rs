//! Helm 重构版网络与防火墙引擎（替代 2,332 行 `box.iptables` 与 `box.block`）。
//!
//! 架构分层：
//! - [`uid`]：一次性内存解析 `/data/system/packages.list` 与 `block.list`，消除 O(N) `pm` / `awk` fork；
//! - [`plan`]：声明式防火墙 IR（`RulePlan`）与 `iptables-restore --noflush` 批处理渲染；
//! - [`inspect`]：`iptables-save` / `ip rule` / `ip route` 内存快照解析与高速规则巡检；
//! - [`backend`]：`FirewallBackend`（默认 `IptablesRestoreBackend`，预留 `NftablesBackend`）与 `SysNetOps` 抽象；
//! - [`engine`]：`FirewallEngine` 生命周期编排、门控快切、自动降级与防断网原子 `rollback()`。

pub mod backend;
pub mod conntrack;
pub mod engine;
pub mod inspect;
pub mod neighbor;
pub mod plan;
pub mod uid;

pub use backend::{AndroidSysOps, FirewallBackend, IptablesRestoreBackend, NetError, SysNetOps};
pub use engine::{
    EffectiveMethod, EnableOutcome, FirewallEngine, FirewallRuntimeContext, RepairOutcome,
};
pub use inspect::{
    check_clean, check_gate_state, check_rules, has_helm_rules, CheckReport, IptablesSnapshot,
    NetStateDump, RouteRuleSnapshot,
};
pub use neighbor::{parse_ip_neigh, parse_proc_net_arp, read_neighbors};
pub use plan::{
    build_rule_plan, ipv6_dns_tproxy_port, render_gate_switch_commands, render_local_ip_sync_batch,
    render_net_bypass_batch, GateTarget, IpFamily, RestoreBatch, RulePlan, TableKind, FWMARK_HEX,
    FWMARK_MASK_DEC, ROUTE_TABLE_ID,
};
pub use uid::{discover_active_users, parse_block_list, PackageUidCache, ResolvedUidReport};
