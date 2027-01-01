//! IPC 请求、响应、事件与核心业务载荷类型定义。
//!
//! 所有结构体均遵循「忽略未知字段」的 JSON 向前兼容策略，便于跨版本升级平滑降级。

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::RpcError;
use crate::PROTO_VERSION;

/// 服务端能力位常量，用于 `hello` 握手协商渐进降级。
pub mod caps {
    /// 支持原子配置事务、预检与快照回滚。
    pub const TX_CONFIG: &str = "tx_config";
    /// 支持通过 `helmd` 转发 `mihomo` 控制面 HTTP/WS。
    pub const MIHOMO_PROXY: &str = "mihomo_proxy";
    /// 支持 UID 级应用断网（`block.list` / `HELM_BLOCK`）。
    pub const UID_BLOCK: &str = "uid_block";
    /// 支持 WiFi SSID/MAC 与蜂窝自动旁路策略。
    pub const WIFI_FILTER: &str = "wifi_filter";
    /// 支持单连接异步状态/日志事件流推送。
    pub const EVENTS_STREAM: &str = "events_stream";
    /// 支持 `HELM_GATE` 门控快切（`arm` / `disarm`）。
    pub const FIREWALL_GATE: &str = "firewall_gate";
    /// 支持规则页动态直连/代理规则闭环、审计记录、单条撤销与一键恢复。
    pub const DYNAMIC_RULES: &str = "dynamic_rules";
    /// 支持提交 Clash 配置时自动将 `url-test` 策略组包壳为 `select` + 内层 `url-test`。
    pub const GROUP_COMPAT: &str = "group_compat";
    /// 支持 `apps.list_uids` 返回可靠的 `is_system` 系统应用标记。
    pub const UID_SYSTEM_FLAG: &str = "uid_system_flag";
    /// 支持双核热切换（`core.switch` / `core.engines`）与自动回滚状态机。
    pub const CORE_SWITCH: &str = "core_switch";
}

fn default_true() -> bool {
    true
}

fn default_core_engine() -> String {
    "mihomo".to_string()
}

fn default_core_switch_state() -> String {
    "idle".to_string()
}

/// 客户端发往 `helmd` 的版本化请求帧。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Request {
    /// 协议主版本号，当前固定为 `1`。
    pub v: u32,
    /// 连接内唯一请求标识，用于关联响应。
    pub id: u64,
    /// RPC 方法名（如 `hello`、`status.get`、`config.tx_apply`）。
    pub method: String,
    /// 方法参数（可选）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

impl Request {
    /// 使用当前协议版本构造请求帧。
    pub fn new(id: u64, method: impl Into<String>, params: Option<Value>) -> Self {
        Self {
            v: PROTO_VERSION,
            id,
            method: method.into(),
            params,
        }
    }
}

/// `helmd` 返回给客户端的响应帧。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Response {
    pub v: u32,
    pub id: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcError>,
}

impl Response {
    /// 构造成功响应帧。
    pub fn ok(id: u64, result: Value) -> Self {
        Self {
            v: PROTO_VERSION,
            id,
            result: Some(result),
            error: None,
        }
    }

    /// 构造错误响应帧。
    pub fn err(id: u64, error: RpcError) -> Self {
        Self {
            v: PROTO_VERSION,
            id,
            result: None,
            error: Some(error),
        }
    }
}

/// `helmd` 主动推送给已订阅客户端的事件帧。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Event {
    pub v: u32,
    /// 事件名称（如 `core.state`、`firewall.phase`、`network.changed`、`log.line`）。
    pub event: String,
    /// 事件产生的 Unix 毫秒时间戳。
    pub ts_ms: u64,
    pub payload: DaemonEventPayload,
}

impl Event {
    /// 使用当前协议版本构造事件帧。
    pub fn new(event: impl Into<String>, ts_ms: u64, payload: DaemonEventPayload) -> Self {
        Self {
            v: PROTO_VERSION,
            event: event.into(),
            ts_ms,
            payload,
        }
    }
}

/// 服务端下行消息联合体（`Response` 必含 `id`，`Event` 必含 `event`，字段互斥无歧义）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ServerMessage {
    Response(Response),
    Event(Event),
}

/// `hello` 握手请求参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloParams {
    pub client_name: String,
    pub client_ver: String,
    #[serde(default)]
    pub requested_caps: Vec<String>,
}

/// `hello` 握手响应结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelloResult {
    pub proto_ver: u32,
    pub daemon_ver: String,
    pub caps: Vec<String>,
}

/// 代理核心进程运行状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoreState {
    Stopped,
    Starting,
    Running,
    Degraded,
    Stopping,
}

/// 防火墙规则生命周期阶段（对齐旧版 `iptables.phase`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallPhase {
    Stopped,
    Building,
    Ready,
    Stopping,
    Failed,
}

/// `HELM_GATE` 门控状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateState {
    Unknown,
    Armed,
    Disarmed,
}

/// `status.get` 返回的系统运行状态快照。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StatusSnapshot {
    pub daemon_ver: String,
    pub daemon_pid: u32,
    pub uptime_secs: u64,
    pub core_state: CoreState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub core_pid: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub core_rss_kb: Option<u64>,
    pub firewall_phase: FirewallPhase,
    pub gate_state: GateState,
    pub proxy_method: String,
    pub proxy_mode: String,
    pub ipv6_enabled: bool,
    pub wifi_bypassed: bool,
    pub manual_mode: bool,
    pub module_disabled: bool,
    #[serde(default = "default_core_engine")]
    pub core_engine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub core_version: Option<String>,
    #[serde(default)]
    pub available_engines: Vec<String>,
    #[serde(default = "default_core_switch_state")]
    pub core_switch_state: String,
}

/// `core.switch` 双核热切换请求参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreSwitchParams {
    pub target_engine: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_timeout_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub auto_rollback: Option<bool>,
}

/// `core.switch` 双核热切换返回结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreSwitchResult {
    pub active_engine: String,
    pub previous_engine: String,
    pub core_pid: u32,
    pub elapsed_ms: u64,
    pub rolled_back: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// `core.engines` 中的单个内核引擎元数据。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreEngineInfo {
    pub engine: String,
    pub bin_path: String,
    pub available: bool,
    pub active: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
}

/// `core.engines` 返回结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CoreEnginesResult {
    pub active_engine: String,
    pub switch_state: String,
    pub engines: Vec<CoreEngineInfo>,
}

/// `service.*` 操作枚举。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceAction {
    Start,
    Stop,
    Restart,
}

/// `firewall.*` 操作枚举（完整对齐 `docs/control-commands.md`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirewallAction {
    Enable,
    Disable,
    Renew,
    Arm,
    Disarm,
    Check,
    CheckFast,
    CheckClean,
    Repair,
    SyncLocalIps,
    BypassEnable,
    BypassDisable,
    EmergencyClean,
}

/// `firewall.check*` 返回的结构化巡检报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallCheckResult {
    pub ok: bool,
    pub phase: FirewallPhase,
    pub gate: GateState,
    pub issues: Vec<String>,
    pub elapsed_ms: u64,
}

/// 事务化配置目标。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigTarget {
    /// `helmd.toml` 守护进程主配置。
    Helmd,
    /// `clash/config.yaml` 代理核心配置。
    Clash,
    /// `block.list` UID 断网名单。
    BlockList,
    /// `clash/etc/hosts` 自定义 hosts。
    Hosts,
}

/// `config.get` 请求参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigGetParams {
    pub target: ConfigTarget,
}

/// `config.get` 返回内容与摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigGetResult {
    pub target: ConfigTarget,
    pub content: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_snapshot_id: Option<String>,
}

/// `config.tx_apply` 原子配置提交参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigTxApplyParams {
    pub target: ConfigTarget,
    pub content: String,
    /// 若为 `true`，仅执行校验与预检，不落盘不重载。
    #[serde(default)]
    pub dry_run: bool,
    /// 可选的乐观锁期望摘要，防止多端并发覆盖。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    /// 可选变更备注（写入快照元数据）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// 若为 `true`（默认），针对 `ConfigTarget::Clash` 在预检前自动执行通用策略组兼容转换与动态规则集补齐。
    #[serde(default = "default_true")]
    pub normalize_groups: bool,
}

/// 配置事务结果状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigTxStatus {
    Validated,
    Committed,
    RolledBack,
}

/// `config.tx_apply` 返回结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigTxApplyResult {
    pub tx_id: String,
    pub status: ConfigTxStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// `config.rollback` 回滚参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigRollbackParams {
    pub target: ConfigTarget,
    /// 若为空则回滚至最近一份可用快照。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<String>,
}

/// 配置历史快照摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSnapshotInfo {
    pub snapshot_id: String,
    pub target: ConfigTarget,
    pub created_ts_ms: u64,
    pub size_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// `apps.list_uids` 中的单条应用 UID 信息。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppUidEntry {
    pub package_name: String,
    pub app_id: u32,
    pub user_id: u32,
    pub effective_uid: u32,
    /// v8.1 新增：由 `helmd` 基于 `packages.list` `seinfo` 与 `/data/app` 可靠判定。
    /// 旧版 `helmd` 不返回该字段时客户端反序列化为 `None`，触发兼容兜底。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_system: Option<bool>,
}

/// `apps.list_uids` 可选过滤参数（省略时自动扫描活跃用户空间，含主空间 `0` 与小米双开 `999`）。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppsListUidsParams {
    #[serde(default)]
    pub users: Vec<u32>,
}

/// `apps.set_proxy_filter` 请求参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetProxyFilterParams {
    pub proxy_mode: String,
    pub user_packages_list: Vec<String>,
    #[serde(default)]
    pub gid_list: Vec<String>,
    /// 若为 `true` 且当前防火墙处于 `Ready`，写入后自动重建规则立即生效。
    #[serde(default)]
    pub apply_now: bool,
}

/// `apps.set_block_list` 请求参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetBlockListParams {
    pub packages: Vec<String>,
    /// 若为 `true` 且当前防火墙处于 `Ready`，写入后自动重建规则立即生效。
    #[serde(default)]
    pub apply_now: bool,
}

/// `mihomo.proxy_http` 控制面聚合代理请求参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MihomoProxyHttpParams {
    pub method: String,
    pub path: String,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<String>,
}

/// `mihomo.proxy_http` 返回结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MihomoProxyHttpResult {
    pub status: u16,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    pub body: String,
}

/// `mihomo.proxy_ws` 实时流订阅请求参数（如 `/traffic`、`/connections`、`/memory`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MihomoProxyWsParams {
    pub path: String,
    #[serde(default)]
    pub interval_ms: Option<u64>,
}

/// `mihomo.proxy_ws_stop` 停止实时流转发请求参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MihomoProxyWsStopParams {
    pub stream_id: String,
}

/// `logs.tail` 历史日志文件频道标识。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogTailChannel {
    Helmd,
    Mihomo,
    MihomoError,
}

/// `logs.tail` 请求参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogsTailParams {
    pub channel: LogTailChannel,
    #[serde(default)]
    pub max_lines: Option<usize>,
}

/// `logs.tail` 返回结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogsTailResult {
    pub channel: LogTailChannel,
    pub lines: Vec<String>,
    pub truncated: bool,
}

/// `config.audit` 中的单条 `helmd.toml` 语义警告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigAuditWarning {
    pub code: String,
    pub message: String,
}

/// `config.audit` 配置安全基线与端口一致性审计报告。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigAuditResult {
    pub ok: bool,
    #[serde(default)]
    pub helmd_warnings: Vec<ConfigAuditWarning>,
    #[serde(default)]
    pub clash_findings: Vec<String>,
    #[serde(default)]
    pub port_mismatches: Vec<String>,
    pub has_external_ui: bool,
    pub insecure_controller_listen: bool,
    pub empty_secret: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_controller: Option<String>,
}

/// `config.sub_get` 返回的订阅区块与当前 `config.yaml` 摘要。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSubGetResult {
    pub found: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub block: Option<String>,
    pub clash_sha256: String,
}

/// `config.sub_set` 回填订阅区块请求参数（走完整 `config.tx_apply` 事务）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigSubSetParams {
    pub block: String,
    #[serde(default)]
    pub dry_run: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// `network.wifi_status` 返回的当前 Wi-Fi 与旁路状态。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WifiStatusResult {
    pub connected: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bssid: Option<String>,
    pub wifi_bypassed: bool,
    pub network_control_enabled: bool,
}

/// `network.neighbors` 中的单条局域网/热点邻居记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NeighborEntry {
    pub ip: String,
    pub mac: String,
    pub iface: String,
    pub state: String,
}

/// `network.neighbors` 返回结果。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkNeighborsResult {
    #[serde(default)]
    pub entries: Vec<NeighborEntry>,
}

/// 动态规则匹配粒度。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum DynamicRuleMatchType {
    #[serde(rename = "DOMAIN")]
    Domain,
    #[serde(rename = "DOMAIN-SUFFIX")]
    DomainSuffix,
    #[serde(rename = "IP-CIDR")]
    IpCidr,
    #[serde(rename = "PROCESS-NAME")]
    ProcessName,
}

/// 动态规则目标动作。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum DynamicRuleAction {
    Direct,
    Proxy,
}

/// 单条动态规则审计记录。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicRuleRecord {
    pub id: String,
    pub ts_ms: u64,
    pub active: bool,
    pub source_label: String,
    pub match_type: DynamicRuleMatchType,
    pub target: String,
    pub prev_action: String,
    pub new_action: DynamicRuleAction,
    pub prev_rule: String,
    pub rule_line: String,
}

/// `rules.dynamic_list` 返回结果。
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicRuleListResult {
    #[serde(default)]
    pub entries: Vec<DynamicRuleRecord>,
    pub direct_count: u32,
    pub proxy_count: u32,
}

/// `rules.dynamic_apply` 请求参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicRuleApplyParams {
    pub match_type: DynamicRuleMatchType,
    pub target: String,
    pub action: DynamicRuleAction,
    #[serde(default)]
    pub source_label: String,
    #[serde(default)]
    pub prev_action: String,
    #[serde(default)]
    pub prev_rule: String,
    #[serde(default = "default_true")]
    pub close_matching_conns: bool,
}

/// `rules.dynamic_apply` 返回结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicRuleApplyResult {
    pub record: DynamicRuleRecord,
    pub reloaded: bool,
    pub closed_conns: u32,
}

/// `rules.dynamic_undo` 请求参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicRuleUndoParams {
    pub record_id: String,
    #[serde(default = "default_true")]
    pub close_matching_conns: bool,
}

/// `rules.dynamic_undo` 返回结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicRuleUndoResult {
    pub undone_id: String,
    pub reloaded: bool,
    pub closed_conns: u32,
}

/// `rules.dynamic_reset` 请求参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicRuleResetParams {
    #[serde(default = "default_true")]
    pub close_matching_conns: bool,
}

impl Default for DynamicRuleResetParams {
    fn default() -> Self {
        Self {
            close_matching_conns: true,
        }
    }
}

/// `rules.dynamic_reset` 返回结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicRuleResetResult {
    pub cleared_count: u32,
    pub reloaded: bool,
    pub closed_conns: u32,
}

/// `rules.dynamic_promote` 请求参数（将单条临时变更升级为永久规则）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicRulePromoteParams {
    pub record_id: String,
    #[serde(default = "default_true")]
    pub close_matching_conns: bool,
}

/// `rules.dynamic_promote` 返回结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DynamicRulePromoteResult {
    pub promoted_id: String,
    pub rule_line: String,
    pub action: DynamicRuleAction,
    pub target_file: String,
    pub reloaded: bool,
    pub closed_conns: u32,
}

/// `firewall.repair` 返回的巡检与自愈结果。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallRepairResult {
    pub repaired: bool,
    pub ok: bool,
    pub phase: FirewallPhase,
    pub gate: GateState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default)]
    pub issues_before: Vec<String>,
    #[serde(default)]
    pub warnings: Vec<String>,
    pub elapsed_ms: u64,
}

/// 日志流频道标识。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogChannel {
    Helmd,
    Mihomo,
    Firewall,
    Watch,
}

/// `events.subscribe` 订阅参数。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscribeEventsParams {
    #[serde(default)]
    pub topics: Vec<String>,
    #[serde(default)]
    pub log_channels: Vec<LogChannel>,
}

/// 守护进程推送的强类型事件载荷。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DaemonEventPayload {
    CoreStateChanged {
        state: CoreState,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pid: Option<u32>,
    },
    FirewallPhaseChanged {
        phase: FirewallPhase,
        gate: GateState,
    },
    NetworkChanged {
        summary: String,
        #[serde(default)]
        wifi_bypassed: bool,
    },
    LogLine {
        channel: LogChannel,
        level: String,
        line: String,
    },
    MihomoStream {
        stream_id: String,
        path: String,
        payload: String,
    },
    CoreRolledBack {
        from: String,
        to: String,
        reason: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn server_message_distinguishes_response_and_event() {
        let resp_json = json!({
            "v": 1,
            "id": 9,
            "result": { "ok": true }
        });
        let parsed_resp: ServerMessage =
            serde_json::from_value(resp_json).expect("应解析为 Response");
        assert!(matches!(parsed_resp, ServerMessage::Response(r) if r.id == 9));

        let event_json = json!({
            "v": 1,
            "event": "firewall.phase",
            "ts_ms": 1735473600000u64,
            "payload": {
                "kind": "firewall_phase_changed",
                "phase": "ready",
                "gate": "armed"
            }
        });
        let parsed_event: ServerMessage =
            serde_json::from_value(event_json).expect("应解析为 Event");
        assert!(matches!(
            parsed_event,
            ServerMessage::Event(Event {
                payload: DaemonEventPayload::FirewallPhaseChanged {
                    phase: FirewallPhase::Ready,
                    gate: GateState::Armed,
                },
                ..
            })
        ));
    }

    #[test]
    fn forward_compatible_with_unknown_fields() {
        let future_hello = json!({
            "proto_ver": 1,
            "daemon_ver": "8.2.0",
            "caps": [caps::TX_CONFIG, caps::EVENTS_STREAM, "future_cap"],
            "future_extra_field": { "nested": true }
        });
        let parsed: HelloResult = serde_json::from_value(future_hello).expect("应忽略未来新增字段");
        assert_eq!(parsed.proto_ver, 1);
        assert_eq!(parsed.caps.len(), 3);
    }

    #[test]
    fn config_tx_apply_roundtrip() {
        let params = ConfigTxApplyParams {
            target: ConfigTarget::Clash,
            content: "mixed-port: 7890\n".to_string(),
            dry_run: true,
            expected_sha256: Some("abc123".to_string()),
            reason: Some("更新订阅".to_string()),
            normalize_groups: true,
        };
        let raw = serde_json::to_string(&params).expect("序列化应成功");
        let back: ConfigTxApplyParams = serde_json::from_str(&raw).expect("反序列化应成功");
        assert_eq!(back, params);

        // 旧客户端未传 normalize_groups 时默认 true
        let legacy: ConfigTxApplyParams = serde_json::from_value(json!({
            "target": "clash",
            "content": "mixed-port: 7890\n"
        }))
        .expect("应兼容省略 normalize_groups");
        assert!(legacy.normalize_groups);
    }

    #[test]
    fn v81_app_uid_dynamic_rules_and_neighbors_roundtrip() {
        let legacy_uid: AppUidEntry = serde_json::from_value(json!({
            "package_name": "com.example.demo",
            "app_id": 10200,
            "user_id": 0,
            "effective_uid": 10200
        }))
        .expect("旧版 AppUidEntry 应兼容");
        assert_eq!(legacy_uid.is_system, None);

        let apply_req: DynamicRuleApplyParams = serde_json::from_value(json!({
            "match_type": "DOMAIN-SUFFIX",
            "target": "xiaomi.com",
            "action": "DIRECT",
            "source_label": "小米商城"
        }))
        .expect("DynamicRuleApplyParams 应解析成功");
        assert_eq!(apply_req.match_type, DynamicRuleMatchType::DomainSuffix);
        assert_eq!(apply_req.action, DynamicRuleAction::Direct);
        assert!(apply_req.close_matching_conns);

        let record = DynamicRuleRecord {
            id: "dr_1_0001".to_string(),
            ts_ms: 1767070000123,
            active: true,
            source_label: "小红书".to_string(),
            match_type: DynamicRuleMatchType::Domain,
            target: "edith.xiaohongshu.com".to_string(),
            prev_action: "PROXY".to_string(),
            new_action: DynamicRuleAction::Direct,
            prev_rule: "MATCH".to_string(),
            rule_line: "DOMAIN,edith.xiaohongshu.com".to_string(),
        };
        let list_res = DynamicRuleListResult {
            entries: vec![record],
            direct_count: 1,
            proxy_count: 0,
        };
        let list_back: DynamicRuleListResult =
            serde_json::from_str(&serde_json::to_string(&list_res).unwrap()).unwrap();
        assert_eq!(list_back, list_res);

        let promote_req: DynamicRulePromoteParams = serde_json::from_value(json!({
            "record_id": "dr_1_0001"
        }))
        .expect("DynamicRulePromoteParams 应兼容省略 close_matching_conns");
        assert!(promote_req.close_matching_conns);

        let promote_res = DynamicRulePromoteResult {
            promoted_id: "dr_1_0001".to_string(),
            rule_line: "DOMAIN,edith.xiaohongshu.com".to_string(),
            action: DynamicRuleAction::Direct,
            target_file: "permanent_direct.list".to_string(),
            reloaded: true,
            closed_conns: 2,
        };
        let promote_back: DynamicRulePromoteResult =
            serde_json::from_str(&serde_json::to_string(&promote_res).unwrap()).unwrap();
        assert_eq!(promote_back, promote_res);

        let neighbors = NetworkNeighborsResult {
            entries: vec![NeighborEntry {
                ip: "192.168.43.88".to_string(),
                mac: "aa:bb:cc:dd:ee:ff".to_string(),
                iface: "ap0".to_string(),
                state: "REACHABLE".to_string(),
            }],
        };
        let neighbors_back: NetworkNeighborsResult =
            serde_json::from_str(&serde_json::to_string(&neighbors).unwrap()).unwrap();
        assert_eq!(neighbors_back, neighbors);
    }

    #[test]
    fn apps_params_backward_compatible_and_m20_payloads_roundtrip() {
        // 旧版未传 apply_now 时默认 false
        let legacy_filter: SetProxyFilterParams = serde_json::from_value(json!({
            "proxy_mode": "blacklist",
            "user_packages_list": ["0:com.tencent.mm"]
        }))
        .expect("应兼容旧版 SetProxyFilterParams");
        assert!(!legacy_filter.apply_now);

        let legacy_block: SetBlockListParams = serde_json::from_value(json!({
            "packages": ["com.example.ad"]
        }))
        .expect("应兼容旧版 SetBlockListParams");
        assert!(!legacy_block.apply_now);

        let tail_req = LogsTailParams {
            channel: LogTailChannel::MihomoError,
            max_lines: Some(120),
        };
        let tail_back: LogsTailParams =
            serde_json::from_str(&serde_json::to_string(&tail_req).unwrap()).unwrap();
        assert_eq!(tail_back, tail_req);

        let ws_event = Event::new(
            "mihomo.ws",
            1735473600001,
            DaemonEventPayload::MihomoStream {
                stream_id: "ws_1".to_string(),
                path: "/traffic".to_string(),
                payload: r#"{"up":123,"down":456}"#.to_string(),
            },
        );
        let parsed: ServerMessage =
            serde_json::from_str(&serde_json::to_string(&ws_event).unwrap()).unwrap();
        assert_eq!(parsed, ServerMessage::Event(ws_event));
    }

    #[test]
    fn status_snapshot_backward_compatible_and_core_switch_roundtrip() {
        let legacy_status: StatusSnapshot = serde_json::from_value(json!({
            "daemon_ver": "8.2.0",
            "daemon_pid": 100,
            "uptime_secs": 42,
            "core_state": "running",
            "firewall_phase": "ready",
            "gate_state": "armed",
            "proxy_method": "TPROXY",
            "proxy_mode": "blacklist",
            "ipv6_enabled": true,
            "wifi_bypassed": false,
            "manual_mode": false,
            "module_disabled": false
        }))
        .expect("旧版 StatusSnapshot JSON 应向后兼容");
        assert_eq!(legacy_status.core_engine, "mihomo");
        assert_eq!(legacy_status.core_version, None);
        assert!(legacy_status.available_engines.is_empty());
        assert_eq!(legacy_status.core_switch_state, "idle");

        let switch_req = CoreSwitchParams {
            target_engine: "meow".to_string(),
            verify_timeout_ms: Some(5000),
            auto_rollback: Some(true),
        };
        let switch_req_back: CoreSwitchParams =
            serde_json::from_str(&serde_json::to_string(&switch_req).unwrap()).unwrap();
        assert_eq!(switch_req_back, switch_req);

        let switch_res = CoreSwitchResult {
            active_engine: "mihomo".to_string(),
            previous_engine: "mihomo".to_string(),
            core_pid: 2048,
            elapsed_ms: 412,
            rolled_back: true,
            reason: Some("DNS 探针超时".to_string()),
        };
        let switch_res_back: CoreSwitchResult =
            serde_json::from_str(&serde_json::to_string(&switch_res).unwrap()).unwrap();
        assert_eq!(switch_res_back, switch_res);

        let engines = CoreEnginesResult {
            active_engine: "mihomo".to_string(),
            switch_state: "idle".to_string(),
            engines: vec![CoreEngineInfo {
                engine: "meow".to_string(),
                bin_path: "/data/adb/helm/bin/meow".to_string(),
                available: true,
                active: false,
                sha256: Some("abc".to_string()),
                size_bytes: Some(1234),
                version: None,
            }],
        };
        let engines_back: CoreEnginesResult =
            serde_json::from_str(&serde_json::to_string(&engines).unwrap()).unwrap();
        assert_eq!(engines_back, engines);

        let rb_ev = Event::new(
            "core.rolled_back",
            1735473600002,
            DaemonEventPayload::CoreRolledBack {
                from: "meow".to_string(),
                to: "mihomo".to_string(),
                reason: "观察期连续崩溃".to_string(),
            },
        );
        let rb_back: ServerMessage =
            serde_json::from_str(&serde_json::to_string(&rb_ev).unwrap()).unwrap();
        assert_eq!(rb_back, ServerMessage::Event(rb_ev));
    }
}
