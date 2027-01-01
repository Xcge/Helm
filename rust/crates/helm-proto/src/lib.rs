//! Helm 守护进程（`helmd`）与客户端（`helmctl` / 二期 APK）之间的本地 IPC 协议定义。
//!
//! 传输层采用文件系统路径 Unix Domain Socket（`/dev/.helm/helmd.sock`）或
//! `helmctl rpc-stdio` 标准输入输出桥接；消息帧采用「4 字节大端长度 + UTF-8 JSON」。

pub mod error;
pub mod frame;
pub mod messages;

/// 当前 IPC 协议主版本号。
pub const PROTO_VERSION: u32 = 1;

/// 单帧 JSON 负载最大字节数（4 MiB，防止畸形长度触发 OOM）。
pub const MAX_FRAME_SIZE: usize = 4 * 1024 * 1024;

/// 默认守护进程 Unix Domain Socket 路径（禁用 Abstract Socket）。
pub const DEFAULT_SOCKET_PATH: &str = "/dev/.helm/helmd.sock";

pub use error::{RpcError, RpcErrorCode};
pub use frame::{decode_frame, encode_frame, read_frame, write_frame, FrameError};
pub use messages::{
    caps, AppUidEntry, AppsListUidsParams, ConfigAuditResult, ConfigAuditWarning, ConfigGetParams,
    ConfigGetResult, ConfigRollbackParams, ConfigSnapshotInfo, ConfigSubGetResult,
    ConfigSubSetParams, ConfigTarget, ConfigTxApplyParams, ConfigTxApplyResult, ConfigTxStatus,
    CoreEngineInfo, CoreEnginesResult, CoreState, CoreSwitchParams, CoreSwitchResult,
    DaemonEventPayload, DynamicRuleAction, DynamicRuleApplyParams, DynamicRuleApplyResult,
    DynamicRuleListResult, DynamicRuleMatchType, DynamicRulePromoteParams,
    DynamicRulePromoteResult, DynamicRuleRecord, DynamicRuleResetParams, DynamicRuleResetResult,
    DynamicRuleUndoParams, DynamicRuleUndoResult, Event, FirewallAction, FirewallCheckResult,
    FirewallPhase, FirewallRepairResult, GateState, HelloParams, HelloResult, LogChannel,
    LogTailChannel, LogsTailParams, LogsTailResult, MihomoProxyHttpParams, MihomoProxyHttpResult,
    MihomoProxyWsParams, MihomoProxyWsStopParams, NeighborEntry, NetworkNeighborsResult, Request,
    Response, ServerMessage, ServiceAction, SetBlockListParams, SetProxyFilterParams,
    StatusSnapshot, SubscribeEventsParams, WifiStatusResult,
};
