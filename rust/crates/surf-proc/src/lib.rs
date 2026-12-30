//! Surfing 代理核心进程管理、内核 `flock` 锁、定长日志轮转与私有 UDS 控制面客户端。
//!
//! 替代旧版 `box.service`、`service.lock`、`curl` 以及无上限增长的 `run.log` / `iptables.log`。

pub mod api_client;
pub mod lock;
pub mod log_rotator;
pub mod mihomo;
pub mod proc_scan;

pub use api_client::{
    ApiError, HttpResponse, MihomoApiClient, MihomoEndpoint, MihomoWsStream, WsFrame,
};
pub use lock::{FileLock, LockError};
pub use log_rotator::{LogError, RotatingLog};
pub use mihomo::{
    CoreStatusInfo, MihomoCore, MihomoValidator, ProcError, ProxyCore, RestartSupervisor,
};
pub use proc_scan::{
    classify_port_occupier, parse_proc_status_rss_kb, parse_proc_uid_gid, parse_ss_port_occupiers,
    resolve_user_group, PortAction, PortOccupier, ProcInfo, ALLOWED_CORE_COMMS,
};
