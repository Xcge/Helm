//! Surfing 事件监听与网络自动旁路策略引擎（替代 4 路 `inotifyd` 与 `box/net/ctr.inotify`）。

pub mod netlink;
pub mod watcher;
pub mod wifi_policy;

pub use watcher::{EventDebouncer, EventKind, EventWatcher, WatchError, WatchEvent, WatchPaths};
pub use wifi_policy::{
    evaluate_network_policy, parse_cmd_wifi_status, parse_dumpsys_wifi, probe_wifi_status,
    BypassDecision, WifiSnapshot,
};
