//! 统一事件监听器（Linux 原生 `inotify` + 防抖合并），单进程替代 4 路常驻 `inotifyd`。

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use thiserror::Error;

/// 监听目标路径集合。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchPaths {
    pub module_dir: PathBuf,
    pub hosts_dir: PathBuf,
    pub packages_dir: PathBuf,
    pub misc_net_dir: PathBuf,
}

impl Default for WatchPaths {
    fn default() -> Self {
        Self {
            module_dir: PathBuf::from("/data/adb/modules/Helm"),
            hosts_dir: PathBuf::from("/data/adb/helm/clash/etc"),
            packages_dir: PathBuf::from("/data/system"),
            misc_net_dir: PathBuf::from("/data/misc/net"),
        }
    }
}

/// 事件分类（用于按类别独立防抖合并）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EventKind {
    DisableToggle,
    Hosts,
    PackagesList,
    Network,
}

/// 统一标准化系统事件。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WatchEvent {
    DisableFileChanged { disabled: bool },
    HostsChanged { exists: bool },
    PackagesListChanged,
    NetworkChanged { summary: String },
}

impl WatchEvent {
    pub const fn kind(&self) -> EventKind {
        match self {
            Self::DisableFileChanged { .. } => EventKind::DisableToggle,
            Self::HostsChanged { .. } => EventKind::Hosts,
            Self::PackagesListChanged => EventKind::PackagesList,
            Self::NetworkChanged { .. } => EventKind::Network,
        }
    }
}

/// 监听器错误。
#[derive(Debug, Error)]
pub enum WatchError {
    #[error("初始化事件监听失败：{0}")]
    Io(#[from] std::io::Error),
}

/// 按事件类别做时间窗口防抖合并，避免网络切换或编辑器多步写入触发风暴。
#[derive(Debug, Clone)]
pub struct EventDebouncer {
    window: Duration,
    pending: BTreeMap<EventKind, (Instant, WatchEvent)>,
}

impl EventDebouncer {
    pub fn new(window: Duration) -> Self {
        Self {
            window,
            pending: BTreeMap::new(),
        }
    }

    /// 推入一条原始事件，同类别事件自动覆盖为最新状态并刷新防抖时间戳。
    pub fn push(&mut self, event: WatchEvent, now: Instant) {
        self.pending.insert(event.kind(), (now, event));
    }

    /// 取出所有已超过防抖静默窗口的成熟事件。
    pub fn drain_ready(&mut self, now: Instant) -> Vec<WatchEvent> {
        let mut ready_kinds = Vec::new();
        for (&kind, (ts, _)) in &self.pending {
            if now.saturating_duration_since(*ts) >= self.window {
                ready_kinds.push(kind);
            }
        }
        let mut out = Vec::with_capacity(ready_kinds.len());
        for kind in ready_kinds {
            if let Some((_, ev)) = self.pending.remove(&kind) {
                out.push(ev);
            }
        }
        out
    }

    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }
}

#[cfg(target_os = "linux")]
mod platform {
    use std::collections::HashMap;
    use std::ffi::OsStr;
    use std::mem::MaybeUninit;
    use std::os::fd::OwnedFd;
    use std::os::unix::ffi::OsStrExt;
    use std::path::Path;
    use std::time::Duration;

    use rustix::event::{poll, PollFd, PollFlags, Timespec};
    use rustix::fs::inotify::{self, CreateFlags, ReadFlags, Reader, WatchFlags};

    use super::{WatchError, WatchEvent, WatchPaths};
    use crate::netlink::NetlinkAddrMonitor;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum DirRole {
        Module,
        Hosts,
        Packages,
        MiscNet,
    }

    impl DirRole {
        fn dir<'a>(self, paths: &'a WatchPaths) -> &'a Path {
            match self {
                Self::Module => &paths.module_dir,
                Self::Hosts => &paths.hosts_dir,
                Self::Packages => &paths.packages_dir,
                Self::MiscNet => &paths.misc_net_dir,
            }
        }
    }

    fn watch_flags() -> WatchFlags {
        WatchFlags::CREATE
            | WatchFlags::DELETE
            | WatchFlags::CLOSE_WRITE
            | WatchFlags::MOVED_TO
            | WatchFlags::MOVED_FROM
    }

    /// Linux 原生 `inotify` + `NETLINK_ROUTE` 统一事件监听器（零 `unsafe`、空载 0% CPU 阻塞在 `poll`）。
    pub struct EventWatcher {
        fd: OwnedFd,
        netlink: Option<NetlinkAddrMonitor>,
        paths: WatchPaths,
        wd_roles: HashMap<i32, DirRole>,
        buf: Vec<MaybeUninit<u8>>,
    }

    impl EventWatcher {
        pub fn new(paths: WatchPaths) -> Result<Self, WatchError> {
            let fd = inotify::init(CreateFlags::CLOEXEC | CreateFlags::NONBLOCK)
                .map_err(std::io::Error::from)?;
            let mut wd_roles = HashMap::new();

            let flags = watch_flags();

            for role in [
                DirRole::Module,
                DirRole::Hosts,
                DirRole::Packages,
                DirRole::MiscNet,
            ] {
                let dir = role.dir(&paths);
                if dir.exists() {
                    if let Ok(wd) = inotify::add_watch(&fd, dir, flags) {
                        wd_roles.insert(wd, role);
                    }
                }
            }

            let netlink = NetlinkAddrMonitor::open().ok();

            Ok(Self {
                fd,
                netlink,
                paths,
                wd_roles,
                buf: vec![MaybeUninit::uninit(); 8192],
            })
        }

        /// 返回 `NETLINK_ROUTE` 地址变更监听是否成功启用。
        pub fn netlink_enabled(&self) -> bool {
            self.netlink.is_some()
        }

        /// 阻塞等待最多 `timeout`，返回期间收集到的全部原始事件。
        pub fn poll_events(&mut self, timeout: Duration) -> Result<Vec<WatchEvent>, WatchError> {
            let ts = Timespec {
                tv_sec: timeout.as_secs() as i64,
                tv_nsec: timeout.subsec_nanos() as i64,
            };

            let (inotify_ready, netlink_revents) = if let Some(ref nl) = self.netlink {
                let mut poll_fds = [
                    PollFd::new(&self.fd, PollFlags::IN),
                    PollFd::new(nl, PollFlags::IN),
                ];
                let n = loop {
                    match poll(&mut poll_fds, Some(&ts)) {
                        Ok(n) => break n,
                        Err(rustix::io::Errno::INTR) => continue,
                        Err(e) => return Err(WatchError::Io(std::io::Error::from(e))),
                    }
                };
                if n == 0 {
                    return Ok(Vec::new());
                }
                (!poll_fds[0].revents().is_empty(), poll_fds[1].revents())
            } else {
                let mut poll_fds = [PollFd::new(&self.fd, PollFlags::IN)];
                let n = loop {
                    match poll(&mut poll_fds, Some(&ts)) {
                        Ok(n) => break n,
                        Err(rustix::io::Errno::INTR) => continue,
                        Err(e) => return Err(WatchError::Io(std::io::Error::from(e))),
                    }
                };
                if n == 0 {
                    return Ok(Vec::new());
                }
                (!poll_fds[0].revents().is_empty(), PollFlags::empty())
            };

            let mut out = Vec::new();
            let mut ignored_wds: Vec<(i32, DirRole)> = Vec::new();
            if inotify_ready {
                let mut reader = Reader::new(&self.fd, &mut self.buf);
                loop {
                    match reader.next() {
                        Ok(ev) => {
                            let wd = ev.wd();
                            let Some(&role) = self.wd_roles.get(&wd) else {
                                continue;
                            };
                            if ev.events().contains(ReadFlags::IGNORED) {
                                ignored_wds.push((wd, role));
                                continue;
                            }
                            let name_str = ev
                                .file_name()
                                .map(|c| {
                                    OsStr::from_bytes(c.to_bytes())
                                        .to_string_lossy()
                                        .into_owned()
                                })
                                .unwrap_or_default();

                            match role {
                                DirRole::Module if name_str == "disable" => {
                                    let disabled = self.paths.module_dir.join("disable").exists();
                                    out.push(WatchEvent::DisableFileChanged { disabled });
                                }
                                DirRole::Hosts if name_str == "hosts" => {
                                    let exists = self.paths.hosts_dir.join("hosts").exists();
                                    out.push(WatchEvent::HostsChanged { exists });
                                }
                                DirRole::Packages if name_str == "packages.list" => {
                                    out.push(WatchEvent::PackagesListChanged);
                                }
                                DirRole::MiscNet => {
                                    out.push(WatchEvent::NetworkChanged {
                                        summary: if name_str.is_empty() {
                                            "misc_net_updated".to_string()
                                        } else {
                                            format!("net:{name_str}")
                                        },
                                    });
                                }
                                _ => {}
                            }
                        }
                        Err(e)
                            if e == rustix::io::Errno::AGAIN
                                || e == rustix::io::Errno::WOULDBLOCK =>
                        {
                            break;
                        }
                        Err(e) => return Err(WatchError::Io(std::io::Error::from(e))),
                    }
                }
            }

            // IN_IGNORED 自动重挂 watch（例如被监听目录被原子替换/重建后恢复监听）
            if !ignored_wds.is_empty() {
                let flags = watch_flags();
                for (old_wd, role) in ignored_wds {
                    if self.wd_roles.get(&old_wd).copied() == Some(role) {
                        self.wd_roles.remove(&old_wd);
                    }
                    let dir = role.dir(&self.paths);
                    if dir.exists() {
                        if let Ok(new_wd) = inotify::add_watch(&self.fd, dir, flags) {
                            self.wd_roles.insert(new_wd, role);
                        }
                    }
                }
            }

            // Netlink 异常隔离：捕获错误且不丢弃已读 out；遇到 POLLERR/POLLHUP 或读取失败时尝试重建，
            // 重建失败置 None 降级保活 4 路 inotify
            if !netlink_revents.is_empty() {
                let fatal_poll =
                    netlink_revents.intersects(PollFlags::ERR | PollFlags::HUP | PollFlags::NVAL);
                let need_recreate = if fatal_poll {
                    true
                } else if let Some(ref mut nl) = self.netlink {
                    match nl.drain_events() {
                        Ok(events) => {
                            out.extend(events);
                            false
                        }
                        Err(_) => true,
                    }
                } else {
                    false
                };

                if need_recreate {
                    self.netlink = NetlinkAddrMonitor::open().ok();
                }
            }

            Ok(out)
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use std::fs;
    use std::thread;
    use std::time::{Duration, SystemTime};

    use super::{WatchError, WatchEvent, WatchPaths};

    /// 非 Linux 平台（macOS 开发/测试环境）轻量 mtime 监听兼容层。
    pub struct EventWatcher {
        paths: WatchPaths,
        last_disabled: bool,
        last_hosts_mtime: Option<SystemTime>,
    }

    impl EventWatcher {
        pub fn new(paths: WatchPaths) -> Result<Self, WatchError> {
            let last_disabled = paths.module_dir.join("disable").exists();
            let last_hosts_mtime = fs::metadata(paths.hosts_dir.join("hosts"))
                .and_then(|m| m.modified())
                .ok();
            Ok(Self {
                paths,
                last_disabled,
                last_hosts_mtime,
            })
        }

        pub fn netlink_enabled(&self) -> bool {
            false
        }

        pub fn poll_events(&mut self, timeout: Duration) -> Result<Vec<WatchEvent>, WatchError> {
            thread::sleep(timeout.min(Duration::from_millis(100)));
            let mut out = Vec::new();

            let disabled = self.paths.module_dir.join("disable").exists();
            if disabled != self.last_disabled {
                self.last_disabled = disabled;
                out.push(WatchEvent::DisableFileChanged { disabled });
            }

            let hosts_path = self.paths.hosts_dir.join("hosts");
            let hosts_mtime = fs::metadata(&hosts_path).and_then(|m| m.modified()).ok();
            if hosts_mtime != self.last_hosts_mtime {
                self.last_hosts_mtime = hosts_mtime;
                out.push(WatchEvent::HostsChanged {
                    exists: hosts_path.exists(),
                });
            }

            Ok(out)
        }
    }
}

pub use platform::EventWatcher;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debouncer_coalesces_bursts_and_flushes_after_window() {
        let mut deb = EventDebouncer::new(Duration::from_millis(300));
        let t0 = Instant::now();

        deb.push(
            WatchEvent::NetworkChanged {
                summary: "1".into(),
            },
            t0,
        );
        deb.push(
            WatchEvent::NetworkChanged {
                summary: "2".into(),
            },
            t0 + Duration::from_millis(100),
        );
        deb.push(
            WatchEvent::DisableFileChanged { disabled: true },
            t0 + Duration::from_millis(100),
        );

        assert!(deb.drain_ready(t0 + Duration::from_millis(250)).is_empty());

        let ready = deb.drain_ready(t0 + Duration::from_millis(450));
        assert_eq!(ready.len(), 2);
        assert!(ready.contains(&WatchEvent::NetworkChanged {
            summary: "2".into()
        }));
        assert!(ready.contains(&WatchEvent::DisableFileChanged { disabled: true }));
        assert!(!deb.has_pending());
    }
}
