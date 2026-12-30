//! Linux `NETLINK_ROUTE` 地址变更监听器（零 `unsafe`，监听 `RTM_NEWADDR` / `RTM_DELADDR`）。
//!
//! 补足仅监听 `/data/misc/net` 的盲区：当 `wlan0` 等网卡在多 AP 漫游重分配 DHCP 网段而
//! `netd` 未重写 `rt_tables` 时，仍能第一时间感知地址变更并触发 `sync_local_ips`。

use std::net::{Ipv4Addr, Ipv6Addr};

const NLMSG_HDRLEN: usize = 16;
const IFADDRMSG_LEN: usize = 8;
const RTA_HDRLEN: usize = 4;

const RTM_NEWADDR: u16 = 20;
const RTM_DELADDR: u16 = 21;

const AF_INET: u8 = 2;
const AF_INET6: u8 = 10;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;

const RT_SCOPE_LINK: u8 = 253;
const RT_SCOPE_HOST: u8 = 254;

#[inline]
const fn align4(len: usize) -> usize {
    (len + 3) & !3
}

/// 从 `NETLINK_ROUTE` 原始接收缓冲区解析有效的 IPv4/IPv6 地址变更事件摘要。
///
/// 自动忽略回环地址（`127.0.0.0/8`、`::1`）与链路本地地址（`fe80::/10`、`RT_SCOPE_LINK` / `RT_SCOPE_HOST`），
/// 遇到截断或畸形报文时安全中止，绝不 panic。
pub fn parse_rtm_addr_events(buf: &[u8]) -> Vec<String> {
    let mut events = Vec::new();
    let mut offset = 0usize;

    while offset + NLMSG_HDRLEN <= buf.len() {
        let nlmsg_len = u32::from_ne_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]) as usize;
        let nlmsg_type = u16::from_ne_bytes([buf[offset + 4], buf[offset + 5]]);

        if nlmsg_len < NLMSG_HDRLEN || offset + nlmsg_len > buf.len() {
            break;
        }

        if nlmsg_type == RTM_NEWADDR || nlmsg_type == RTM_DELADDR {
            let payload = &buf[offset + NLMSG_HDRLEN..offset + nlmsg_len];
            if let Some(summary) = parse_ifaddr_payload(nlmsg_type, payload) {
                events.push(summary);
            }
        }

        let step = align4(nlmsg_len);
        if step == 0 {
            break;
        }
        offset = match offset.checked_add(step) {
            Some(next) => next,
            None => break,
        };
    }

    events
}

fn parse_ifaddr_payload(nlmsg_type: u16, payload: &[u8]) -> Option<String> {
    if payload.len() < IFADDRMSG_LEN {
        return None;
    }

    let family = payload[0];
    let prefix_len = payload[1];
    let scope = payload[3];

    if scope == RT_SCOPE_HOST || scope == RT_SCOPE_LINK {
        return None;
    }

    let mut local_attr: Option<&[u8]> = None;
    let mut addr_attr: Option<&[u8]> = None;

    let mut rta_off = IFADDRMSG_LEN;
    while rta_off + RTA_HDRLEN <= payload.len() {
        let rta_len = u16::from_ne_bytes([payload[rta_off], payload[rta_off + 1]]) as usize;
        let rta_type = u16::from_ne_bytes([payload[rta_off + 2], payload[rta_off + 3]]);

        if rta_len < RTA_HDRLEN || rta_off + rta_len > payload.len() {
            break;
        }

        let val = &payload[rta_off + RTA_HDRLEN..rta_off + rta_len];
        match rta_type {
            IFA_LOCAL => local_attr = Some(val),
            IFA_ADDRESS => addr_attr = Some(val),
            _ => {}
        }

        let step = align4(rta_len);
        if step == 0 {
            break;
        }
        rta_off = match rta_off.checked_add(step) {
            Some(next) => next,
            None => break,
        };
    }

    let raw_ip = local_attr.or(addr_attr)?;
    let op = if nlmsg_type == RTM_NEWADDR {
        "newaddr"
    } else {
        "deladdr"
    };

    match family {
        AF_INET if raw_ip.len() >= 4 => {
            let ip = Ipv4Addr::new(raw_ip[0], raw_ip[1], raw_ip[2], raw_ip[3]);
            if ip.is_loopback() {
                return None;
            }
            Some(format!("netlink:{op}:{ip}/{prefix_len}"))
        }
        AF_INET6 if raw_ip.len() >= 16 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&raw_ip[..16]);
            let ip = Ipv6Addr::from(octets);
            if ip.is_loopback() || (ip.segments()[0] & 0xffc0) == 0xfe80 {
                return None;
            }
            Some(format!("netlink:{op}:{ip}/{prefix_len}"))
        }
        _ => None,
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use std::os::fd::{AsFd, BorrowedFd, OwnedFd};

    use rustix::net::netlink::SocketAddrNetlink;
    use rustix::net::{bind, recv, socket_with, AddressFamily, RecvFlags, SocketFlags, SocketType};

    use super::parse_rtm_addr_events;
    use crate::watcher::{WatchError, WatchEvent};

    const RTMGRP_IPV4_IFADDR: u32 = 0x10;
    const RTMGRP_IPV6_IFADDR: u32 = 0x100;

    /// 非阻塞 `NETLINK_ROUTE` 地址变更监听 socket（可与 `inotify` 共享同一次 `poll`）。
    pub struct NetlinkAddrMonitor {
        fd: OwnedFd,
        buf: Vec<u8>,
    }

    impl AsFd for NetlinkAddrMonitor {
        fn as_fd(&self) -> BorrowedFd<'_> {
            self.fd.as_fd()
        }
    }

    impl NetlinkAddrMonitor {
        pub fn open() -> std::io::Result<Self> {
            let fd = socket_with(
                AddressFamily::NETLINK,
                SocketType::RAW,
                SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
                None,
            )
            .map_err(std::io::Error::from)?;
            let addr = SocketAddrNetlink::new(0, RTMGRP_IPV4_IFADDR | RTMGRP_IPV6_IFADDR);
            bind(&fd, &addr).map_err(std::io::Error::from)?;
            Ok(Self {
                fd,
                buf: vec![0u8; 8192],
            })
        }

        /// 非阻塞排空当前可读的所有地址变更事件。
        pub fn drain_events(&mut self) -> Result<Vec<WatchEvent>, WatchError> {
            let mut out = Vec::new();
            loop {
                match recv(&self.fd, &mut self.buf[..], RecvFlags::DONTWAIT) {
                    Ok((n, _)) => {
                        if n == 0 {
                            break;
                        }
                        for summary in parse_rtm_addr_events(&self.buf[..n]) {
                            out.push(WatchEvent::NetworkChanged { summary });
                        }
                    }
                    Err(e)
                        if e == rustix::io::Errno::AGAIN || e == rustix::io::Errno::WOULDBLOCK =>
                    {
                        break;
                    }
                    Err(e) if e == rustix::io::Errno::NOBUFS => {
                        out.push(WatchEvent::NetworkChanged {
                            summary: "netlink:nobufs_resync".to_string(),
                        });
                        break;
                    }
                    Err(e) => return Err(WatchError::Io(std::io::Error::from(e))),
                }
            }
            Ok(out)
        }
    }
}

#[cfg(target_os = "linux")]
pub use linux::NetlinkAddrMonitor;

#[cfg(test)]
mod tests {
    use super::*;

    fn build_rtm_addr_msg(
        msg_type: u16,
        family: u8,
        prefix_len: u8,
        scope: u8,
        rta_type: u16,
        ip_bytes: &[u8],
    ) -> Vec<u8> {
        let rta_len = (RTA_HDRLEN + ip_bytes.len()) as u16;
        let rta_aligned = align4(rta_len as usize);
        let nlmsg_len = (NLMSG_HDRLEN + IFADDRMSG_LEN + rta_aligned) as u32;

        let mut buf = Vec::with_capacity(nlmsg_len as usize);
        // nlmsghdr
        buf.extend_from_slice(&nlmsg_len.to_ne_bytes());
        buf.extend_from_slice(&msg_type.to_ne_bytes());
        buf.extend_from_slice(&0u16.to_ne_bytes()); // flags
        buf.extend_from_slice(&1u32.to_ne_bytes()); // seq
        buf.extend_from_slice(&0u32.to_ne_bytes()); // pid
                                                    // ifaddrmsg
        buf.push(family);
        buf.push(prefix_len);
        buf.push(0); // flags
        buf.push(scope);
        buf.extend_from_slice(&2u32.to_ne_bytes()); // ifindex
                                                    // rtattr
        buf.extend_from_slice(&rta_len.to_ne_bytes());
        buf.extend_from_slice(&rta_type.to_ne_bytes());
        buf.extend_from_slice(ip_bytes);
        while buf.len() < nlmsg_len as usize {
            buf.push(0);
        }
        buf
    }

    #[test]
    fn parses_ipv4_and_ipv6_global_addr_changes() {
        let mut stream = Vec::new();
        stream.extend(build_rtm_addr_msg(
            RTM_NEWADDR,
            AF_INET,
            24,
            0, // RT_SCOPE_UNIVERSE
            IFA_LOCAL,
            &[192, 168, 10, 25],
        ));
        let v6: Ipv6Addr = "2409:8a00::4".parse().unwrap();
        stream.extend(build_rtm_addr_msg(
            RTM_DELADDR,
            AF_INET6,
            64,
            0,
            IFA_ADDRESS,
            &v6.octets(),
        ));

        let events = parse_rtm_addr_events(&stream);
        assert_eq!(
            events,
            vec![
                "netlink:newaddr:192.168.10.25/24".to_string(),
                "netlink:deladdr:2409:8a00::4/64".to_string(),
            ]
        );
    }

    #[test]
    fn filters_loopback_and_link_local_noise() {
        let mut stream = Vec::new();
        // 127.0.0.1/8 (even if scope were 0)
        stream.extend(build_rtm_addr_msg(
            RTM_NEWADDR,
            AF_INET,
            8,
            0,
            IFA_LOCAL,
            &[127, 0, 0, 1],
        ));
        // ::1/128 (RT_SCOPE_HOST)
        let lo6: Ipv6Addr = "::1".parse().unwrap();
        stream.extend(build_rtm_addr_msg(
            RTM_NEWADDR,
            AF_INET6,
            128,
            RT_SCOPE_HOST,
            IFA_ADDRESS,
            &lo6.octets(),
        ));
        // fe80::1/64 (even if scope were 0)
        let ll6: Ipv6Addr = "fe80::1".parse().unwrap();
        stream.extend(build_rtm_addr_msg(
            RTM_NEWADDR,
            AF_INET6,
            64,
            0,
            IFA_ADDRESS,
            &ll6.octets(),
        ));
        // RT_SCOPE_LINK IPv4
        stream.extend(build_rtm_addr_msg(
            RTM_NEWADDR,
            AF_INET,
            16,
            RT_SCOPE_LINK,
            IFA_LOCAL,
            &[169, 254, 1, 2],
        ));

        assert!(parse_rtm_addr_events(&stream).is_empty());
    }

    #[test]
    fn handles_truncated_and_malformed_netlink_buffers_safely() {
        assert!(parse_rtm_addr_events(&[]).is_empty());
        assert!(parse_rtm_addr_events(&[1, 2, 3]).is_empty());
        // nlmsg_len = 0 -> must break without infinite loop
        assert!(parse_rtm_addr_events(&[0u8; 24]).is_empty());
        // nlmsg_len exceeds buffer length
        let mut bad = vec![0u8; 20];
        bad[0..4].copy_from_slice(&999u32.to_ne_bytes());
        assert!(parse_rtm_addr_events(&bad).is_empty());
    }
}
