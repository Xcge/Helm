//! 零 `unsafe` 原生 `NETLINK_NETFILTER` conntrack 表清空实现（修复 Android 17 内核无 `nf_conntrack_flush` sysctl）。
//!
//! 优先通过内核 `CONFIG_NF_CT_NETLINK` 发送 `IPCTNL_MSG_CT_DELETE` 清空连接跟踪表，
//! 若 Netlink 失败再回退尝试写入 `/proc/sys/net/netfilter/nf_conntrack_flush`。

use std::fs;

/// `NFNL_SUBSYS_CTNETLINK`
pub const NFNL_SUBSYS_CTNETLINK: u16 = 1;
/// `IPCTNL_MSG_CT_DELETE`
pub const IPCTNL_MSG_CT_DELETE: u16 = 2;
/// `NLM_F_REQUEST`
pub const NLM_F_REQUEST: u16 = 0x0001;
/// `NLM_F_ACK`
pub const NLM_F_ACK: u16 = 0x0004;
/// `NLMSG_ERROR`
pub const NLMSG_ERROR: u16 = 2;
/// `NFNETLINK_V0`
pub const NFNETLINK_V0: u8 = 0;

pub const AF_UNSPEC_U8: u8 = 0;
pub const AF_INET_U8: u8 = 2;
pub const AF_INET6_U8: u8 = 10;

const NLMSG_HDRLEN: usize = 16;
const NLMSG_ERR_MIN_LEN: usize = 20;

/// 构造 `NETLINK_NETFILTER` `IPCTNL_MSG_CT_DELETE` 清空请求报文（20 字节：`nlmsghdr` 16B + `nfgenmsg` 4B）。
pub fn build_ct_flush_request(family: u8, seq: u32) -> [u8; 20] {
    let mut pkt = [0u8; 20];
    let nlmsg_len: u32 = 20;
    let nlmsg_type: u16 = (NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_DELETE;
    let nlmsg_flags: u16 = NLM_F_REQUEST | NLM_F_ACK;

    pkt[0..4].copy_from_slice(&nlmsg_len.to_ne_bytes());
    pkt[4..6].copy_from_slice(&nlmsg_type.to_ne_bytes());
    pkt[6..8].copy_from_slice(&nlmsg_flags.to_ne_bytes());
    pkt[8..12].copy_from_slice(&seq.to_ne_bytes());
    // nlmsg_pid = 0 (bytes 12..16)
    pkt[16] = family;
    pkt[17] = NFNETLINK_V0;
    // res_id = 0 (bytes 18..20, big-endian)
    pkt
}

/// 解析内核返回的 `NLMSG_ERROR` 应答报文。
///
/// - 返回 `Ok(())` 表示内核 ACK 成功（`error == 0`）；
/// - 返回 `Err(errno)` 表示内核拒绝（正整数 POSIX errno）或报文格式异常（`22` = `EINVAL`）。
pub fn parse_netlink_ack(buf: &[u8], expected_seq: u32) -> Result<(), i32> {
    if buf.len() < NLMSG_ERR_MIN_LEN {
        return Err(22);
    }
    let nlmsg_len = u32::from_ne_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let nlmsg_type = u16::from_ne_bytes([buf[4], buf[5]]);
    let nlmsg_seq = u32::from_ne_bytes([buf[8], buf[9], buf[10], buf[11]]);

    if nlmsg_len < NLMSG_ERR_MIN_LEN || nlmsg_len > buf.len() {
        return Err(22);
    }
    if nlmsg_type != NLMSG_ERROR || nlmsg_seq != expected_seq {
        return Err(22);
    }

    let err_code = i32::from_ne_bytes([
        buf[NLMSG_HDRLEN],
        buf[NLMSG_HDRLEN + 1],
        buf[NLMSG_HDRLEN + 2],
        buf[NLMSG_HDRLEN + 3],
    ]);
    if err_code == 0 {
        Ok(())
    } else {
        Err(err_code.saturating_neg())
    }
}

/// 清空内核 Netfilter conntrack 表。
///
/// - Linux 平台：优先原生 `NETLINK_NETFILTER`（`AF_UNSPEC`，必要时回退 `AF_INET` + `AF_INET6`），
///   失败后再尝试 `/proc/sys/net/netfilter/nf_conntrack_flush`。
/// - 非 Linux 平台：尝试写入 sysctl 路径（用于单测或兼容编译）。
pub fn flush_conntrack_table() -> Result<(), String> {
    #[cfg(target_os = "linux")]
    {
        match flush_via_netlink() {
            Ok(()) => Ok(()),
            Err(nl_err) => match fs::write("/proc/sys/net/netfilter/nf_conntrack_flush", "1") {
                Ok(()) => Ok(()),
                Err(sysctl_err) => Err(format!(
                    "conntrack 清空失败：netlink({nl_err})；sysctl 回退({sysctl_err})"
                )),
            },
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        fs::write("/proc/sys/net/netfilter/nf_conntrack_flush", "1")
            .map_err(|e| format!("conntrack sysctl 写入失败：{e}"))
    }
}

#[cfg(target_os = "linux")]
fn flush_via_netlink() -> Result<(), String> {
    use std::time::Duration;

    use rustix::net::netlink::{self, SocketAddrNetlink};
    use rustix::net::sockopt::{set_socket_timeout, Timeout};
    use rustix::net::{
        bind, recv, sendto, socket_with, AddressFamily, RecvFlags, SendFlags, SocketFlags,
        SocketType,
    };

    const EINVAL: i32 = 22;
    const EAFNOSUPPORT: i32 = 97;

    let fd = socket_with(
        AddressFamily::NETLINK,
        SocketType::RAW,
        SocketFlags::CLOEXEC,
        Some(netlink::NETFILTER),
    )
    .map_err(|e| format!("创建 NETLINK_NETFILTER socket 失败：{e}"))?;

    bind(&fd, &SocketAddrNetlink::new(0, 0))
        .map_err(|e| format!("绑定 NETLINK_NETFILTER socket 失败：{e}"))?;
    let _ = set_socket_timeout(&fd, Timeout::Recv, Some(Duration::from_secs(1)));

    let send_one = |family: u8, seq: u32| -> Result<(), i32> {
        let req = build_ct_flush_request(family, seq);
        let kernel_addr = SocketAddrNetlink::new(0, 0);
        sendto(&fd, &req, SendFlags::empty(), &kernel_addr).map_err(|e| e.raw_os_error())?;

        let mut resp = [0u8; 256];
        let (n, _) = recv(&fd, &mut resp[..], RecvFlags::empty()).map_err(|e| e.raw_os_error())?;
        parse_netlink_ack(&resp[..n], seq)
    };

    match send_one(AF_UNSPEC_U8, 1) {
        Ok(()) => Ok(()),
        Err(code) if code == EAFNOSUPPORT || code == EINVAL => {
            let r4 = send_one(AF_INET_U8, 2);
            let r6 = send_one(AF_INET6_U8, 3);
            match (r4, r6) {
                (Ok(()), Ok(())) => Ok(()),
                (Err(e4), Ok(())) => Err(format!("IPv4 conntrack flush errno={e4}")),
                (Ok(()), Err(e6)) => Err(format!("IPv6 conntrack flush errno={e6}")),
                (Err(e4), Err(e6)) => Err(format!("IPv4 errno={e4}, IPv6 errno={e6}")),
            }
        }
        Err(code) => Err(format!("IPCTNL_MSG_CT_DELETE errno={code}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builds_valid_ct_flush_netlink_request() {
        let pkt = build_ct_flush_request(AF_UNSPEC_U8, 42);
        assert_eq!(pkt.len(), 20);
        assert_eq!(u32::from_ne_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]), 20);
        assert_eq!(u16::from_ne_bytes([pkt[4], pkt[5]]), 0x0102);
        assert_eq!(u16::from_ne_bytes([pkt[6], pkt[7]]), 0x0005);
        assert_eq!(u32::from_ne_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]), 42);
        assert_eq!(u32::from_ne_bytes([pkt[12], pkt[13], pkt[14], pkt[15]]), 0);
        assert_eq!(pkt[16], AF_UNSPEC_U8);
        assert_eq!(pkt[17], NFNETLINK_V0);
        assert_eq!(u16::from_be_bytes([pkt[18], pkt[19]]), 0);
    }

    #[test]
    fn parses_netlink_ack_and_errors() {
        let make_ack = |msg_type: u16, seq: u32, err: i32| -> [u8; 20] {
            let mut buf = [0u8; 20];
            buf[0..4].copy_from_slice(&20u32.to_ne_bytes());
            buf[4..6].copy_from_slice(&msg_type.to_ne_bytes());
            buf[8..12].copy_from_slice(&seq.to_ne_bytes());
            buf[16..20].copy_from_slice(&err.to_ne_bytes());
            buf
        };

        assert_eq!(parse_netlink_ack(&make_ack(NLMSG_ERROR, 1, 0), 1), Ok(()));
        assert_eq!(
            parse_netlink_ack(&make_ack(NLMSG_ERROR, 1, -1), 1),
            Err(1) // EPERM
        );
        assert_eq!(
            parse_netlink_ack(&make_ack(NLMSG_ERROR, 2, 0), 1),
            Err(22) // seq mismatch
        );
        assert_eq!(parse_netlink_ack(&[0u8; 10], 1), Err(22));
    }
}
