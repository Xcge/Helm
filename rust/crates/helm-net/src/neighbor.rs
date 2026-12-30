//! 只读局域网/热点邻居表解析器（`/proc/net/arp` 与 `ip neigh show` 文本解析）。
//!
//! 零子进程开销读取 `/proc/net/arp`，为规则页「当前连接」识别热点外部设备提供 MAC 与网卡信息。

use std::fs;
use std::path::Path;

use helm_proto::NeighborEntry;

/// 只读读取本机 `/proc/net/arp` 邻居表，读取失败时静默降级为空列表。
pub fn read_neighbors() -> Vec<NeighborEntry> {
    read_neighbors_from_path(Path::new("/proc/net/arp"))
}

/// 从指定路径读取并解析 ARP 表（供单元测试覆写路径）。
pub fn read_neighbors_from_path(path: &Path) -> Vec<NeighborEntry> {
    match fs::read_to_string(path) {
        Ok(content) => parse_proc_net_arp(&content),
        Err(_) => Vec::new(),
    }
}

/// 解析 Linux `/proc/net/arp` 标准 6 列文本输出。
///
/// 示例：
/// ```text
/// IP address       HW type     Flags       HW address            Mask     Device
/// 192.168.43.88    0x1         0x2         aa:bb:cc:dd:ee:ff     *        ap0
/// ```
pub fn parse_proc_net_arp(content: &str) -> Vec<NeighborEntry> {
    let mut out = Vec::new();
    for (idx, line) in content.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // 跳过首行表头
        if idx == 0 && trimmed.starts_with("IP ") {
            continue;
        }
        let cols: Vec<&str> = trimmed.split_whitespace().collect();
        if cols.len() < 6 {
            continue;
        }
        let ip = cols[0];
        let flags = cols[2];
        let mac = cols[3].to_ascii_lowercase();
        let iface = cols[5];

        if flags == "0x0" || mac == "00:00:00:00:00:00" {
            continue;
        }

        let state = match flags {
            "0x2" => "REACHABLE",
            "0x6" => "PERMANENT",
            _ => "STALE",
        };

        out.push(NeighborEntry {
            ip: ip.to_string(),
            mac,
            iface: iface.to_string(),
            state: state.to_string(),
        });
    }
    out
}

/// 解析 `ip neigh show` 文本输出（兼容 IPv4 与 IPv6 邻居条目）。
///
/// 示例：
/// ```text
/// 192.168.43.88 dev ap0 lladdr aa:bb:cc:dd:ee:ff REACHABLE
/// fe80::1 dev wlan0 lladdr 11:22:33:44:55:66 router STALE
/// ```
pub fn parse_ip_neigh(content: &str) -> Vec<NeighborEntry> {
    let mut out = Vec::new();
    for line in content.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 5 {
            continue;
        }
        let ip = tokens[0];
        let mut iface: Option<&str> = None;
        let mut mac: Option<String> = None;

        let mut i = 1usize;
        while i < tokens.len() {
            match tokens[i] {
                "dev" if i + 1 < tokens.len() => {
                    iface = Some(tokens[i + 1]);
                    i += 2;
                }
                "lladdr" if i + 1 < tokens.len() => {
                    mac = Some(tokens[i + 1].to_ascii_lowercase());
                    i += 2;
                }
                _ => i += 1,
            }
        }

        let state = tokens.last().copied().unwrap_or("UNKNOWN");
        if matches!(state, "FAILED" | "INCOMPLETE") {
            continue;
        }
        let (Some(iface), Some(mac)) = (iface, mac) else {
            continue;
        };
        if mac == "00:00:00:00:00:00" {
            continue;
        }

        out.push(NeighborEntry {
            ip: ip.to_string(),
            mac,
            iface: iface.to_string(),
            state: state.to_string(),
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_proc_net_arp_and_filters_incomplete_entries() {
        let sample = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.43.88    0x1         0x2         AA:BB:CC:DD:EE:FF     *        ap0
192.168.43.99    0x1         0x0         00:00:00:00:00:00     *        ap0
192.168.1.1      0x1         0x6         11:22:33:44:55:66     *        wlan0
";
        let entries = parse_proc_net_arp(sample);
        assert_eq!(entries.len(), 2);
        assert_eq!(
            entries[0],
            NeighborEntry {
                ip: "192.168.43.88".to_string(),
                mac: "aa:bb:cc:dd:ee:ff".to_string(),
                iface: "ap0".to_string(),
                state: "REACHABLE".to_string(),
            }
        );
        assert_eq!(entries[1].state, "PERMANENT");
    }

    #[test]
    fn parses_ip_neigh_for_ipv4_and_ipv6() {
        let sample = "\
192.168.43.88 dev ap0 lladdr AA:BB:CC:DD:EE:FF REACHABLE
192.168.43.90 dev ap0 FAILED
fe80::1 dev wlan0 lladdr 11:22:33:44:55:66 router STALE
";
        let entries = parse_ip_neigh(sample);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].ip, "192.168.43.88");
        assert_eq!(entries[0].mac, "aa:bb:cc:dd:ee:ff");
        assert_eq!(entries[1].ip, "fe80::1");
        assert_eq!(entries[1].state, "STALE");
    }
}
