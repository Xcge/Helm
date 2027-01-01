//! 只读局域网/热点邻居表解析器（`/proc/net/arp` 与 `ip -6 neigh show` 文本解析）。
//!
//! 零子进程读取 `/proc/net/arp`（IPv4），并辅以 2 秒缓存的 `ip -6 neigh show`（IPv6），
//! 为规则页「当前连接」按 MAC 归并热点设备的 IPv4 与全部 IPv6 地址提供支撑。

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::IpAddr;
use std::path::Path;
use std::process::Command;
use std::str::FromStr;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use helm_proto::NeighborEntry;

const SYS_IP: &str = "/system/bin/ip";
const IPV6_NEIGH_CACHE_TTL: Duration = Duration::from_secs(2);

type NeighborCache = Mutex<Option<(Instant, Vec<NeighborEntry>)>>;

static IPV6_NEIGH_CACHE: OnceLock<NeighborCache> = OnceLock::new();

/// 只读读取本机邻居表（合并 `/proc/net/arp` 与带 2 秒缓存的 IPv6 邻居表），失败时静默降级。
pub fn read_neighbors() -> Vec<NeighborEntry> {
    let arp_entries = read_neighbors_from_path(Path::new("/proc/net/arp"));
    let v6_entries = read_ipv6_neighbors_cached();
    merge_neighbors(arp_entries, v6_entries)
}

/// 从指定路径读取并解析 ARP 表（供单元测试覆写路径）。
pub fn read_neighbors_from_path(path: &Path) -> Vec<NeighborEntry> {
    match fs::read_to_string(path) {
        Ok(content) => parse_proc_net_arp(&content),
        Err(_) => Vec::new(),
    }
}

/// 规范化 IP 字符串：去除 `%zone` 后按 `IpAddr` 解析并输出标准压缩小写形式。
fn normalize_ip(raw: &str) -> Option<String> {
    let stripped = raw.trim().split('%').next()?.trim();
    if stripped.is_empty() {
        return None;
    }
    IpAddr::from_str(stripped).ok().map(|addr| addr.to_string())
}

/// 规范化并校验 MAC 地址：统一小写，要求 6 段冒号分隔的 2 位十六进制，排除全零地址。
fn normalize_mac(raw: &str) -> Option<String> {
    let lower = raw.trim().to_ascii_lowercase();
    if lower == "00:00:00:00:00:00" {
        return None;
    }
    let mut parts = lower.split(':');
    let mut count = 0usize;
    for part in parts.by_ref() {
        if part.len() != 2 || !part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        count += 1;
    }
    if count == 6 {
        Some(lower)
    } else {
        None
    }
}

fn state_priority(state: &str) -> u8 {
    match state {
        "PERMANENT" => 5,
        "REACHABLE" => 4,
        "DELAY" => 3,
        "PROBE" => 2,
        "STALE" => 1,
        _ => 0,
    }
}

/// 按规范化 `ip` 合并去重邻居记录，同一 IP 优先保留状态更鲜活的条目，并按 IP 稳定排序。
pub fn merge_neighbors(
    primary: Vec<NeighborEntry>,
    secondary: Vec<NeighborEntry>,
) -> Vec<NeighborEntry> {
    let mut by_ip: BTreeMap<String, NeighborEntry> = BTreeMap::new();
    for entry in primary.into_iter().chain(secondary) {
        let Some(ip) = normalize_ip(&entry.ip) else {
            continue;
        };
        let Some(mac) = normalize_mac(&entry.mac) else {
            continue;
        };
        let normalized = NeighborEntry {
            ip: ip.clone(),
            mac,
            iface: entry.iface,
            state: entry.state,
        };
        match by_ip.get(&ip) {
            Some(existing)
                if state_priority(&existing.state) >= state_priority(&normalized.state) => {}
            _ => {
                by_ip.insert(ip, normalized);
            }
        }
    }
    by_ip.into_values().collect()
}

fn read_ipv6_neighbors_cached() -> Vec<NeighborEntry> {
    let cache = IPV6_NEIGH_CACHE.get_or_init(|| Mutex::new(None));
    let now = Instant::now();
    if let Ok(guard) = cache.lock() {
        if let Some((ts, ref entries)) = *guard {
            if now.saturating_duration_since(ts) < IPV6_NEIGH_CACHE_TTL {
                return entries.clone();
            }
        }
    }

    match read_ipv6_neighbors_uncached() {
        Some(fresh) => {
            if let Ok(mut guard) = cache.lock() {
                *guard = Some((Instant::now(), fresh.clone()));
            }
            fresh
        }
        None => Vec::new(),
    }
}

fn read_ipv6_neighbors_uncached() -> Option<Vec<NeighborEntry>> {
    let output = match Command::new(SYS_IP).args(["-6", "neigh", "show"]).output() {
        Ok(out) => out,
        Err(err) if err.kind() == io::ErrorKind::NotFound => Command::new("ip")
            .args(["-6", "neigh", "show"])
            .output()
            .ok()?,
        Err(_) => return None,
    };
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    Some(parse_ip_neigh(&stdout))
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
        let flags = cols[2];
        if flags == "0x0" {
            continue;
        }
        let Some(ip) = normalize_ip(cols[0]) else {
            continue;
        };
        let Some(mac) = normalize_mac(cols[3]) else {
            continue;
        };
        let iface = cols[5];
        if iface.is_empty() {
            continue;
        }

        let state = match flags {
            "0x2" => "REACHABLE",
            "0x6" => "PERMANENT",
            _ => "STALE",
        };

        out.push(NeighborEntry {
            ip,
            mac,
            iface: iface.to_string(),
            state: state.to_string(),
        });
    }
    out
}

/// 解析 `ip neigh show` / `ip -6 neigh show` 文本输出（兼容 IPv4 与 IPv6 邻居条目）。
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
        let Some(ip) = normalize_ip(tokens[0]) else {
            continue;
        };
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
                    mac = normalize_mac(tokens[i + 1]);
                    i += 2;
                }
                _ => i += 1,
            }
        }

        let state = tokens.last().copied().unwrap_or("UNKNOWN");
        if matches!(state, "FAILED" | "INCOMPLETE" | "NONE" | "NOARP") {
            continue;
        }
        let (Some(iface), Some(mac)) = (iface, mac) else {
            continue;
        };

        out.push(NeighborEntry {
            ip,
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

    #[test]
    fn parses_device_ipv6_neigh_sample_and_filters_invalid_entries() {
        let sample = "\
2408:8463:6100:124e:90c9:5515:5065:8dd9 dev wlan2 lladdr f6:90:33:3d:5b:55 REACHABLE
2408:8463:6150:0138:08a2:0bda:7839:2f01 dev wlan2 lladdr F6:90:33:3D:5B:55 STALE
2408:8463:6100:124e:5a:436e:e914:229b dev wlan2 lladdr f6:90:33:3d:5b:55 DELAY
2408:8463:6100:124e:7c84:c68f:c349:9204 dev wlan2  FAILED
fe80::14e1:775f:6bac:6707%wlan2 dev wlan2 lladdr f6:90:33:3d:5b:55 STALE
fe80::2 dev lo lladdr 11:22:33:44:55:66 NOARP
fe80::3 dev wlan2 lladdr not-a-mac REACHABLE
";
        let entries = parse_ip_neigh(sample);
        assert_eq!(entries.len(), 4);
        assert_eq!(entries[0].ip, "2408:8463:6100:124e:90c9:5515:5065:8dd9");
        assert_eq!(entries[0].mac, "f6:90:33:3d:5b:55");
        assert_eq!(entries[1].ip, "2408:8463:6150:138:8a2:bda:7839:2f01");
        assert_eq!(entries[1].mac, "f6:90:33:3d:5b:55");
        assert_eq!(entries[2].state, "DELAY");
        assert_eq!(entries[3].ip, "fe80::14e1:775f:6bac:6707");
    }

    #[test]
    fn merges_arp_and_ipv6_neighbors_and_prefers_fresher_state() {
        let arp = vec![
            NeighborEntry {
                ip: "10.30.49.166".to_string(),
                mac: "f6:90:33:3d:5b:55".to_string(),
                iface: "wlan2".to_string(),
                state: "REACHABLE".to_string(),
            },
            NeighborEntry {
                ip: "2408:8463:6100:124e:90c9:5515:5065:8dd9".to_string(),
                mac: "f6:90:33:3d:5b:55".to_string(),
                iface: "wlan2".to_string(),
                state: "STALE".to_string(),
            },
        ];
        let v6 = vec![
            NeighborEntry {
                ip: "2408:8463:6100:124E:90C9:5515:5065:8DD9".to_string(),
                mac: "F6:90:33:3D:5B:55".to_string(),
                iface: "wlan2".to_string(),
                state: "REACHABLE".to_string(),
            },
            NeighborEntry {
                ip: "fe80::14e1:775f:6bac:6707".to_string(),
                mac: "f6:90:33:3d:5b:55".to_string(),
                iface: "wlan2".to_string(),
                state: "STALE".to_string(),
            },
        ];

        let merged = merge_neighbors(arp, v6);
        assert_eq!(merged.len(), 3);
        let v6_main = merged
            .iter()
            .find(|e| e.ip == "2408:8463:6100:124e:90c9:5515:5065:8dd9")
            .expect("missing merged ipv6 entry");
        assert_eq!(v6_main.state, "REACHABLE");
        assert_eq!(v6_main.mac, "f6:90:33:3d:5b:55");
    }
}
