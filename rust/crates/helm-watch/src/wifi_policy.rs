//! WiFi / 蜂窝自动旁路策略引擎。
//!
//! 优先解析已在 Android 17 真机实测返回明文 SSID/BSSID 的 `cmd wifi status`，
//! 仅在必要时降级回 `dumpsys wifi`，彻底消除旧 `ctr.inotify` 的 115 行 `awk` 与多轮重试开销。

use std::process::Command;

use helm_config::{NetworkControlConfig, WifiListMode};

/// 当前设备 WiFi 连接状态快照。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WifiSnapshot {
    pub connected: bool,
    pub ssid: Option<String>,
    pub bssid: Option<String>,
}

/// 根据网络状态与配置计算出的旁路动作决策。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BypassDecision {
    /// 未启用自动网络控制策略（不干预当前代理状态）。
    Disabled,
    /// 允许代理正常工作（若先前处于旁路态，应恢复代理）。
    AllowProxy,
    /// 通过 `NET_BYPASS` 链临时旁路（保留核心进程与常驻链）。
    BypassByIptables,
    /// 通过停止核心 + `disarm` 门控实现旁路（适用于 TUN/MIXED 模式）。
    BypassByStopCore,
}

/// 在真机上探测当前 WiFi 连接状态：首选轻量 `cmd wifi status`，必要时降级 `dumpsys wifi`。
pub fn probe_wifi_status() -> WifiSnapshot {
    if let Ok(out) = Command::new("/system/bin/cmd")
        .args(["wifi", "status"])
        .output()
    {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            let snap = parse_cmd_wifi_status(&text);
            if snap.connected && (snap.ssid.is_some() || snap.bssid.is_some()) {
                return snap;
            }
            // 明确未连 WiFi（例如蜂窝网络）时直接返回，绝不重复调用重型 dumpsys wifi
            if !text.contains("Wifi is connected to")
                && !text.contains("Supplicant state: COMPLETED")
            {
                return WifiSnapshot::default();
            }
        }
    }

    if let Ok(out) = Command::new("/system/bin/dumpsys").args(["wifi"]).output() {
        if out.status.success() {
            let text = String::from_utf8_lossy(&out.stdout);
            return parse_dumpsys_wifi(&text);
        }
    }

    WifiSnapshot::default()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CmdWifiRole {
    Primary,
    ScanOnly,
    SoftAp,
    SecondaryOrOther,
    Unknown,
}

#[derive(Debug, Default)]
struct CmdWifiSection {
    role: Option<CmdWifiRole>,
    connected: bool,
    ssid: Option<String>,
    bssid: Option<String>,
}

impl CmdWifiSection {
    fn into_snapshot(self) -> WifiSnapshot {
        WifiSnapshot {
            connected: self.connected || self.ssid.is_some() || self.bssid.is_some(),
            ssid: self.ssid,
            bssid: self.bssid,
        }
    }
}

fn parse_cmd_wifi_role(line: &str) -> Option<CmdWifiRole> {
    if !line.contains("role=") {
        return None;
    }
    if line.contains("ROLE_CLIENT_PRIMARY") {
        Some(CmdWifiRole::Primary)
    } else if line.contains("ROLE_CLIENT_SCAN_ONLY") {
        Some(CmdWifiRole::ScanOnly)
    } else if line.contains("ROLE_SOFTAP") {
        Some(CmdWifiRole::SoftAp)
    } else {
        Some(CmdWifiRole::SecondaryOrOther)
    }
}

/// 解析 `cmd wifi status` 输出（已在 Android 17 真机核实：`WifiInfo: SSID: "xxx", BSSID: aa:bb:...`）。
///
/// 按段落 `role=` 隔离多个 `ClientModeManager` / `SoftApManager` 实例，优先取 `ROLE_CLIENT_PRIMARY`，
/// 避免双 Wi-Fi 辅接口、扫描态（`ROLE_CLIENT_SCAN_ONLY`）或热点 AP（`ROLE_SOFTAP_TETHERED`）覆盖主连接信息。
pub fn parse_cmd_wifi_status(output: &str) -> WifiSnapshot {
    let mut sections: Vec<CmdWifiSection> = Vec::new();
    let mut current = CmdWifiSection {
        role: Some(CmdWifiRole::Unknown),
        ..Default::default()
    };

    for line in output.lines() {
        let trimmed = line.trim();
        if let Some(new_role) = parse_cmd_wifi_role(trimmed) {
            if current.role.is_some()
                && (current.connected
                    || current.ssid.is_some()
                    || current.bssid.is_some()
                    || current.role != Some(CmdWifiRole::Unknown))
            {
                sections.push(current);
            }
            current = CmdWifiSection {
                role: Some(new_role),
                ..Default::default()
            };
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix("Wifi is connected to ") {
            current.connected = true;
            if current.ssid.is_none() {
                current.ssid = clean_ssid(rest);
            }
        }
        // 优先解析顶层明文 WifiInfo 行（避开 NetworkCapabilities 中脱敏的 TransportInfo）
        if trimmed.starts_with("WifiInfo:") {
            if trimmed.contains("Supplicant state: COMPLETED") {
                current.connected = true;
            }
            if let Some(s) = extract_field(trimmed, "SSID:") {
                if let Some(clean) = clean_ssid(&s) {
                    current.ssid = Some(clean);
                }
            }
            if let Some(b) = extract_field(trimmed, "BSSID:") {
                if let Some(clean) = clean_bssid(&b) {
                    current.bssid = Some(clean);
                }
            }
        }
    }
    sections.push(current);

    let has_primary = sections
        .iter()
        .any(|s| s.role == Some(CmdWifiRole::Primary));

    if has_primary {
        let primary_snaps: Vec<WifiSnapshot> = sections
            .into_iter()
            .filter(|s| s.role == Some(CmdWifiRole::Primary))
            .map(CmdWifiSection::into_snapshot)
            .collect();
        if let Some(best) = primary_snaps
            .iter()
            .find(|s| s.connected && (s.ssid.is_some() || s.bssid.is_some()))
        {
            return best.clone();
        }
        if let Some(conn) = primary_snaps.into_iter().find(|s| s.connected) {
            return conn;
        }
        return WifiSnapshot::default();
    }

    let client_snaps: Vec<WifiSnapshot> = sections
        .into_iter()
        .filter(|s| !matches!(s.role, Some(CmdWifiRole::ScanOnly | CmdWifiRole::SoftAp)))
        .map(CmdWifiSection::into_snapshot)
        .collect();
    if let Some(best) = client_snaps
        .iter()
        .find(|s| s.connected && (s.ssid.is_some() || s.bssid.is_some()))
    {
        return best.clone();
    }
    client_snaps
        .into_iter()
        .find(|s| s.connected)
        .unwrap_or_default()
}

/// 降级解析 `dumpsys wifi` 输出中的 `mWifiInfo` 行：
/// 遍历全部实例，优先返回首个 `Supplicant state: COMPLETED` 且具备有效 SSID 或 BSSID 的快照。
pub fn parse_dumpsys_wifi(output: &str) -> WifiSnapshot {
    let mut fallback: Option<WifiSnapshot> = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("mWifiInfo ") {
            let completed = trimmed.contains("Supplicant state: COMPLETED");
            let ssid = extract_field(trimmed, "SSID:").and_then(|s| clean_ssid(&s));
            let bssid = extract_field(trimmed, "BSSID:").and_then(|b| clean_bssid(&b));
            let has_identity = ssid.is_some() || bssid.is_some();
            if completed && has_identity {
                return WifiSnapshot {
                    connected: true,
                    ssid,
                    bssid,
                };
            }
            if fallback.is_none() && (completed || has_identity) {
                fallback = Some(WifiSnapshot {
                    connected: true,
                    ssid,
                    bssid,
                });
            }
        }
    }
    fallback.unwrap_or_default()
}

/// 根据 `NetworkControlConfig` 与当前 WiFi 状态评估最终旁路决策。
pub fn evaluate_network_policy(cfg: &NetworkControlConfig, wifi: &WifiSnapshot) -> BypassDecision {
    if !cfg.enable {
        return BypassDecision::Disabled;
    }

    let bypass_action = if cfg.bypass_via_iptables {
        BypassDecision::BypassByIptables
    } else {
        BypassDecision::BypassByStopCore
    };

    // 1. 非 WiFi（蜂窝数据等）
    if !wifi.connected {
        return if cfg.enable_cellular_proxy {
            BypassDecision::AllowProxy
        } else {
            bypass_action
        };
    }

    // 2. 已连接 WiFi，先检查 WiFi 总开关
    if !cfg.enable_wifi_proxy {
        return bypass_action;
    }

    // 3. SSID 过滤优先于 MAC 过滤（对齐原 box.config 约定）
    if cfg.enable_ssid_filter {
        let current_ssid = wifi.ssid.as_deref().unwrap_or("");
        return match cfg.wifi_list_mode {
            WifiListMode::Blacklist => {
                if list_contains_ci(&cfg.blacklist_wifi_ssids, current_ssid) {
                    bypass_action
                } else {
                    BypassDecision::AllowProxy
                }
            }
            WifiListMode::Whitelist => {
                if !current_ssid.is_empty()
                    && list_contains_ci(&cfg.whitelist_wifi_ssids, current_ssid)
                {
                    BypassDecision::AllowProxy
                } else {
                    bypass_action
                }
            }
        };
    }

    // 4. MAC (BSSID) 过滤
    if cfg.enable_mac_filter {
        let current_bssid = wifi.bssid.as_deref().unwrap_or("");
        return match cfg.wifi_list_mode {
            WifiListMode::Blacklist => {
                if list_contains_ci(&cfg.blacklist_wifi_macs, current_bssid) {
                    bypass_action
                } else {
                    BypassDecision::AllowProxy
                }
            }
            WifiListMode::Whitelist => {
                if !current_bssid.is_empty()
                    && list_contains_ci(&cfg.whitelist_wifi_macs, current_bssid)
                {
                    BypassDecision::AllowProxy
                } else {
                    bypass_action
                }
            }
        };
    }

    BypassDecision::AllowProxy
}

fn list_contains_ci(items: &[String], needle: &str) -> bool {
    let target = needle.trim();
    if target.is_empty() {
        return false;
    }
    items.iter().any(|item| {
        item.split([',', '，'])
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .any(|s| s.eq_ignore_ascii_case(target))
    })
}

fn extract_field(line: &str, key: &str) -> Option<String> {
    let start = line.find(key)? + key.len();
    let rest = line[start..].trim_start();
    if let Some(after_quote) = rest.strip_prefix('"') {
        let end = after_quote.find('"')?;
        return Some(after_quote[..end].to_string());
    }
    let val = rest.split(',').next()?.trim();
    Some(val.to_string())
}

fn clean_ssid(raw: &str) -> Option<String> {
    let s = raw.trim().trim_matches('"').trim();
    if s.is_empty()
        || s.eq_ignore_ascii_case("null")
        || s.eq_ignore_ascii_case("<none>")
        || s.eq_ignore_ascii_case("<unknown ssid>")
    {
        None
    } else {
        Some(s.to_string())
    }
}

fn clean_bssid(raw: &str) -> Option<String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.len() != 17 || s == "02:00:00:00:00:00" || s == "00:00:00:00:00:00" {
        return None;
    }
    let valid = s
        .split(':')
        .filter(|part| part.len() == 2 && part.bytes().all(|b| b.is_ascii_hexdigit()))
        .count()
        == 6;
    valid.then_some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REAL_ANDROID17_CMD_WIFI: &str = r#"
Wifi is enabled
Wifi scanning is always available
==== ClientModeManager instance: ConcreteClientModeManager{id=18074 iface=wlan0 role=ROLE_CLIENT_PRIMARY} ====
Wifi is connected to "ChinaNet-615"
WifiInfo: SSID: "ChinaNet-615", BSSID: 88:94:7e:bf:a8:ef, MAC: ba:9b:d1:ce:23:c1, IP: /192.168.1.4, Security type: 2, Supplicant state: COMPLETED
NetworkCapabilities: [ TransportInfo: <SSID: <unknown ssid>, BSSID: 02:00:00:00:00:00> ]
"#;

    #[test]
    fn parses_real_android17_cmd_wifi_status_without_redaction() {
        let snap = parse_cmd_wifi_status(REAL_ANDROID17_CMD_WIFI);
        assert!(snap.connected);
        assert_eq!(snap.ssid.as_deref(), Some("ChinaNet-615"));
        assert_eq!(snap.bssid.as_deref(), Some("88:94:7e:bf:a8:ef"));
    }

    #[test]
    fn evaluates_ssid_mac_and_cellular_bypass_policies() {
        let mut cfg = NetworkControlConfig {
            enable: true,
            bypass_via_iptables: true,
            enable_cellular_proxy: false,
            enable_wifi_proxy: true,
            enable_ssid_filter: true,
            enable_mac_filter: true,
            wifi_list_mode: WifiListMode::Blacklist,
            blacklist_wifi_ssids: vec!["chinanet-615".to_string()],
            ..Default::default()
        };

        // 蜂窝关闭代理 -> 旁路
        assert_eq!(
            evaluate_network_policy(&cfg, &WifiSnapshot::default()),
            BypassDecision::BypassByIptables
        );

        // 命中 SSID 黑名单（忽略大小写）-> 旁路
        let wifi = parse_cmd_wifi_status(REAL_ANDROID17_CMD_WIFI);
        assert_eq!(
            evaluate_network_policy(&cfg, &wifi),
            BypassDecision::BypassByIptables
        );

        // 切白名单 + 停核心模式 + MAC 过滤
        cfg.enable_ssid_filter = false;
        cfg.bypass_via_iptables = false;
        cfg.wifi_list_mode = WifiListMode::Whitelist;
        cfg.whitelist_wifi_macs = vec!["88:94:7E:BF:A8:EF".to_string()];
        assert_eq!(
            evaluate_network_policy(&cfg, &wifi),
            BypassDecision::AllowProxy
        );

        cfg.whitelist_wifi_macs = vec!["11:22:33:44:55:66".to_string()];
        assert_eq!(
            evaluate_network_policy(&cfg, &wifi),
            BypassDecision::BypassByStopCore
        );
    }

    #[test]
    fn parse_cmd_wifi_status_prefers_primary_over_secondary_scan_and_softap() {
        let multi_role = r#"
Wifi is enabled
==== ClientModeManager instance: ConcreteClientModeManager{id=1 iface=wlan1 role=ROLE_CLIENT_SCAN_ONLY} ====
Wifi is not connected
WifiInfo: SSID: <unknown ssid>, BSSID: 02:00:00:00:00:00, Supplicant state: DISCONNECTED
==== ClientModeManager instance: ConcreteClientModeManager{id=2 iface=wlan0 role=ROLE_CLIENT_PRIMARY} ====
Wifi is connected to "Home-Main"
WifiInfo: SSID: "Home-Main", BSSID: aa:bb:cc:dd:ee:01, Supplicant state: COMPLETED
==== ClientModeManager instance: ConcreteClientModeManager{id=3 iface=wlan1 role=ROLE_CLIENT_SECONDARY_LONG_LIVED} ====
Wifi is connected to "Guest-Aux"
WifiInfo: SSID: "Guest-Aux", BSSID: 11:22:33:44:55:66, Supplicant state: COMPLETED
==== SoftApManager instance: SoftApManager{iface=wlan2 role=ROLE_SOFTAP_TETHERED} ====
Wifi is not connected
"#;
        let snap = parse_cmd_wifi_status(multi_role);
        assert!(snap.connected);
        assert_eq!(snap.ssid.as_deref(), Some("Home-Main"));
        assert_eq!(snap.bssid.as_deref(), Some("aa:bb:cc:dd:ee:01"));

        // 主接口未连接时，不应被辅接口误判为已连接主 Wi-Fi
        let primary_disconnected = r#"
==== ClientModeManager instance: ConcreteClientModeManager{id=2 iface=wlan0 role=ROLE_CLIENT_PRIMARY} ====
Wifi is not connected
==== ClientModeManager instance: ConcreteClientModeManager{id=3 iface=wlan1 role=ROLE_CLIENT_SECONDARY_TRANSIENT} ====
Wifi is connected to "Temp-Aux"
WifiInfo: SSID: "Temp-Aux", BSSID: 11:22:33:44:55:66, Supplicant state: COMPLETED
"#;
        let disconnected = parse_cmd_wifi_status(primary_disconnected);
        assert!(!disconnected.connected);
        assert_eq!(disconnected.ssid, None);
    }

    #[test]
    fn parse_dumpsys_wifi_prefers_first_completed_with_valid_identity() {
        let dumpsys = r#"
ActiveModeWarden:
  mWifiInfo SSID: <unknown ssid>, BSSID: 02:00:00:00:00:00, MAC: 02:00:00:00:00:00, Supplicant state: DISCONNECTED
  mWifiInfo SSID: <unknown ssid>, BSSID: 02:00:00:00:00:00, Supplicant state: COMPLETED
  mWifiInfo SSID: "Office-5G", BSSID: de:ad:be:ef:00:01, Supplicant state: COMPLETED
  mWifiInfo SSID: "Backup-2G", BSSID: de:ad:be:ef:00:02, Supplicant state: COMPLETED
"#;
        let snap = parse_dumpsys_wifi(dumpsys);
        assert!(snap.connected);
        assert_eq!(snap.ssid.as_deref(), Some("Office-5G"));
        assert_eq!(snap.bssid.as_deref(), Some("de:ad:be:ef:00:01"));
    }
}
