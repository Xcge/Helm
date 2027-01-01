//! `helmd.toml` 强类型配置模型、默认值与语义校验。

use std::net::{IpAddr, Ipv4Addr};

use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// 当前 `helmd.toml` 配置模式版本号。
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// 透明代理流量拦截方式（对应旧 `proxy_method`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum ProxyMethod {
    Tproxy,
    Redirect,
    Mixed,
}

impl ProxyMethod {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tproxy => "TPROXY",
            Self::Redirect => "REDIRECT",
            Self::Mixed => "MIXED",
        }
    }
}

/// 分应用代理模式（对应旧 `proxy_mode`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyMode {
    Blacklist,
    Whitelist,
    Core,
}

impl ProxyMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blacklist => "blacklist",
            Self::Whitelist => "whitelist",
            Self::Core => "core",
        }
    }
}

/// WiFi SSID / MAC 过滤名单模式（对应旧 `use_wifi_list_mode`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WifiListMode {
    Blacklist,
    Whitelist,
}

/// 配置语义校验警告（不阻断生效，但需提示用户或写入诊断日志）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigWarning {
    pub code: String,
    pub message: String,
}

/// 配置解析与语义校验错误。
#[derive(Debug, Error)]
pub enum ConfigValidationError {
    #[error("TOML 解析失败：{0}")]
    TomlParse(#[from] toml::de::Error),

    #[error("TOML 序列化失败：{0}")]
    TomlSerialize(#[from] toml::ser::Error),

    #[error("不支持的 core.bin_name `{0}`（仅允许 `clash` 或 `mihomo`）")]
    UnsupportedBinName(String),

    #[error("端口号 `{field}` 非法（不能为 0）")]
    InvalidPort { field: &'static str },

    #[error("监听端口冲突：`{a}` 与 `{b}` 均配置为 {port}")]
    PortConflict {
        a: &'static str,
        b: &'static str,
        port: u16,
    },

    #[error("非法 `core.box_user_group`：`{0}`（必须为 `user:group` 且不含空白或 Shell 元字符）")]
    InvalidUserGroup(String),

    #[error("字段 `{field}` 包含非法值 `{value}`：{reason}")]
    InvalidFieldValue {
        field: &'static str,
        value: String,
        reason: &'static str,
    },
}

/// 当前活动的代理核心引擎类型。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CoreEngine {
    #[default]
    Mihomo,
    Meow,
}

impl CoreEngine {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mihomo => "mihomo",
            Self::Meow => "meow",
        }
    }

    pub fn parse_str(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "mihomo" => Some(Self::Mihomo),
            "meow" => Some(Self::Meow),
            _ => None,
        }
    }
}

/// 核心进程与用户组配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct CoreConfig {
    pub bin_name: String,
    pub box_user_group: String,
    pub tun_device: String,
    pub mihomo_dns_forward: bool,
    /// `mihomo` 进程 `GOGC` 环境变量（`0` 表示不注入，走 Go 默认值）。
    pub mihomo_gogc: u32,
    /// `mihomo` 进程 `GOMEMLIMIT` 上限（单位 MiB，`0` 表示不注入）。
    pub mihomo_memlimit_mib: u32,
    /// 当前活动的代理核心引擎（`mihomo` 或 `meow`）。
    pub engine: CoreEngine,
    /// `meow-rs` 静态核心二进制路径。
    pub meow_bin_path: String,
    /// 异常崩溃或探针失败时的默认回滚引擎。
    pub fallback_engine: CoreEngine,
}

impl Default for CoreConfig {
    fn default() -> Self {
        Self {
            bin_name: "clash".to_string(),
            box_user_group: "root:net_admin".to_string(),
            tun_device: "Meta".to_string(),
            mihomo_dns_forward: true,
            mihomo_gogc: 35,
            mihomo_memlimit_mib: 96,
            engine: CoreEngine::Mihomo,
            meow_bin_path: "/data/adb/helm/bin/meow".to_string(),
            fallback_engine: CoreEngine::Mihomo,
        }
    }
}

/// 核心透明代理与 DNS 监听端口配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PortsConfig {
    pub redir_port: u16,
    pub tproxy_port: u16,
    pub clash_dns_port: u16,
}

impl Default for PortsConfig {
    fn default() -> Self {
        Self {
            redir_port: 7891,
            tproxy_port: 1536,
            clash_dns_port: 1053,
        }
    }
}

/// 路由、Fake-IP、内网绕过与 IPv6 配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RoutingConfig {
    pub fake_ip_range_v4: Ipv4Net,
    pub fake_ip_range6: Ipv6Net,
    pub intranet: Vec<Ipv4Net>,
    pub intranet6: Vec<Ipv6Net>,
    pub ipv6: bool,
    pub ipv6_disable_exclude: Vec<String>,
    pub bypass_ike_natt: bool,
    pub bypass_ike_natt_ports: Vec<u16>,
    pub ignore_out_list: Vec<String>,
}

impl Default for RoutingConfig {
    fn default() -> Self {
        Self {
            fake_ip_range_v4: "198.18.0.0/16".parse().expect("固定 v4 CIDR 有效"),
            fake_ip_range6: "fdfe:dcba:9876::/64".parse().expect("固定 v6 CIDR 有效"),
            intranet: default_intranet_v4(),
            intranet6: default_intranet_v6(),
            ipv6: true,
            ipv6_disable_exclude: Vec::new(),
            bypass_ike_natt: false,
            bypass_ike_natt_ports: vec![500, 4500],
            ignore_out_list: Vec::new(),
        }
    }
}

/// 分流与透明代理模式配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxyConfig {
    pub method: ProxyMethod,
    pub mode: ProxyMode,
    pub user_packages_list: Vec<String>,
    pub gid_list: Vec<String>,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self {
            method: ProxyMethod::Tproxy,
            mode: ProxyMode::Blacklist,
            user_packages_list: Vec::new(),
            gid_list: Vec::new(),
        }
    }
}

/// 热点与网络共享代理配置（Wi-Fi 热点 / USB 共享 / 蓝牙共享三开关独立控制）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HotspotConfig {
    /// Wi-Fi 热点网卡通配列表（默认 `wlan+`/`ap+`/`swlan+`/`softap+`/`p2p+`）。
    pub ap_list: Vec<String>,
    /// USB 网络共享网卡通配列表（默认 `rndis+`/`ncm+`/`usb+`/`eth+`）。
    pub usb_list: Vec<String>,
    /// 蓝牙网络共享网卡通配列表（默认 `bt-pan+`/`bnep+`）。
    pub bt_list: Vec<String>,
    /// 是否开启 Wi-Fi 热点共享代理。
    pub enable_ap_proxy: bool,
    /// 是否开启 USB 网络共享代理。
    pub enable_usb_proxy: bool,
    /// 是否开启蓝牙网络共享代理。
    pub enable_bt_proxy: bool,
    pub ap_bypass_dns: Option<IpAddr>,
    /// `false` = 关闭硬件/BPF offload（对应旧 `tether_offload="0"`，防止共享流量绕过 Netfilter）；
    /// `true` = 保持开启（对应 `tether_offload="1"`）。
    /// 防火墙下发时统一以 `effective_tether_offload()`（即 `!(ap || usb || bt)`）为准。
    pub tether_offload: bool,
}

impl Default for HotspotConfig {
    fn default() -> Self {
        Self {
            ap_list: default_ap_list(),
            usb_list: default_usb_list(),
            bt_list: default_bt_list(),
            enable_ap_proxy: true,
            enable_usb_proxy: true,
            enable_bt_proxy: false,
            ap_bypass_dns: Some(IpAddr::V4(Ipv4Addr::new(223, 5, 5, 5))),
            tether_offload: false,
        }
    }
}

impl HotspotConfig {
    /// 生效的 Wi-Fi 热点网口列表：
    /// 自动剔除已归属 `usb_list` / `bt_list` 的条目并去重，兼容旧 `helmd.toml` 将 `rndis+`/`ncm+`/`eth+` 写在 `ap_list` 的配置。
    pub fn effective_ap_list(&self) -> Vec<String> {
        let mut out = Vec::new();
        for iface in &self.ap_list {
            let belongs_to_other =
                self.usb_list.iter().any(|u| u == iface) || self.bt_list.iter().any(|b| b == iface);
            if !belongs_to_other && !out.iter().any(|x| x == iface) {
                out.push(iface.clone());
            }
        }
        out
    }

    /// 生效的 USB 网络共享网口列表（保序去重）。
    pub fn effective_usb_list(&self) -> Vec<String> {
        dedup_ifaces(&self.usb_list)
    }

    /// 生效的蓝牙网络共享网口列表（保序去重）。
    pub fn effective_bt_list(&self) -> Vec<String> {
        dedup_ifaces(&self.bt_list)
    }

    /// 任一共享代理开关是否处于开启状态。
    pub fn any_share_proxy_enabled(&self) -> bool {
        self.enable_ap_proxy || self.enable_usb_proxy || self.enable_bt_proxy
    }

    /// 联动计算硬件卸载开关：任一共享代理开启时必须关闭硬件卸载（`false`），三者全关才恢复开启（`true`）。
    pub fn effective_tether_offload(&self) -> bool {
        !self.any_share_proxy_enabled()
    }

    /// 所有已开启共享代理的网卡通配并集（保序去重）。
    pub fn proxied_share_ifaces(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.enable_ap_proxy {
            extend_unique(&mut out, self.effective_ap_list());
        }
        if self.enable_usb_proxy {
            extend_unique(&mut out, self.effective_usb_list());
        }
        if self.enable_bt_proxy {
            extend_unique(&mut out, self.effective_bt_list());
        }
        out
    }

    /// 所有未开启共享代理（需直连旁路 DNS）的网卡通配并集（保序去重）。
    pub fn bypassed_share_ifaces(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !self.enable_ap_proxy {
            extend_unique(&mut out, self.effective_ap_list());
        }
        if !self.enable_usb_proxy {
            extend_unique(&mut out, self.effective_usb_list());
        }
        if !self.enable_bt_proxy {
            extend_unique(&mut out, self.effective_bt_list());
        }
        out
    }

    /// 全部三类共享网卡通配并集（用于 IPv6 禁用/恢复保护与清理）。
    pub fn all_share_ifaces(&self) -> Vec<String> {
        let mut out = Vec::new();
        extend_unique(&mut out, self.effective_ap_list());
        extend_unique(&mut out, self.effective_usb_list());
        extend_unique(&mut out, self.effective_bt_list());
        out
    }
}

fn dedup_ifaces(items: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for item in items {
        if !out.iter().any(|x| x == item) {
            out.push(item.clone());
        }
    }
    out
}

fn extend_unique(dst: &mut Vec<String>, src: Vec<String>) {
    for item in src {
        if !dst.iter().any(|x| x == &item) {
            dst.push(item);
        }
    }
}

/// WiFi / 蜂窝自动旁路策略配置（替代旧 `ctr.inotify`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NetworkControlConfig {
    pub enable: bool,
    pub bypass_via_iptables: bool,
    pub enable_cellular_proxy: bool,
    pub enable_wifi_proxy: bool,
    pub enable_ssid_filter: bool,
    pub enable_mac_filter: bool,
    pub wifi_list_mode: WifiListMode,
    pub blacklist_wifi_macs: Vec<String>,
    pub whitelist_wifi_macs: Vec<String>,
    pub blacklist_wifi_ssids: Vec<String>,
    pub whitelist_wifi_ssids: Vec<String>,
    pub netfilt_logs: bool,
}

impl Default for NetworkControlConfig {
    fn default() -> Self {
        Self {
            enable: false,
            bypass_via_iptables: true,
            enable_cellular_proxy: true,
            enable_wifi_proxy: true,
            enable_ssid_filter: true,
            enable_mac_filter: false,
            wifi_list_mode: WifiListMode::Blacklist,
            blacklist_wifi_macs: Vec::new(),
            whitelist_wifi_macs: Vec::new(),
            blacklist_wifi_ssids: Vec::new(),
            whitelist_wifi_ssids: Vec::new(),
            netfilt_logs: false,
        }
    }
}

/// 运行目录与核心文件路径。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct PathsConfig {
    pub box_path: String,
    pub bin_path: String,
    pub run_path: String,
    pub pid_file: String,
}

impl Default for PathsConfig {
    fn default() -> Self {
        Self {
            box_path: "/data/adb/helm".to_string(),
            bin_path: "/data/adb/helm/bin/clash".to_string(),
            run_path: "/data/adb/helm/run".to_string(),
            pid_file: "/data/adb/helm/run/clash.pid".to_string(),
        }
    }
}

/// 本地 IPC 与内核控制面安全收敛配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpcConfig {
    pub socket_path: String,
    pub core_controller_unix: String,
    pub allowed_apk_packages: Vec<String>,
    pub allowed_apk_cert_sha256: Vec<String>,
}

impl Default for IpcConfig {
    fn default() -> Self {
        Self {
            socket_path: "/dev/.helm/helmd.sock".to_string(),
            core_controller_unix: "/dev/.helm/core.sock".to_string(),
            allowed_apk_packages: Vec::new(),
            allowed_apk_cert_sha256: Vec::new(),
        }
    }
}

/// 定长日志轮转配置（默认单文件 2 MiB × 3 份）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct LoggingConfig {
    pub max_file_bytes: u64,
    pub max_files: usize,
}

impl Default for LoggingConfig {
    fn default() -> Self {
        Self {
            max_file_bytes: 2 * 1024 * 1024,
            max_files: 3,
        }
    }
}

/// `helmd` 顶层强类型配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HelmdConfig {
    pub schema_version: u32,
    pub core: CoreConfig,
    pub ports: PortsConfig,
    pub routing: RoutingConfig,
    pub proxy: ProxyConfig,
    pub hotspot: HotspotConfig,
    pub network_control: NetworkControlConfig,
    pub paths: PathsConfig,
    pub ipc: IpcConfig,
    pub logging: LoggingConfig,
}

impl Default for HelmdConfig {
    fn default() -> Self {
        Self {
            schema_version: CONFIG_SCHEMA_VERSION,
            core: CoreConfig::default(),
            ports: PortsConfig::default(),
            routing: RoutingConfig::default(),
            proxy: ProxyConfig::default(),
            hotspot: HotspotConfig::default(),
            network_control: NetworkControlConfig::default(),
            paths: PathsConfig::default(),
            ipc: IpcConfig::default(),
            logging: LoggingConfig::default(),
        }
    }
}

impl HelmdConfig {
    /// 从 TOML 字符串反序列化并进行语义校验。
    pub fn from_toml_str(input: &str) -> Result<(Self, Vec<ConfigWarning>), ConfigValidationError> {
        let cfg: Self = toml::from_str(input)?;
        let warnings = cfg.validate()?;
        Ok((cfg, warnings))
    }

    /// 序列化为格式友好的 TOML 文本。
    pub fn to_toml_string(&self) -> Result<String, ConfigValidationError> {
        Ok(toml::to_string_pretty(self)?)
    }

    /// 校验全部配置项的合法性与潜在冲突，返回非阻断警告列表。
    pub fn validate(&self) -> Result<Vec<ConfigWarning>, ConfigValidationError> {
        let mut warnings = Vec::new();

        if self.core.bin_name != "clash" && self.core.bin_name != "mihomo" {
            return Err(ConfigValidationError::UnsupportedBinName(
                self.core.bin_name.clone(),
            ));
        }

        validate_user_group(&self.core.box_user_group)?;
        validate_safe_token("core.tun_device", &self.core.tun_device, false)?;

        if self.core.mihomo_gogc != 0 && !(10..=1000).contains(&self.core.mihomo_gogc) {
            return Err(ConfigValidationError::InvalidFieldValue {
                field: "core.mihomo_gogc",
                value: self.core.mihomo_gogc.to_string(),
                reason: "必须为 0（不注入）或在 10..=1000 之间",
            });
        }
        if self.core.mihomo_memlimit_mib != 0
            && !(32..=4096).contains(&self.core.mihomo_memlimit_mib)
        {
            return Err(ConfigValidationError::InvalidFieldValue {
                field: "core.mihomo_memlimit_mib",
                value: self.core.mihomo_memlimit_mib.to_string(),
                reason: "必须为 0（不注入）或在 32..=4096 MiB 之间",
            });
        }

        for (field, port) in [
            ("ports.redir_port", self.ports.redir_port),
            ("ports.tproxy_port", self.ports.tproxy_port),
            ("ports.clash_dns_port", self.ports.clash_dns_port),
        ] {
            if port == 0 {
                return Err(ConfigValidationError::InvalidPort { field });
            }
        }
        if self.ports.redir_port == self.ports.tproxy_port {
            return Err(ConfigValidationError::PortConflict {
                a: "ports.redir_port",
                b: "ports.tproxy_port",
                port: self.ports.redir_port,
            });
        }
        if self.ports.redir_port == self.ports.clash_dns_port {
            return Err(ConfigValidationError::PortConflict {
                a: "ports.redir_port",
                b: "ports.clash_dns_port",
                port: self.ports.redir_port,
            });
        }
        if self.ports.tproxy_port == self.ports.clash_dns_port {
            return Err(ConfigValidationError::PortConflict {
                a: "ports.tproxy_port",
                b: "ports.clash_dns_port",
                port: self.ports.tproxy_port,
            });
        }

        for iface in &self.hotspot.ap_list {
            validate_safe_token("hotspot.ap_list", iface, true)?;
        }
        for iface in &self.hotspot.usb_list {
            validate_safe_token("hotspot.usb_list", iface, true)?;
        }
        for iface in &self.hotspot.bt_list {
            validate_safe_token("hotspot.bt_list", iface, true)?;
        }
        for iface in &self.routing.ignore_out_list {
            validate_safe_token("routing.ignore_out_list", iface, true)?;
        }
        for iface in &self.routing.ipv6_disable_exclude {
            validate_safe_token("routing.ipv6_disable_exclude", iface, true)?;
        }

        for port in &self.routing.bypass_ike_natt_ports {
            if *port == 0 {
                return Err(ConfigValidationError::InvalidPort {
                    field: "routing.bypass_ike_natt_ports",
                });
            }
        }

        for entry in &self.proxy.user_packages_list {
            validate_user_package_entry(entry)?;
        }
        for gid in &self.proxy.gid_list {
            validate_safe_token("proxy.gid_list", gid, false)?;
        }

        validate_abs_path("core.meow_bin_path", &self.core.meow_bin_path)?;
        validate_abs_path("paths.box_path", &self.paths.box_path)?;
        validate_abs_path("paths.bin_path", &self.paths.bin_path)?;
        validate_abs_path("paths.run_path", &self.paths.run_path)?;
        validate_abs_path("paths.pid_file", &self.paths.pid_file)?;
        validate_abs_path("ipc.socket_path", &self.ipc.socket_path)?;
        validate_abs_path("ipc.core_controller_unix", &self.ipc.core_controller_unix)?;

        if self.logging.max_file_bytes < 64 * 1024 {
            return Err(ConfigValidationError::InvalidFieldValue {
                field: "logging.max_file_bytes",
                value: self.logging.max_file_bytes.to_string(),
                reason: "单日志文件上限不能小于 64 KiB",
            });
        }
        if self.logging.max_files == 0 || self.logging.max_files > 20 {
            return Err(ConfigValidationError::InvalidFieldValue {
                field: "logging.max_files",
                value: self.logging.max_files.to_string(),
                reason: "日志轮转份数必须在 1..=20 之间",
            });
        }

        for pkg in &self.ipc.allowed_apk_packages {
            if pkg.is_empty()
                || !pkg
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_'))
            {
                return Err(ConfigValidationError::InvalidFieldValue {
                    field: "ipc.allowed_apk_packages",
                    value: pkg.clone(),
                    reason: "APK 包名仅允许字母、数字、点与下划线",
                });
            }
        }
        for fp in &self.ipc.allowed_apk_cert_sha256 {
            let cleaned: String = fp
                .chars()
                .filter(|c| !c.is_ascii_whitespace() && *c != ':' && *c != '-')
                .collect();
            if cleaned.len() != 64 || !cleaned.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(ConfigValidationError::InvalidFieldValue {
                    field: "ipc.allowed_apk_cert_sha256",
                    value: fp.clone(),
                    reason: "APK 证书指纹必须为 64 位十六进制 SHA-256",
                });
            }
        }

        // 业务冲突提醒（非阻断）
        if self.hotspot.tether_offload != self.hotspot.effective_tether_offload() {
            warnings.push(ConfigWarning {
                code: "W_TETHER_OFFLOAD_DERIVED".to_string(),
                message: format!(
                    "`hotspot.tether_offload = {}` 将被共享代理开关自动覆盖，运行时实际生效值为 `{}`",
                    self.hotspot.tether_offload,
                    self.hotspot.effective_tether_offload()
                ),
            });
        }

        let uses_tun =
            self.proxy.mode == ProxyMode::Core || self.proxy.method == ProxyMethod::Mixed;
        if uses_tun && self.network_control.enable && self.network_control.bypass_via_iptables {
            warnings.push(ConfigWarning {
                code: "W_TUN_BYPASS_CONFLICT".to_string(),
                message: "TUN/MIXED 模式下 `bypass_via_iptables = true` 会与 TUN 接管冲突，建议改为 `false`".to_string(),
            });
        }

        if self.network_control.enable
            && self.network_control.enable_ssid_filter
            && self.network_control.enable_mac_filter
        {
            warnings.push(ConfigWarning {
                code: "W_WIFI_FILTER_PRECEDENCE".to_string(),
                message: "同时启用 SSID 与 MAC 过滤时，将优先按 SSID 规则判定".to_string(),
            });
        }

        if !self.hotspot.bypassed_share_ifaces().is_empty() && self.hotspot.ap_bypass_dns.is_none()
        {
            warnings.push(ConfigWarning {
                code: "W_AP_BYPASS_NO_DNS".to_string(),
                message: "存在共享直连网口但未配置 `ap_bypass_dns`，客户端需自行配置可用 DNS"
                    .to_string(),
            });
        }

        Ok(warnings)
    }
}

/// 默认 IPv4 内网与保留网段清单（对齐 `box.config`）。
pub fn default_intranet_v4() -> Vec<Ipv4Net> {
    [
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.0.0.0/10",
        "100.128.0.0/9",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "192.168.0.0/16",
        "172.16.0.0/12",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "255.255.255.255/32",
    ]
    .into_iter()
    .map(|s| s.parse().expect("固定 IPv4 内网 CIDR 有效"))
    .collect()
}

/// 默认 IPv6 内网与保留网段清单（对齐 `box.config`）。
pub fn default_intranet_v6() -> Vec<Ipv6Net> {
    [
        "::/128",
        "::1/128",
        "::ffff:0:0/96",
        "100::/64",
        "64:ff9b::/96",
        "2001::/32",
        "2002::/16",
        "2001:db8::/32",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
    ]
    .into_iter()
    .map(|s| s.parse().expect("固定 IPv6 内网 CIDR 有效"))
    .collect()
}

/// 默认 Wi-Fi 热点网卡通配清单（含 `swlan+` 与 `softap+`）。
pub fn default_ap_list() -> Vec<String> {
    ["wlan+", "ap+", "swlan+", "softap+", "p2p+"]
        .into_iter()
        .map(str::to_string)
        .collect()
}

/// 默认 USB 网络共享网卡通配清单（RNDIS / NCM / USB / 以太网）。
pub fn default_usb_list() -> Vec<String> {
    ["rndis+", "ncm+", "usb+", "eth+"]
        .into_iter()
        .map(str::to_string)
        .collect()
}

/// 默认蓝牙网络共享网卡通配清单（BT-PAN / BNEP）。
pub fn default_bt_list() -> Vec<String> {
    ["bt-pan+", "bnep+"]
        .into_iter()
        .map(str::to_string)
        .collect()
}

fn validate_user_group(raw: &str) -> Result<(), ConfigValidationError> {
    let Some((user, group)) = raw.split_once(':') else {
        return Err(ConfigValidationError::InvalidUserGroup(raw.to_string()));
    };
    if user.is_empty() || group.is_empty() || group.contains(':') {
        return Err(ConfigValidationError::InvalidUserGroup(raw.to_string()));
    }
    let valid_part = |s: &str| {
        s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    };
    if !valid_part(user) || !valid_part(group) {
        return Err(ConfigValidationError::InvalidUserGroup(raw.to_string()));
    }
    Ok(())
}

fn validate_safe_token(
    field: &'static str,
    value: &str,
    allow_wildcard: bool,
) -> Result<(), ConfigValidationError> {
    if value.is_empty() {
        return Err(ConfigValidationError::InvalidFieldValue {
            field,
            value: value.to_string(),
            reason: "不能为空",
        });
    }
    let ok = value.bytes().all(|b| {
        b.is_ascii_alphanumeric()
            || matches!(b, b'_' | b'-' | b'.')
            || (allow_wildcard && matches!(b, b'+' | b'*' | b'?'))
    });
    if !ok {
        return Err(ConfigValidationError::InvalidFieldValue {
            field,
            value: value.to_string(),
            reason: "包含非法空白或特殊元字符",
        });
    }
    Ok(())
}

fn validate_user_package_entry(entry: &str) -> Result<(), ConfigValidationError> {
    let Some((uid_str, pkg)) = entry.split_once(':') else {
        return Err(ConfigValidationError::InvalidFieldValue {
            field: "proxy.user_packages_list",
            value: entry.to_string(),
            reason: "格式必须为 `<user_id>:<package_name>`（如 `0:com.tencent.mm`）",
        });
    };
    if uid_str.is_empty() || !uid_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ConfigValidationError::InvalidFieldValue {
            field: "proxy.user_packages_list",
            value: entry.to_string(),
            reason: "用户空间 ID 必须为非负整数",
        });
    }
    if pkg.is_empty()
        || !pkg
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ConfigValidationError::InvalidFieldValue {
            field: "proxy.user_packages_list",
            value: entry.to_string(),
            reason: "包名包含非法字符",
        });
    }
    Ok(())
}

fn validate_abs_path(field: &'static str, path: &str) -> Result<(), ConfigValidationError> {
    if !path.starts_with('/')
        || path.contains('\0')
        || path.contains('\n')
        || path.contains('\r')
        || std::path::Path::new(path)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return Err(ConfigValidationError::InvalidFieldValue {
            field,
            value: path.to_string(),
            reason: "必须为不含换行符、空字节与 `..` 路径段的绝对路径",
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_roundtrips_and_validates_cleanly() {
        let cfg = HelmdConfig::default();
        let toml_text = cfg.to_toml_string().expect("默认配置序列化应成功");
        let (parsed, warnings) =
            HelmdConfig::from_toml_str(&toml_text).expect("默认配置解析与校验应成功");
        assert_eq!(parsed, cfg);
        assert!(warnings.is_empty());
    }

    #[test]
    fn rejects_invalid_bin_name_port_conflict_and_injection() {
        let mut bad_bin = HelmdConfig::default();
        bad_bin.core.bin_name = "evil".to_string();
        assert!(matches!(
            bad_bin.validate(),
            Err(ConfigValidationError::UnsupportedBinName(_))
        ));

        let mut bad_port = HelmdConfig::default();
        bad_port.ports.tproxy_port = bad_port.ports.redir_port;
        assert!(matches!(
            bad_port.validate(),
            Err(ConfigValidationError::PortConflict { .. })
        ));

        let mut bad_ug = HelmdConfig::default();
        bad_ug.core.box_user_group = "root:net_admin;id".to_string();
        assert!(matches!(
            bad_ug.validate(),
            Err(ConfigValidationError::InvalidUserGroup(_))
        ));
    }

    #[test]
    fn emits_warning_for_tun_and_bypass_conflict() {
        let mut cfg = HelmdConfig::default();
        cfg.proxy.mode = ProxyMode::Core;
        cfg.network_control.enable = true;
        cfg.network_control.bypass_via_iptables = true;

        let warnings = cfg.validate().expect("仅冲突提示不应阻断");
        assert!(warnings.iter().any(|w| w.code == "W_TUN_BYPASS_CONFLICT"));
    }

    #[test]
    fn mihomo_memory_tuning_defaults_compat_and_validation() {
        let cfg = HelmdConfig::default();
        assert_eq!(cfg.core.mihomo_gogc, 35);
        assert_eq!(cfg.core.mihomo_memlimit_mib, 96);

        // 旧版 helmd.toml 不含新字段时应自动回填默认值
        let legacy_toml = r#"
[core]
bin_name = "clash"
box_user_group = "root:net_admin"
tun_device = "Meta"
mihomo_dns_forward = true
"#;
        let (parsed, warnings) =
            HelmdConfig::from_toml_str(legacy_toml).expect("旧版配置应兼容解析");
        assert!(warnings.is_empty());
        assert_eq!(parsed.core.mihomo_gogc, 35);
        assert_eq!(parsed.core.mihomo_memlimit_mib, 96);

        // 0 表示不注入，应通过校验
        let mut disabled = HelmdConfig::default();
        disabled.core.mihomo_gogc = 0;
        disabled.core.mihomo_memlimit_mib = 0;
        disabled.validate().expect("0 应允许表示不注入");

        // 合法区间内应通过校验
        let mut valid = HelmdConfig::default();
        valid.core.mihomo_gogc = 100;
        valid.core.mihomo_memlimit_mib = 128;
        valid.validate().expect("合法区间应通过校验");

        // 过小的 GOGC 应被拒绝
        let mut low_gogc = HelmdConfig::default();
        low_gogc.core.mihomo_gogc = 5;
        assert!(matches!(
            low_gogc.validate(),
            Err(ConfigValidationError::InvalidFieldValue {
                field: "core.mihomo_gogc",
                ..
            })
        ));

        // 过小的 GOMEMLIMIT 应被拒绝
        let mut low_mem = HelmdConfig::default();
        low_mem.core.mihomo_memlimit_mib = 16;
        assert!(matches!(
            low_mem.validate(),
            Err(ConfigValidationError::InvalidFieldValue {
                field: "core.mihomo_memlimit_mib",
                ..
            })
        ));
    }

    #[test]
    fn core_engine_defaults_roundtrip_and_path_validation() {
        assert_eq!(CoreEngine::Mihomo.as_str(), "mihomo");
        assert_eq!(CoreEngine::Meow.as_str(), "meow");
        assert_eq!(CoreEngine::parse_str("Meow"), Some(CoreEngine::Meow));
        assert_eq!(CoreEngine::parse_str("mihomo"), Some(CoreEngine::Mihomo));
        assert_eq!(CoreEngine::parse_str("unknown"), None);

        let mut cfg = HelmdConfig::default();
        assert_eq!(cfg.core.engine, CoreEngine::Mihomo);
        assert_eq!(cfg.core.fallback_engine, CoreEngine::Mihomo);
        assert_eq!(cfg.core.meow_bin_path, "/data/adb/helm/bin/meow");

        cfg.core.engine = CoreEngine::Meow;
        let toml_text = cfg.to_toml_string().expect("序列化应成功");
        let (parsed, _) = HelmdConfig::from_toml_str(&toml_text).expect("解析应成功");
        assert_eq!(parsed.core.engine, CoreEngine::Meow);
        assert_eq!(parsed.core.bin_name, "clash");

        let mut bad_path = HelmdConfig::default();
        bad_path.core.meow_bin_path = "relative/meow".to_string();
        assert!(matches!(
            bad_path.validate(),
            Err(ConfigValidationError::InvalidFieldValue {
                field: "core.meow_bin_path",
                ..
            })
        ));

        let mut traversal = HelmdConfig::default();
        traversal.core.meow_bin_path = "/data/adb/../bin/meow".to_string();
        assert!(matches!(
            traversal.validate(),
            Err(ConfigValidationError::InvalidFieldValue {
                field: "core.meow_bin_path",
                ..
            })
        ));
    }

    #[test]
    fn hotspot_three_share_switches_compat_and_tether_offload_linkage() {
        // 默认配置：Wi-Fi 热点开、USB 共享开、蓝牙共享关
        let cfg = HelmdConfig::default();
        assert_eq!(
            cfg.hotspot.ap_list,
            vec!["wlan+", "ap+", "swlan+", "softap+", "p2p+"]
        );
        assert_eq!(cfg.hotspot.usb_list, vec!["rndis+", "ncm+", "usb+", "eth+"]);
        assert_eq!(cfg.hotspot.bt_list, vec!["bt-pan+", "bnep+"]);
        assert!(cfg.hotspot.enable_ap_proxy);
        assert!(cfg.hotspot.enable_usb_proxy);
        assert!(!cfg.hotspot.enable_bt_proxy);
        assert!(!cfg.hotspot.effective_tether_offload());

        // 兼容旧 helmd.toml（仅含旧 ap_list 且无 usb_list/bt_list/enable_usb_proxy/enable_bt_proxy）
        let legacy_toml = r#"
[hotspot]
ap_list = ["wlan+", "ap+", "rndis+", "ncm+", "eth+", "p2p+", "swlan+", "softap+"]
enable_ap_proxy = true
tether_offload = false
ap_bypass_dns = "223.5.5.5"
"#;
        let (mut parsed, warnings) =
            HelmdConfig::from_toml_str(legacy_toml).expect("旧版 hotspot 配置应兼容解析");
        assert!(warnings.is_empty());
        assert!(parsed.hotspot.enable_ap_proxy);
        assert!(parsed.hotspot.enable_usb_proxy);
        assert!(!parsed.hotspot.enable_bt_proxy);
        // effective_ap_list 自动剔除已归入 usb_list 的 rndis+/ncm+/eth+
        assert_eq!(
            parsed.hotspot.effective_ap_list(),
            vec!["wlan+", "ap+", "p2p+", "swlan+", "softap+"]
        );

        // 关闭 USB 开关时，即使旧 ap_list 仍含 rndis+，USB 接口也不会被归入代理列表
        parsed.hotspot.enable_usb_proxy = false;
        let proxied = parsed.hotspot.proxied_share_ifaces();
        assert!(proxied.contains(&"wlan+".to_string()));
        assert!(!proxied.contains(&"rndis+".to_string()));
        assert!(!proxied.contains(&"usb+".to_string()));
        let bypassed = parsed.hotspot.bypassed_share_ifaces();
        assert!(bypassed.contains(&"rndis+".to_string()));
        assert!(bypassed.contains(&"usb+".to_string()));
        assert!(bypassed.contains(&"bt-pan+".to_string()));
        assert!(!parsed.hotspot.effective_tether_offload());

        // 枚举全部 8 种开关组合，验证 effective_tether_offload == !(ap || usb || bt)
        for ap in [false, true] {
            for usb in [false, true] {
                for bt in [false, true] {
                    parsed.hotspot.enable_ap_proxy = ap;
                    parsed.hotspot.enable_usb_proxy = usb;
                    parsed.hotspot.enable_bt_proxy = bt;
                    assert_eq!(
                        parsed.hotspot.effective_tether_offload(),
                        !(ap || usb || bt),
                        "ap={ap}, usb={usb}, bt={bt} 联动计算错误"
                    );
                }
            }
        }

        // 非法 usb_list / bt_list token 应被拒绝
        let mut bad_usb = HelmdConfig::default();
        bad_usb.hotspot.usb_list = vec!["rndis+;id".to_string()];
        assert!(matches!(
            bad_usb.validate(),
            Err(ConfigValidationError::InvalidFieldValue {
                field: "hotspot.usb_list",
                ..
            })
        ));
        let mut bad_bt = HelmdConfig::default();
        bad_bt.hotspot.bt_list = vec!["bt pan".to_string()];
        assert!(matches!(
            bad_bt.validate(),
            Err(ConfigValidationError::InvalidFieldValue {
                field: "hotspot.bt_list",
                ..
            })
        ));
    }
}
