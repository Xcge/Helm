//! `clash/config.yaml` 订阅区块无损提取/回填与只读安全基线审计。
//!
//! 遵循「绝不重序列化整份 YAML」原则，完整保留用户的注释、YAML 锚点与缩进格式。

use thiserror::Error;

use crate::model::HelmdConfig;

/// 订阅区块开始锚点（对齐 `customize.sh:85` 与 `config.yaml:47`）。
pub const SUB_BLOCK_START_MARKER: &str = "# 订阅地址相关";
/// 订阅区块结束锚点前缀与后缀标记（对齐 `customize.sh:85` 与 `config.yaml:82`）。
pub const SUB_BLOCK_END_PREFIX: &str = "profile:";
pub const SUB_BLOCK_END_ARROW: &str = "↑";

/// 订阅块提取/回填错误。
#[derive(Debug, Error)]
pub enum ClashSubError {
    #[error("目标配置中未找到完整的订阅块锚点（`# 订阅地址相关` .. `profile:.*↑`）")]
    AnchorNotFound,

    #[error("备份订阅块为空或缺少起止锚点")]
    InvalidBackupBlock,
}

/// 从 `config.yaml` 中提取的核心端口只读快照（用于与 `helmd.toml` 对齐校验）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClashPortSnapshot {
    pub redir_port: Option<u16>,
    pub tproxy_port: Option<u16>,
    pub dns_listen_port: Option<u16>,
}

/// `config.yaml` 一期安全基线只读审计报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClashAuditReport {
    /// 是否仍存在需一期移除的 `external-ui` / `external-ui-url` 行。
    pub has_external_ui: bool,
    /// 当前检测到的 `external-controller` 原始值。
    pub external_controller: Option<String>,
    /// 是否存在 `0.0.0.0:<port>` / `[::]:<port>` 全网卡监听风险。
    pub insecure_controller_listen: bool,
    /// `secret` 是否为空或未配置。
    pub empty_secret: bool,
    /// 提取的端口快照。
    pub ports: ClashPortSnapshot,
    /// 人可读的风险与建议列表。
    pub findings: Vec<String>,
}

impl ClashAuditReport {
    /// 检查 `config.yaml` 中的端口是否与 `helmd.toml` 一致，返回不一致提示列表。
    pub fn check_port_consistency(&self, cfg: &HelmdConfig) -> Vec<String> {
        let mut mismatches = Vec::new();
        if let Some(p) = self.ports.redir_port {
            if p != cfg.ports.redir_port {
                mismatches.push(format!(
                    "redir-port 不一致：config.yaml={}，helmd.toml={}",
                    p, cfg.ports.redir_port
                ));
            }
        }
        if let Some(p) = self.ports.tproxy_port {
            if p != cfg.ports.tproxy_port {
                mismatches.push(format!(
                    "tproxy-port 不一致：config.yaml={}，helmd.toml={}",
                    p, cfg.ports.tproxy_port
                ));
            }
        }
        if let Some(p) = self.ports.dns_listen_port {
            if p != cfg.ports.clash_dns_port {
                mismatches.push(format!(
                    "dns.listen 端口不一致：config.yaml={}，helmd.toml={}",
                    p, cfg.ports.clash_dns_port
                ));
            }
        }
        mismatches
    }
}

/// 无损提取 `config.yaml` 中从 `# 订阅地址相关` 到 `profile:.*↑` 的完整区块（包含起止行）。
pub fn extract_subscription_block(yaml: &str) -> Option<String> {
    let (start_idx, end_idx) = find_subscription_line_range(yaml)?;
    let lines: Vec<&str> = yaml.lines().collect();
    let mut block = lines[start_idx..=end_idx].join("\n");
    block.push('\n');
    Some(block)
}

/// 将先前提取的订阅区块无损回填至新的 `config.yaml`，其余行（含注释和缩进）字节级保留。
pub fn restore_subscription_block(
    target_yaml: &str,
    backup_block: &str,
) -> Result<String, ClashSubError> {
    let trimmed_backup = backup_block.trim_end_matches(['\r', '\n']);
    if trimmed_backup.is_empty()
        || !trimmed_backup.contains(SUB_BLOCK_START_MARKER)
        || find_subscription_line_range(trimmed_backup).is_none()
    {
        return Err(ClashSubError::InvalidBackupBlock);
    }

    let (start_idx, end_idx) =
        find_subscription_line_range(target_yaml).ok_or(ClashSubError::AnchorNotFound)?;

    let eol = if target_yaml.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };
    let ends_with_newline = target_yaml.ends_with('\n');
    let lines: Vec<&str> = target_yaml.lines().collect();

    let mut out_lines: Vec<&str> = Vec::with_capacity(lines.len());
    out_lines.extend_from_slice(&lines[..start_idx]);
    for b_line in trimmed_backup.lines() {
        out_lines.push(b_line);
    }
    if end_idx + 1 < lines.len() {
        out_lines.extend_from_slice(&lines[end_idx + 1..]);
    }

    let mut rendered = out_lines.join(eol);
    if ends_with_newline {
        rendered.push_str(eol);
    }
    Ok(rendered)
}

/// 对 `config.yaml` 执行只读安全基线与端口一致性扫描。
pub fn audit_clash_config(yaml: &str) -> ClashAuditReport {
    let mut has_external_ui = false;
    let mut external_controller: Option<String> = None;
    let mut secret_value: Option<String> = None;
    let mut ports = ClashPortSnapshot::default();
    let mut in_dns_section = false;

    for raw_line in yaml.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let is_top_level = !raw_line.starts_with(' ') && !raw_line.starts_with('\t');
        if is_top_level {
            in_dns_section = trimmed == "dns:" || trimmed.starts_with("dns: #");
            if let Some((k, v)) = split_yaml_kv(trimmed) {
                match k {
                    "external-ui" | "external-ui-url" => {
                        has_external_ui = true;
                    }
                    "external-controller" => {
                        external_controller = Some(v);
                    }
                    "secret" => {
                        secret_value = Some(v);
                    }
                    "redir-port" => {
                        ports.redir_port = v.parse::<u16>().ok();
                    }
                    "tproxy-port" => {
                        ports.tproxy_port = v.parse::<u16>().ok();
                    }
                    _ => {}
                }
            }
        } else if in_dns_section {
            if let Some(("listen", v)) = split_yaml_kv(trimmed) {
                if let Some(port_str) = v.rsplit(':').next() {
                    ports.dns_listen_port = port_str.parse::<u16>().ok();
                }
            }
        }
    }

    let insecure_controller_listen = external_controller
        .as_deref()
        .is_some_and(|addr| !is_loopback_controller_listen(addr));

    let empty_secret = secret_value
        .as_deref()
        .map(str::trim)
        .unwrap_or("")
        .is_empty();

    let mut findings = Vec::new();
    if has_external_ui {
        findings.push(
            "检测到 `external-ui` / `external-ui-url`，一期重构应移除 WebUI 配置".to_string(),
        );
    }
    if insecure_controller_listen {
        findings.push(format!(
            "检测到非回环监听 `external-controller: {}`，应收敛为私有 UDS 或回环地址",
            external_controller.as_deref().unwrap_or("")
        ));
    }
    if external_controller.is_some() && empty_secret {
        findings.push(
            "检测到开启了 `external-controller` 但 `secret` 为空，本机任意应用可无鉴权访问控制面，建议注释 `external-controller` 或配置高强度 `secret`"
                .to_string(),
        );
    }

    ClashAuditReport {
        has_external_ui,
        external_controller,
        insecure_controller_listen,
        empty_secret,
        ports,
        findings,
    }
}

fn find_subscription_line_range(yaml: &str) -> Option<(usize, usize)> {
    let mut start_idx: Option<usize> = None;
    for (idx, line) in yaml.lines().enumerate() {
        if start_idx.is_none() {
            if line.contains(SUB_BLOCK_START_MARKER) {
                start_idx = Some(idx);
            }
        } else if is_sub_end_line(line) {
            return Some((start_idx?, idx));
        }
    }
    None
}

fn is_sub_end_line(line: &str) -> bool {
    let trimmed = line.trim_start();
    trimmed.starts_with(SUB_BLOCK_END_PREFIX) && line.contains(SUB_BLOCK_END_ARROW)
}

fn split_yaml_kv(trimmed_line: &str) -> Option<(&str, String)> {
    let (k, raw_v) = trimmed_line.split_once(':')?;
    let key = k.trim();
    if key.is_empty() {
        return None;
    }
    let cleaned = strip_inline_yaml_comment(raw_v).trim();
    let unquoted = cleaned
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| {
            cleaned
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
        })
        .unwrap_or(cleaned);
    Some((key, unquoted.to_string()))
}

fn strip_inline_yaml_comment(raw: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    let bytes = raw.as_bytes();
    for (i, &b) in bytes.iter().enumerate() {
        match b {
            b'\'' if !in_double => in_single = !in_single,
            b'"' if !in_single => in_double = !in_double,
            b'#' if !in_single && !in_double && (i == 0 || bytes[i - 1].is_ascii_whitespace()) => {
                return &raw[..i];
            }
            _ => {}
        }
    }
    raw
}

/// 判断 `external-controller` 监听地址是否严格收敛在本机回环或 Unix Socket。
fn is_loopback_controller_listen(addr: &str) -> bool {
    let trimmed = addr.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("unix://") || lower.starts_with('/') {
        return true;
    }
    if let Ok(sock) = trimmed.parse::<std::net::SocketAddr>() {
        return sock.ip().is_loopback();
    }
    if let Some((host, port)) = trimmed.rsplit_once(':') {
        if port.parse::<u16>().is_ok() {
            let h = host.trim().trim_start_matches('[').trim_end_matches(']');
            return h.eq_ignore_ascii_case("localhost") || h == "127.0.0.1" || h == "::1";
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn extracts_restores_and_audits_real_repo_config_yaml() {
        let yaml_path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../helm/clash/config.yaml");
        let original = std::fs::read_to_string(&yaml_path).expect("应能读取仓库 config.yaml");

        // 1. 审计整改后的仓库 config.yaml：必须已移除 external-ui 且不再暴露 0.0.0.0:9090
        let report = audit_clash_config(&original);
        assert!(!report.has_external_ui, "一期重构后不应残留 external-ui*");
        assert!(
            !report.insecure_controller_listen,
            "一期重构后不应暴露 0.0.0.0:9090"
        );
        assert_eq!(report.ports.redir_port, Some(7891));
        assert_eq!(report.ports.tproxy_port, Some(1536));
        assert_eq!(report.ports.dns_listen_port, Some(1053));
        assert!(report
            .check_port_consistency(&HelmdConfig::default())
            .is_empty());

        // 2. 订阅块提取与修改后回填，验证其余内容字节级不变
        let extracted = extract_subscription_block(&original).expect("应能提取订阅块");
        let customized = extracted.replace(
            "此处引入您的Clash订阅链接地址",
            "https://example.invalid/sub.yaml",
        );
        let restored = restore_subscription_block(&original, &customized).expect("回填应成功");

        assert!(restored.contains("https://example.invalid/sub.yaml"));
        assert!(!restored.contains("此处引入您的Clash订阅链接地址"));
        // 区块前后注释与配置应完整保留
        assert!(restored.contains("# 健康检查"));
        assert!(restored.contains("# 嗅探模块"));
        assert!(restored.contains("store-selected: true"));
    }

    #[test]
    fn parses_dual_stack_ipv6_dns_listen_port() {
        let yaml = "\
redir-port: 7891
tproxy-port: 1536
dns:
  enable: true
  listen: \"[::]:1053\"
";
        let report = audit_clash_config(yaml);
        assert_eq!(report.ports.dns_listen_port, Some(1053));
        assert!(report
            .check_port_consistency(&HelmdConfig::default())
            .is_empty());
    }

    #[test]
    fn detects_legacy_external_ui_and_wildcard_controller_exposure() {
        let legacy_yaml = "\
external-controller: 0.0.0.0:9090
external-ui-url: \"https://github.com/Zephyruso/zashboard/releases/latest/download/dist.zip\"
external-ui: \"./webroot/Zash/\"
secret: \"\"
";
        let report = audit_clash_config(legacy_yaml);
        assert!(report.has_external_ui);
        assert!(report.insecure_controller_listen);
        assert!(report.empty_secret);
        assert_eq!(report.findings.len(), 3);
    }

    #[test]
    fn distinguishes_loopback_from_lan_and_wildcard_controller() {
        assert!(
            !audit_clash_config("external-controller: 127.0.0.1:9090\nsecret: s\n")
                .insecure_controller_listen
        );
        assert!(
            !audit_clash_config("external-controller: \"[::1]:9090\"\nsecret: s\n")
                .insecure_controller_listen
        );
        assert!(
            !audit_clash_config("external-controller: localhost:9090\nsecret: s\n")
                .insecure_controller_listen
        );
        assert!(
            audit_clash_config("external-controller: 192.168.1.4:9090\nsecret: s\n")
                .insecure_controller_listen
        );
        assert!(
            audit_clash_config("external-controller: \":9090\"\nsecret: s\n")
                .insecure_controller_listen
        );
    }

    #[test]
    fn rejects_invalid_backup_or_missing_anchor() {
        let no_anchor = "mixed-port: 7890\nmode: Rule\n";
        assert!(extract_subscription_block(no_anchor).is_none());
        assert!(matches!(
            restore_subscription_block(no_anchor, "# 订阅地址相关\nprofile: # ↑\n"),
            Err(ClashSubError::AnchorNotFound)
        ));
        assert!(matches!(
            restore_subscription_block("# 订阅地址相关\nprofile: # ↑\n", "invalid"),
            Err(ClashSubError::InvalidBackupBlock)
        ));
    }
}
