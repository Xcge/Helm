//! `meow-rs` 运行时配置无损行级转译层（生成派生 `run/meow.runtime.yaml`，绝不改写原 `config.yaml`）。
//!
//! 解决源码审计确认的 3 项兼容差异：
//! - **G5**：将顶层 `tproxy-port: <P>` 展开为 `listeners:` 中开启 `udp: true`、`transparent: true`、
//!   `firewall: false`、`listen: "::"` 的 `helm-tproxy` 监听器，防止 UDP/QUIC 黑洞；
//! - **G1**：顶层缺失 `global-client-fingerprint` 时自动补齐（默认 `chrome`），并清理
//!   `proxy-providers.*.override` 中触发告警的 `client-fingerprint` 或纯指纹锚点合并行（如 `<<: *proxy_fp`）；
//! - **G6（可选兜底）**：当目标 `meow` 二进制未打补丁不支持 `proxies:` `type: reject` / `reject-drop` 时，
//!   移除对应条目并将后续策略组与规则引用改写为内置 `REJECT` / `REJECT-DROP`；
//! - **G8**：将 `dns:` 节内加密 DNS（`https://`、`tls://`、`quic://`）的 mihomo `#<proxy>&h3=...` 语法
//!   无损转译为 `meow-rs` 的 `?proxy=<encoded>&h3=...` 参数语法（保留纯 ASCII 域名 SNI 与明文 `#PROXY`）。

use std::collections::BTreeMap;

/// `meow-rs` 配置转译选项。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TranslateOptions {
    /// 是否移除 `proxies:` 中的 `type: reject` / `type: reject-drop` 条目并将引用替换为内置 `REJECT` / `REJECT-DROP`。
    /// 默认 `false`（P1 补丁版 `meow` 已原生支持并保留自定义名称）；若检测到未打补丁的官方二进制可开启兜底。
    pub strip_reject_proxies: bool,
}

/// 转译结果与诊断统计。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranslateOutcome {
    pub yaml: String,
    pub expanded_tproxy_port: Option<u16>,
    pub injected_global_fingerprint: Option<String>,
    pub stripped_override_fingerprints: usize,
    pub translated_dns_urls: usize,
    pub stripped_reject_proxies: Vec<String>,
}

const TPROXY_LISTENER_NAME: &str = "helm-tproxy";

/// 将 Helm 的 `clash/config.yaml` 文本无损转译为 `meow-rs` 可直接运行的派生 YAML。
///
/// 严格幂等：对输出再次调用本函数保证字节级一致。
pub fn translate_clash_yaml_for_meow(yaml: &str, opts: TranslateOptions) -> TranslateOutcome {
    let eol = if yaml.contains("\r\n") { "\r\n" } else { "\n" };
    let ends_with_newline = yaml.ends_with('\n');
    let raw_lines: Vec<String> = yaml.lines().map(str::to_string).collect();

    // 1. 预扫描顶层纯 `client-fingerprint` 锚点（如 `proxy_fp: &proxy_fp\n  client-fingerprint: chrome`）
    let fp_only_anchors = collect_fingerprint_only_anchors(&raw_lines);
    let mut detected_fp: Option<String> = fp_only_anchors.values().next().cloned();
    let has_global_fp = raw_lines
        .iter()
        .any(|l| parse_top_level_key(l).is_some_and(|(k, _)| k == "global-client-fingerprint"));
    let has_bind_address = raw_lines
        .iter()
        .any(|l| parse_top_level_key(l).is_some_and(|(k, _)| k == "bind-address"));
    let allow_lan_true = raw_lines.iter().any(|l| {
        parse_top_level_key(l).is_some_and(|(k, v)| {
            k == "allow-lan" && strip_inline_comment_and_quotes(v).eq_ignore_ascii_case("true")
        })
    });
    let already_has_helm_tproxy = raw_lines
        .iter()
        .any(|l| l.trim() == format!("- name: {TPROXY_LISTENER_NAME}"));

    // 2. 逐行扫描：处理顶层 `tproxy-port`、清理 `proxy-providers.*.override` 指纹键、转译 `dns:` 加密 URL
    let mut expanded_tproxy_port: Option<u16> = None;
    let mut stripped_override_fingerprints: usize = 0;
    let mut translated_dns_urls: usize = 0;

    let mut pass1: Vec<String> = Vec::with_capacity(raw_lines.len() + 12);
    let mut current_top_section: Option<String> = None;
    let mut override_indent: Option<usize> = None;

    for line in &raw_lines {
        let trimmed = line.trim();
        let is_blank_or_comment = trimmed.is_empty() || trimmed.starts_with('#');
        let indent = leading_spaces(line);

        if !is_blank_or_comment && indent == 0 {
            if let Some((key, val)) = parse_top_level_key(line) {
                current_top_section = Some(key.to_string());
                override_indent = None;

                if key == "tproxy-port" {
                    if let Some(port) = parse_nonzero_u16(val) {
                        expanded_tproxy_port = Some(port);
                        pass1.push(format!("# [helm-translated] tproxy-port: {port}"));
                        continue;
                    }
                }
            }
        }

        // 在 `proxy-providers:` 节内跟踪 `override:` 子块并清理 `client-fingerprint` / `<<: *proxy_fp`
        if current_top_section.as_deref() == Some("proxy-providers") && !is_blank_or_comment {
            if let Some(ov_indent) = override_indent {
                if indent <= ov_indent {
                    override_indent = None;
                } else if let Some((sub_key, sub_val)) = parse_mapping_kv(trimmed) {
                    if sub_key == "client-fingerprint" {
                        let cleaned = strip_inline_comment_and_quotes(sub_val);
                        if !cleaned.is_empty() {
                            detected_fp = Some(cleaned);
                        }
                        stripped_override_fingerprints += 1;
                        continue;
                    }
                    if sub_key == "<<" {
                        if let Some(anchor_name) = parse_alias_name(sub_val) {
                            if let Some(fp) = fp_only_anchors.get(anchor_name) {
                                detected_fp = Some(fp.clone());
                                stripped_override_fingerprints += 1;
                                continue;
                            }
                        }
                    }
                }
            }

            if override_indent.is_none() {
                if let Some((sub_key, sub_val)) = parse_mapping_kv(trimmed) {
                    if sub_key == "override" && strip_inline_comment_and_quotes(sub_val).is_empty()
                    {
                        override_indent = Some(indent);
                    }
                }
            }
        }

        // 在 `dns:` 节内将加密 DNS（https/tls/quic）的 mihomo `#proxy&h3=...` 转译为 meow-rs `?proxy=...&h3=...`，
        // 并将旧版 IPv4-only `listen: 0.0.0.0:<port>` 自动升级为双栈 `listen: "[::]:<port>"`，保证 IPv6 TPROXY DNS 可达
        if current_top_section.as_deref() == Some("dns") && !is_blank_or_comment {
            if let Some(rewritten) = translate_dns_listen_line(line) {
                pass1.push(rewritten);
                continue;
            }
            if let Some(rewritten) = translate_dns_nameserver_line(line) {
                translated_dns_urls += 1;
                pass1.push(rewritten);
                continue;
            }
        }

        pass1.push(line.clone());
    }

    // 3. 若未设置顶层 `global-client-fingerprint`，在 `find-process-mode:` 后或首个顶层键前注入
    let mut injected_global_fingerprint = None;
    if !has_global_fp {
        let fp_value = detected_fp.unwrap_or_else(|| "chrome".to_string());
        let insert_line = format!("global-client-fingerprint: {fp_value}");
        if let Some(pos) = pass1
            .iter()
            .position(|l| parse_top_level_key(l).is_some_and(|(k, _)| k == "find-process-mode"))
        {
            pass1.insert(pos + 1, insert_line);
        } else if let Some(pos) = pass1.iter().position(|l| parse_top_level_key(l).is_some()) {
            pass1.insert(pos, insert_line);
        } else {
            pass1.push(insert_line);
        }
        injected_global_fingerprint = Some(fp_value);
    }

    // 3.5 若 `allow-lan: true` 且未显式声明 `bind-address`，补齐 `bind-address: "*"`
    // 防止 meow-rs 默认把 `redir-port` / `mixed-port` 仅绑在 `127.0.0.1` 导致热点 PREROUTING 失败
    if allow_lan_true && !has_bind_address {
        let insert_line = "bind-address: \"*\"".to_string();
        if let Some(pos) = pass1
            .iter()
            .position(|l| parse_top_level_key(l).is_some_and(|(k, _)| k == "allow-lan"))
        {
            pass1.insert(pos + 1, insert_line);
        } else {
            pass1.push(insert_line);
        }
    }

    // 4. 若展开了 `tproxy-port` 且尚未注入 `helm-tproxy`，插入到 `listeners:` 节
    if let Some(port) = expanded_tproxy_port {
        if !already_has_helm_tproxy {
            let block = build_tproxy_listener_lines(port);
            if let Some((header_idx, listeners_end)) =
                find_top_level_section_span(&pass1, "listeners")
            {
                if let Some((_, raw_rest)) = parse_top_level_key(&pass1[header_idx]) {
                    let (val_part, comment_suffix) = split_unquoted_yaml_comment(raw_rest);
                    let trimmed_val = val_part.trim();
                    if trimmed_val == "[]" || trimmed_val == "null" || trimmed_val == "~" {
                        let trailing = comment_suffix.trim_start();
                        pass1[header_idx] = if trailing.is_empty() {
                            "listeners:".to_string()
                        } else {
                            format!("listeners: {trailing}")
                        };
                    }
                }
                for (offset, item_line) in block.into_iter().enumerate() {
                    pass1.insert(listeners_end + offset, item_line);
                }
            } else {
                let mut section = Vec::with_capacity(block.len() + 1);
                section.push("listeners:".to_string());
                section.extend(block);
                if let Some(pos) = pass1
                    .iter()
                    .position(|l| l.starts_with("# [helm-translated] tproxy-port:"))
                {
                    for (offset, item_line) in section.into_iter().enumerate() {
                        pass1.insert(pos + 1 + offset, item_line);
                    }
                } else {
                    pass1.extend(section);
                }
            }
        }
    }

    // 5. 可选 G6 兜底：移除 `proxies:` 中 `type: reject` / `reject-drop` 并替换后续引用
    let mut stripped_reject_proxies = Vec::new();
    let final_lines = if opts.strip_reject_proxies {
        strip_reject_proxies_and_rewrite_refs(pass1, &mut stripped_reject_proxies)
    } else {
        pass1
    };

    let mut out = final_lines.join(eol);
    if ends_with_newline && !out.is_empty() {
        out.push_str(eol);
    }

    TranslateOutcome {
        yaml: out,
        expanded_tproxy_port,
        injected_global_fingerprint,
        stripped_override_fingerprints,
        translated_dns_urls,
        stripped_reject_proxies,
    }
}

fn translate_dns_listen_line(line: &str) -> Option<String> {
    let indent = leading_spaces(line);
    if indent == 0 {
        return None;
    }
    let trimmed = &line[indent..];
    let (key, raw_rest) = trimmed.split_once(':')?;
    if key.trim() != "listen" {
        return None;
    }
    let (raw_val, comment_suffix) = split_unquoted_yaml_comment(raw_rest);
    let cleaned = raw_val.trim();
    let unquoted = cleaned
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| {
            cleaned
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
        })
        .unwrap_or(cleaned);
    let port_str = unquoted
        .strip_prefix("0.0.0.0:")
        .or_else(|| unquoted.strip_prefix(':'))?;
    let port: u16 = port_str.parse().ok()?;
    if port == 0 {
        return None;
    }
    let spaces = &line[..indent];
    let trailing_comment = comment_suffix.trim_start();
    if trailing_comment.is_empty() {
        Some(format!("{spaces}listen: \"[::]:{port}\""))
    } else {
        Some(format!(
            "{spaces}listen: \"[::]:{port}\" {trailing_comment}"
        ))
    }
}

fn translate_dns_nameserver_line(line: &str) -> Option<String> {
    let indent = leading_spaces(line);
    let after_indent = &line[indent..];
    let after_dash = after_indent.strip_prefix('-')?;
    let ws_len = after_dash
        .bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .count();
    if ws_len == 0 {
        return None;
    }
    let prefix = &line[..indent + 1 + ws_len];
    let rest = &after_dash[ws_len..];

    // 区分带引号与无引号 YAML 列表标量，避免把紧贴 URL 的 `#` 误切为注释
    if let Some(first_quote) = rest.chars().next().filter(|&c| c == '"' || c == '\'') {
        let mut closing_idx = None;
        for (idx, ch) in rest.char_indices().skip(1) {
            if ch == first_quote {
                closing_idx = Some(idx);
                break;
            }
        }
        let end_q = closing_idx?;
        let inner = &rest[1..end_q];
        let suffix = &rest[end_q + 1..];
        let rewritten = translate_encrypted_dns_url(inner)?;
        return Some(format!(
            "{prefix}{first_quote}{rewritten}{first_quote}{suffix}"
        ));
    }

    // 无引号标量：仅在空白字符后出现 `#` 时视为行尾 YAML 注释
    let (raw_val, comment_suffix) = split_unquoted_yaml_comment(rest);
    let trimmed_val = raw_val.trim_end();
    let trailing_ws = &raw_val[trimmed_val.len()..];
    let rewritten = translate_encrypted_dns_url(trimmed_val)?;
    Some(format!("{prefix}{rewritten}{trailing_ws}{comment_suffix}"))
}

fn split_unquoted_yaml_comment(s: &str) -> (&str, &str) {
    let mut prev_ws = false;
    for (idx, ch) in s.char_indices() {
        if ch == '#' && prev_ws {
            return (&s[..idx], &s[idx..]);
        }
        prev_ws = ch == ' ' || ch == '\t';
    }
    (s, "")
}

fn translate_encrypted_dns_url(url: &str) -> Option<String> {
    let is_https = url.starts_with("https://");
    let is_encrypted = is_https || url.starts_with("tls://") || url.starts_with("quic://");
    if !is_encrypted {
        return None;
    }

    let (base, frag) = url.split_once('#')?;
    // 幂等保护：若 base 已包含 meow-rs `?proxy=` / `?h3=` 参数段，原样保留
    let base_lower = base.to_ascii_lowercase();
    if base_lower.contains("?proxy=")
        || base_lower.contains("&proxy=")
        || base_lower.contains("?h3=")
        || base_lower.contains("&h3=")
    {
        return None;
    }

    let mut proxy_name: Option<String> = None;
    let mut h3_value: Option<&'static str> = None;

    if !frag.contains('&') && !frag.contains('=') {
        let trimmed = frag.trim();
        if trimmed.is_empty() || is_ascii_domain_sni(trimmed) {
            return None;
        }
        proxy_name = Some(trimmed.to_string());
    } else {
        for seg in frag.split('&') {
            let seg = seg.trim();
            if seg.is_empty() {
                continue;
            }
            if let Some((k, v)) = seg.split_once('=') {
                let key = k.trim().to_ascii_lowercase();
                let val = v.trim();
                match key.as_str() {
                    "proxy" if !val.is_empty() && proxy_name.is_none() => {
                        proxy_name = Some(val.to_string());
                    }
                    "h3" if is_https => match val {
                        "true" => h3_value = Some("true"),
                        "false" => h3_value = Some("false"),
                        "prefer" => h3_value = Some("prefer"),
                        _ => {}
                    },
                    // 忽略 meow-rs 不支持的 mihomo 特有参数（ecs / skip-cert-verify / disable-ipv4 等）
                    _ => {}
                }
            } else if proxy_name.is_none() {
                proxy_name = Some(seg.to_string());
            }
        }
    }

    let mut params: Vec<String> = Vec::with_capacity(2);
    if let Some(proxy) = proxy_name {
        let trimmed = proxy.trim();
        if !trimmed.is_empty() {
            params.push(format!("proxy={}", encode_meow_dns_proxy_name(trimmed)));
        }
    }
    if let Some(h3) = h3_value {
        params.push(format!("h3={h3}"));
    }

    if params.is_empty() {
        return Some(base.to_string());
    }
    let sep = if base.contains('?') { '&' } else { '?' };
    Some(format!("{base}{sep}{}", params.join("&")))
}

fn is_ascii_domain_sni(s: &str) -> bool {
    s.contains('.')
        && !s.starts_with('.')
        && !s.ends_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
}

fn encode_meow_dns_proxy_name(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 8);
    for ch in name.chars() {
        match ch {
            '%' => out.push_str("%25"),
            ' ' => out.push_str("%20"),
            '#' => out.push_str("%23"),
            '?' => out.push_str("%3F"),
            '&' => out.push_str("%26"),
            '=' => out.push_str("%3D"),
            _ => out.push(ch),
        }
    }
    out
}

fn build_tproxy_listener_lines(port: u16) -> Vec<String> {
    vec![
        format!("  - name: {TPROXY_LISTENER_NAME}"),
        "    type: tproxy".to_string(),
        format!("    port: {port}"),
        "    listen: \"::\"".to_string(),
        "    udp: true".to_string(),
        "    transparent: true".to_string(),
        "    firewall: false".to_string(),
    ]
}

fn collect_fingerprint_only_anchors(lines: &[String]) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut i = 0;
    while i < lines.len() {
        let line = &lines[i];
        if leading_spaces(line) == 0 {
            if let Some((_, val)) = parse_top_level_key(line) {
                let trimmed_val = strip_inline_comment(val).trim();
                if let Some(anchor_name) = trimmed_val.strip_prefix('&') {
                    let anchor_name = anchor_name.split_whitespace().next().unwrap_or("");
                    if !anchor_name.is_empty() {
                        let mut j = i + 1;
                        let mut keys: Vec<(String, String)> = Vec::new();
                        while j < lines.len() {
                            let sub = &lines[j];
                            let sub_trim = sub.trim();
                            if sub_trim.is_empty() || sub_trim.starts_with('#') {
                                j += 1;
                                continue;
                            }
                            if leading_spaces(sub) == 0 {
                                break;
                            }
                            if let Some((k, v)) = parse_mapping_kv(sub_trim) {
                                keys.push((k.to_string(), strip_inline_comment_and_quotes(v)));
                            } else {
                                keys.clear();
                                break;
                            }
                            j += 1;
                        }
                        if keys.len() == 1
                            && keys[0].0 == "client-fingerprint"
                            && !keys[0].1.is_empty()
                        {
                            out.insert(anchor_name.to_string(), keys[0].1.clone());
                        }
                        i = j;
                        continue;
                    }
                }
            }
        }
        i += 1;
    }
    out
}

fn strip_reject_proxies_and_rewrite_refs(
    lines: Vec<String>,
    stripped_names: &mut Vec<String>,
) -> Vec<String> {
    let mut replacements: Vec<(String, &'static str)> = Vec::new();
    let mut out: Vec<String> = Vec::with_capacity(lines.len());

    let mut i = 0;
    let mut in_proxies = false;
    while i < lines.len() {
        let line = &lines[i];
        let trimmed = line.trim();
        let is_blank_or_comment = trimmed.is_empty() || trimmed.starts_with('#');
        let indent = leading_spaces(line);

        if !is_blank_or_comment && indent == 0 {
            if let Some((key, _)) = parse_top_level_key(line) {
                in_proxies = key == "proxies";
            }
        }

        if in_proxies && !is_blank_or_comment && indent > 0 && trimmed.starts_with('-') {
            // 收集单条 proxy 项（流式单行或块式多行）
            let item_indent = indent;
            let mut end = i + 1;
            while end < lines.len() {
                let next_trim = lines[end].trim();
                if next_trim.is_empty() || next_trim.starts_with('#') {
                    end += 1;
                    continue;
                }
                let next_indent = leading_spaces(&lines[end]);
                if next_indent == 0 || (next_indent <= item_indent && next_trim.starts_with('-')) {
                    break;
                }
                if next_indent < item_indent {
                    break;
                }
                end += 1;
            }

            if let Some((name, builtin)) = detect_reject_proxy_item(&lines[i..end]) {
                stripped_names.push(name.clone());
                replacements.push((name, builtin));
                i = end;
                continue;
            }

            for item_line in &lines[i..end] {
                out.push(item_line.clone());
            }
            i = end;
            continue;
        }

        out.push(line.clone());
        i += 1;
    }

    if replacements.is_empty() {
        return out;
    }

    // 仅在 `proxy-groups:` 与 `rules:` 节内按 YAML 项 / 逗号边界精确替换，避免误伤 URL、域名或其它策略名
    replacements.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
    let mut current_section: Option<String> = None;
    for line in &mut out {
        let trimmed = line.trim();
        let is_blank_or_comment = trimmed.is_empty() || trimmed.starts_with('#');
        let indent = leading_spaces(line);
        if !is_blank_or_comment && indent == 0 {
            if let Some((key, _)) = parse_top_level_key(line) {
                current_section = Some(key.to_string());
            }
            continue;
        }
        if is_blank_or_comment {
            continue;
        }
        match current_section.as_deref() {
            Some("proxy-groups") => {
                if let Some(rewritten) = rewrite_proxy_group_reject_refs(line, &replacements) {
                    *line = rewritten;
                }
            }
            Some("rules") => {
                if let Some(rewritten) = rewrite_rule_reject_ref(line, &replacements) {
                    *line = rewritten;
                }
            }
            _ => {}
        }
    }
    out
}

fn lookup_reject_replacement(
    name: &str,
    replacements: &[(String, &'static str)],
) -> Option<&'static str> {
    replacements
        .iter()
        .find(|(orig, _)| orig == name)
        .map(|(_, builtin)| *builtin)
}

fn strip_matching_quotes(s: &str) -> &str {
    s.strip_prefix('"')
        .and_then(|v| v.strip_suffix('"'))
        .or_else(|| s.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')))
        .unwrap_or(s)
}

/// 在 `proxy-groups:` 节内精确替换被剥离的 reject 代理引用：
/// 1) 流式 `proxies: [...]` 数组项（含单行 `- {..., proxies: [...]}`）；
/// 2) 块式列表标量项（`- <name>` / `- "<name>"` / `- '<name>'`），跳过 `- key: val` 映射行。
fn rewrite_proxy_group_reject_refs(
    line: &str,
    replacements: &[(String, &'static str)],
) -> Option<String> {
    if let Some(rewritten) = rewrite_inline_proxies_array(line, replacements) {
        return Some(rewritten);
    }

    let indent = leading_spaces(line);
    let after_indent = &line[indent..];
    let after_dash = after_indent.strip_prefix('-')?;
    let ws_len = after_dash
        .bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .count();
    if ws_len == 0 {
        return None;
    }
    let prefix = &line[..indent + 1 + ws_len];
    let rest = &after_dash[ws_len..];
    if rest.starts_with('{') || rest.starts_with('[') {
        return None;
    }

    if let Some(first_quote) = rest.chars().next().filter(|&c| c == '"' || c == '\'') {
        let mut closing_idx = None;
        for (idx, ch) in rest.char_indices().skip(1) {
            if ch == first_quote {
                closing_idx = Some(idx);
                break;
            }
        }
        let end_q = closing_idx?;
        let inner = &rest[1..end_q];
        let suffix = &rest[end_q + 1..];
        let builtin = lookup_reject_replacement(inner, replacements)?;
        return Some(format!("{prefix}{builtin}{suffix}"));
    }

    let (raw_val, comment_suffix) = split_unquoted_yaml_comment(rest);
    let trimmed_val = raw_val.trim_end();
    // 跳过 `- name: ...` / `- type: ...` 等映射键值对行
    if trimmed_val.contains(": ") || trimmed_val.ends_with(':') {
        return None;
    }
    let trailing_ws = &raw_val[trimmed_val.len()..];
    let builtin = lookup_reject_replacement(trimmed_val, replacements)?;
    Some(format!("{prefix}{builtin}{trailing_ws}{comment_suffix}"))
}

fn rewrite_inline_proxies_array(
    line: &str,
    replacements: &[(String, &'static str)],
) -> Option<String> {
    let bytes = line.as_bytes();
    let needle = b"proxies:";
    let mut search_from = 0usize;
    while let Some(rel) = line[search_from..].find("proxies:") {
        let key_start = search_from + rel;
        let boundary_ok =
            key_start == 0 || matches!(bytes[key_start - 1], b' ' | b'\t' | b'{' | b',');
        let after_key = key_start + needle.len();
        if !boundary_ok {
            search_from = after_key;
            continue;
        }
        let ws_after = line[after_key..]
            .bytes()
            .take_while(|b| *b == b' ' || *b == b'\t')
            .count();
        let open_idx = after_key + ws_after;
        if bytes.get(open_idx) != Some(&b'[') {
            search_from = after_key;
            continue;
        }

        // 查找匹配的 `]`（跳过引号内的字符）
        let mut in_single = false;
        let mut in_double = false;
        let mut close_idx = None;
        for (off, ch) in line[open_idx + 1..].char_indices() {
            match ch {
                '\'' if !in_double => in_single = !in_single,
                '"' if !in_single => in_double = !in_double,
                ']' if !in_single && !in_double => {
                    close_idx = Some(open_idx + 1 + off);
                    break;
                }
                _ => {}
            }
        }
        let close_idx = close_idx?;
        let inner = &line[open_idx + 1..close_idx];

        // 按引号外逗号拆分元素，逐项精确匹配替换
        let mut changed = false;
        let mut new_items = Vec::new();
        let mut elem_start = 0usize;
        let mut elem_single = false;
        let mut elem_double = false;
        let mut push_elem = |seg: &str| {
            let lead_ws = seg
                .bytes()
                .take_while(|b| *b == b' ' || *b == b'\t')
                .count();
            let trail_trim = seg[lead_ws..].trim_end();
            let trail_ws = &seg[lead_ws + trail_trim.len()..];
            let unquoted = strip_matching_quotes(trail_trim);
            if let Some(builtin) = lookup_reject_replacement(unquoted, replacements) {
                changed = true;
                new_items.push(format!("{}{builtin}{trail_ws}", &seg[..lead_ws]));
            } else {
                new_items.push(seg.to_string());
            }
        };
        for (off, ch) in inner.char_indices() {
            match ch {
                '\'' if !elem_double => elem_single = !elem_single,
                '"' if !elem_single => elem_double = !elem_double,
                ',' if !elem_single && !elem_double => {
                    push_elem(&inner[elem_start..off]);
                    elem_start = off + 1;
                }
                _ => {}
            }
        }
        push_elem(&inner[elem_start..]);

        if changed {
            return Some(format!(
                "{}{}{}",
                &line[..open_idx + 1],
                new_items.join(","),
                &line[close_idx..]
            ));
        }
        return None;
    }
    None
}

/// 在 `rules:` 节内按逗号边界精确替换规则目标（target）段，避免误改域名/规则类型/前缀匹配的其它策略名。
fn rewrite_rule_reject_ref(line: &str, replacements: &[(String, &'static str)]) -> Option<String> {
    let indent = leading_spaces(line);
    let after_indent = &line[indent..];
    let after_dash = after_indent.strip_prefix('-')?;
    let ws_len = after_dash
        .bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .count();
    if ws_len == 0 {
        return None;
    }
    let prefix = &line[..indent + 1 + ws_len];
    let rest = &after_dash[ws_len..];

    let (quote, body, suffix) =
        if let Some(first_quote) = rest.chars().next().filter(|&c| c == '"' || c == '\'') {
            let mut closing_idx = None;
            for (idx, ch) in rest.char_indices().skip(1) {
                if ch == first_quote {
                    closing_idx = Some(idx);
                    break;
                }
            }
            let end_q = closing_idx?;
            (Some(first_quote), &rest[1..end_q], &rest[end_q + 1..])
        } else {
            let (raw_val, comment_suffix) = split_unquoted_yaml_comment(rest);
            let trimmed_val = raw_val.trim_end();
            let tail = &rest[trimmed_val.len()..];
            let _ = comment_suffix;
            (None, trimmed_val, tail)
        };

    let mut parts: Vec<String> = body.split(',').map(str::to_string).collect();
    if parts.len() < 2 {
        return None;
    }
    // 跳过规则末尾可选标志（如 no-resolve / src），定位目标策略段
    let mut target_idx = parts.len() - 1;
    while target_idx > 1 {
        let opt = parts[target_idx].trim();
        if opt.eq_ignore_ascii_case("no-resolve") || opt.eq_ignore_ascii_case("src") {
            target_idx -= 1;
        } else {
            break;
        }
    }
    if target_idx == 0 {
        return None;
    }
    let seg = &parts[target_idx];
    let lead_ws = seg
        .bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .count();
    let core = seg[lead_ws..].trim_end();
    let trail_ws = &seg[lead_ws + core.len()..];
    let builtin = lookup_reject_replacement(core, replacements)?;
    parts[target_idx] = format!("{}{builtin}{trail_ws}", &seg[..lead_ws]);
    let new_body = parts.join(",");
    Some(match quote {
        Some(q) => format!("{prefix}{q}{new_body}{q}{suffix}"),
        None => format!("{prefix}{new_body}{suffix}"),
    })
}

fn detect_reject_proxy_item(item_lines: &[String]) -> Option<(String, &'static str)> {
    let first = item_lines.first()?.trim();
    // 流式单行：- {name: ⛔️ 禁止·拒绝连接, type: reject}
    if let Some(rest) = first.strip_prefix('-') {
        let body = rest.trim();
        if let Some(inner) = body.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            let mut name: Option<String> = None;
            let mut ptype: Option<String> = None;
            for part in inner.split(',') {
                if let Some((k, v)) = part.split_once(':') {
                    let key = k.trim();
                    let val = strip_inline_comment_and_quotes(v);
                    if key == "name" {
                        name = Some(val);
                    } else if key == "type" {
                        ptype = Some(val.to_ascii_lowercase());
                    }
                }
            }
            return match (name, ptype.as_deref()) {
                (Some(n), Some("reject")) if !n.is_empty() => Some((n, "REJECT")),
                (Some(n), Some("reject-drop")) if !n.is_empty() => Some((n, "REJECT-DROP")),
                _ => None,
            };
        }
    }

    // 块式多行
    let mut name: Option<String> = None;
    let mut ptype: Option<String> = None;
    for line in item_lines {
        let t = line.trim().trim_start_matches('-').trim();
        if let Some((k, v)) = parse_mapping_kv(t) {
            if k == "name" {
                name = Some(strip_inline_comment_and_quotes(v));
            } else if k == "type" {
                ptype = Some(strip_inline_comment_and_quotes(v).to_ascii_lowercase());
            }
        }
    }
    match (name, ptype.as_deref()) {
        (Some(n), Some("reject")) if !n.is_empty() => Some((n, "REJECT")),
        (Some(n), Some("reject-drop")) if !n.is_empty() => Some((n, "REJECT-DROP")),
        _ => None,
    }
}

fn find_top_level_section_span(lines: &[String], section_name: &str) -> Option<(usize, usize)> {
    let header_idx = lines
        .iter()
        .position(|l| parse_top_level_key(l).is_some_and(|(k, _)| k == section_name))?;
    let mut end = header_idx + 1;
    while end < lines.len() {
        let trimmed = lines[end].trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') && leading_spaces(&lines[end]) == 0 {
            break;
        }
        end += 1;
    }
    // 回退跳过尾随空行/分隔注释，使追加项紧贴现有列表
    while end > header_idx + 1 {
        let prev = lines[end - 1].trim();
        if prev.is_empty() || prev.starts_with('#') {
            end -= 1;
        } else {
            break;
        }
    }
    Some((header_idx, end))
}

fn leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ').count()
}

fn parse_top_level_key(line: &str) -> Option<(&str, &str)> {
    if leading_spaces(line) != 0 {
        return None;
    }
    let trimmed = line.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('-') {
        return None;
    }
    parse_mapping_kv(trimmed)
}

fn parse_mapping_kv(trimmed: &str) -> Option<(&str, &str)> {
    let (k, v) = trimmed.split_once(':')?;
    let key = k.trim();
    if key.is_empty() {
        return None;
    }
    Some((key, v.trim()))
}

fn parse_alias_name(raw_val: &str) -> Option<&str> {
    let cleaned = strip_inline_comment(raw_val).trim();
    let alias = cleaned.strip_prefix('*')?;
    let name = alias.split_whitespace().next()?;
    (!name.is_empty()).then_some(name)
}

fn parse_nonzero_u16(raw_val: &str) -> Option<u16> {
    let cleaned = strip_inline_comment_and_quotes(raw_val);
    let port = cleaned.parse::<u16>().ok()?;
    (port > 0).then_some(port)
}

fn strip_inline_comment(raw: &str) -> &str {
    let mut in_single = false;
    let mut in_double = false;
    for (idx, ch) in raw.char_indices() {
        match ch {
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            '#' if !in_single && !in_double => return &raw[..idx],
            _ => {}
        }
    }
    raw
}

fn strip_inline_comment_and_quotes(raw: &str) -> String {
    let s = strip_inline_comment(raw).trim();
    let unquoted = if (s.starts_with('"') && s.ends_with('"') && s.len() >= 2)
        || (s.starts_with('\'') && s.ends_with('\'') && s.len() >= 2)
    {
        &s[1..s.len() - 1]
    } else {
        s
    };
    unquoted.trim().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_real_repo_config_yaml_and_is_idempotent() {
        let repo_yaml = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../helm/clash/config.yaml"
        ))
        .expect("应能读取仓库 helm/clash/config.yaml");

        let out = translate_clash_yaml_for_meow(&repo_yaml, TranslateOptions::default());
        assert_eq!(out.expanded_tproxy_port, Some(1536));
        assert_eq!(out.injected_global_fingerprint.as_deref(), Some("chrome"));
        assert_eq!(out.stripped_override_fingerprints, 3);
        assert_eq!(out.translated_dns_urls, 12);
        assert!(out.stripped_reject_proxies.is_empty());

        // 加密 DNS URL 已按 meow-rs 语法转译为 ?proxy=...&h3=...
        assert!(out
            .yaml
            .contains("https://8.8.8.8:443/dns-query?proxy=DNS连接&h3=true"));
        assert!(out
            .yaml
            .contains("https://1.12.12.12:443/dns-query?proxy=🌐%20本机·本地直连&h3=false"));
        assert!(!out.yaml.contains("#DNS连接&h3="));
        assert!(!out.yaml.contains("#🌐 本机·本地直连&h3="));

        // 顶层 tproxy-port 已注释，且展开为开启 udp: true 的 listeners 条目
        assert!(!out.yaml.lines().any(|l| l.starts_with("tproxy-port:")));
        assert!(out.yaml.contains("listeners:"));
        assert!(out.yaml.contains("- name: helm-tproxy"));
        assert!(out.yaml.contains("type: tproxy"));
        assert!(out.yaml.contains("port: 1536"));
        assert!(out.yaml.contains("listen: \"::\""));
        assert!(out.yaml.contains("udp: true"));
        assert!(out.yaml.contains("transparent: true"));
        assert!(out.yaml.contains("firewall: false"));

        // 顶层注入 global-client-fingerprint，override 清理 <<: *proxy_fp 但保留 additional-prefix
        assert!(out.yaml.contains("global-client-fingerprint: chrome"));
        assert!(!out.yaml.contains("<<: *proxy_fp"));
        assert!(out.yaml.contains("additional-prefix: \"Main：\""));
        assert!(out.yaml.contains("additional-prefix: \"Minor：\""));
        assert!(out.yaml.contains("additional-prefix: \"Additi：\""));

        // 默认不剥离 type: reject（由 P1 补丁版 meow 原生支持）
        assert!(out.yaml.contains("⛔️ 禁止·拒绝连接"));

        // 二次转译必须严格幂等（字节级一致）
        let second = translate_clash_yaml_for_meow(&out.yaml, TranslateOptions::default());
        assert_eq!(second.yaml, out.yaml);
        assert_eq!(second.expanded_tproxy_port, None);
        assert_eq!(second.injected_global_fingerprint, None);
        assert_eq!(second.stripped_override_fingerprints, 0);
        assert_eq!(second.translated_dns_urls, 0);
    }

    #[test]
    fn translates_dns_url_edge_cases_and_preserves_sni_and_plain_dns() {
        let yaml = "\
mixed-port: 7890
global-client-fingerprint: chrome
dns:
  enable: true
  nameserver:
    - https://1.1.1.1/dns-query#cloudflare-dns.com
    - https://1.1.1.1/dns-query#PROXY
    - tls://8.8.8.8:853#DNS连接&h3=true
    - \"https://8.8.8.8/dns-query#My Proxy&ecs=1.2.3.4/24&h3=true\" # keep comment
    - 'https://223.5.5.5/dns-query#🌐 本机·本地直连&h3=false'
    - 114.114.114.114#DIRECT
    - udp://223.5.5.5:53#DIRECT
proxies: []
";
        let out = translate_clash_yaml_for_meow(yaml, TranslateOptions::default());
        assert_eq!(out.translated_dns_urls, 4);
        assert!(out
            .yaml
            .contains("- https://1.1.1.1/dns-query#cloudflare-dns.com\n"));
        assert!(out
            .yaml
            .contains("- https://1.1.1.1/dns-query?proxy=PROXY\n"));
        assert!(out.yaml.contains("- tls://8.8.8.8:853?proxy=DNS连接\n"));
        assert!(out
            .yaml
            .contains("- \"https://8.8.8.8/dns-query?proxy=My%20Proxy&h3=true\" # keep comment\n"));
        assert!(out
            .yaml
            .contains("- 'https://223.5.5.5/dns-query?proxy=🌐%20本机·本地直连&h3=false'\n"));
        assert!(out.yaml.contains("- 114.114.114.114#DIRECT\n"));
        assert!(out.yaml.contains("- udp://223.5.5.5:53#DIRECT\n"));

        let second = translate_clash_yaml_for_meow(&out.yaml, TranslateOptions::default());
        assert_eq!(second.yaml, out.yaml);
        assert_eq!(second.translated_dns_urls, 0);
    }

    #[test]
    fn appends_to_existing_listeners_without_clobbering() {
        let yaml = "\
mixed-port: 7890
tproxy-port: 1536
listeners:
  - name: custom-socks
    type: socks
    port: 1080
proxies: []
";
        let out = translate_clash_yaml_for_meow(yaml, TranslateOptions::default());
        assert_eq!(out.expanded_tproxy_port, Some(1536));
        assert_eq!(out.yaml.matches("listeners:").count(), 1);
        assert!(out.yaml.contains("- name: custom-socks"));
        assert!(out.yaml.contains("- name: helm-tproxy"));
        assert!(out.yaml.contains("udp: true"));
    }

    #[test]
    fn extracts_inline_override_client_fingerprint_to_global() {
        let yaml = "\
mixed-port: 7890
proxy-providers:
  sub1:
    type: http
    override:
      additional-prefix: \"Sub:\"
      client-fingerprint: firefox
";
        let out = translate_clash_yaml_for_meow(yaml, TranslateOptions::default());
        assert_eq!(out.injected_global_fingerprint.as_deref(), Some("firefox"));
        assert_eq!(out.stripped_override_fingerprints, 1);
        assert!(out.yaml.contains("global-client-fingerprint: firefox"));
        assert!(out.yaml.contains("additional-prefix: \"Sub:\""));
        assert!(!out.yaml.contains("  client-fingerprint:"));
    }

    #[test]
    fn strips_reject_proxies_and_rewrites_references_when_fallback_enabled() {
        let yaml = "\
mixed-port: 7890
proxies:
  - {name: 🌐 本机·本地直连, type: direct, udp: true}
  - {name: ⛔️ 禁止·拒绝连接, type: reject}
  - name: 黑洞丢弃
    type: reject-drop
proxy-groups:
  - name: 广告拦截
    type: select
    proxies:
      - ⛔️ 禁止·拒绝连接
      - 黑洞丢弃
rules:
  - DOMAIN,ads.example.com,⛔️ 禁止·拒绝连接
";
        let out = translate_clash_yaml_for_meow(
            yaml,
            TranslateOptions {
                strip_reject_proxies: true,
            },
        );
        assert_eq!(
            out.stripped_reject_proxies,
            vec!["⛔️ 禁止·拒绝连接".to_string(), "黑洞丢弃".to_string()]
        );
        assert!(!out.yaml.contains("type: reject"));
        assert!(out.yaml.contains("- REJECT\n"));
        assert!(out.yaml.contains("- REJECT-DROP\n"));
        assert!(out.yaml.contains("DOMAIN,ads.example.com,REJECT"));
        assert!(out.yaml.contains("🌐 本机·本地直连"));
    }

    #[test]
    fn injects_wildcard_bind_address_when_allow_lan_true_and_missing() {
        let yaml = "\
redir-port: 7891
allow-lan: true
mode: Rule
";
        let out = translate_clash_yaml_for_meow(yaml, TranslateOptions::default());
        assert!(out.yaml.contains("allow-lan: true\nbind-address: \"*\"\n"));
        // 幂等性验证
        let second = translate_clash_yaml_for_meow(&out.yaml, TranslateOptions::default());
        assert_eq!(second.yaml, out.yaml);

        // 已有 bind-address 或 allow-lan: false 时不注入
        let explicit = "allow-lan: true\nbind-address: 127.0.0.1\n";
        let out2 = translate_clash_yaml_for_meow(explicit, TranslateOptions::default());
        assert_eq!(out2.yaml.matches("bind-address:").count(), 1);
        assert!(out2.yaml.contains("bind-address: 127.0.0.1"));

        let lan_off = "allow-lan: false\nmode: Rule\n";
        let out3 = translate_clash_yaml_for_meow(lan_off, TranslateOptions::default());
        assert!(!out3.yaml.contains("bind-address:"));
    }

    #[test]
    fn upgrades_legacy_ipv4_wildcard_dns_listen_to_dual_stack() {
        let yaml = "\
dns:
  enable: true
  listen: 0.0.0.0:1053 # legacy
  ipv6: true
";
        let out = translate_clash_yaml_for_meow(yaml, TranslateOptions::default());
        assert!(out.yaml.contains("  listen: \"[::]:1053\" # legacy\n"));
        // 幂等性验证
        let second = translate_clash_yaml_for_meow(&out.yaml, TranslateOptions::default());
        assert_eq!(second.yaml, out.yaml);

        // 非通配地址保持原样
        let loopback = "dns:\n  listen: 127.0.0.1:1053\n";
        let out_loopback = translate_clash_yaml_for_meow(loopback, TranslateOptions::default());
        assert!(out_loopback.yaml.contains("  listen: 127.0.0.1:1053\n"));
    }

    #[test]
    fn upgrades_colon_port_dns_listen_to_dual_stack_and_is_idempotent() {
        let yaml = "\
dns:
  enable: true
  listen: :1053
";
        let out = translate_clash_yaml_for_meow(yaml, TranslateOptions::default());
        assert!(out.yaml.contains("  listen: \"[::]:1053\"\n"));
        assert_eq!(
            translate_clash_yaml_for_meow(&out.yaml, TranslateOptions::default()).yaml,
            out.yaml
        );

        let quoted = "dns:\n  listen: \":1053\" # keep\n";
        let out_q = translate_clash_yaml_for_meow(quoted, TranslateOptions::default());
        assert!(out_q.yaml.contains("  listen: \"[::]:1053\" # keep\n"));

        let single_quoted = "dns:\n  listen: ':1053'\n";
        let out_sq = translate_clash_yaml_for_meow(single_quoted, TranslateOptions::default());
        assert!(out_sq.yaml.contains("  listen: \"[::]:1053\"\n"));

        let invalid = "dns:\n  listen: ::1053\n";
        let out_inv = translate_clash_yaml_for_meow(invalid, TranslateOptions::default());
        assert!(out_inv.yaml.contains("  listen: ::1053\n"));
    }

    #[test]
    fn rewrites_empty_listeners_array_in_place_before_appending_tproxy() {
        let yaml = "\
mixed-port: 7890
tproxy-port: 1536
listeners: [] # empty
proxies: []
";
        let out = translate_clash_yaml_for_meow(yaml, TranslateOptions::default());
        assert_eq!(out.expanded_tproxy_port, Some(1536));
        assert!(!out.yaml.contains("listeners: []"));
        assert!(out
            .yaml
            .contains("listeners: # empty\n  - name: helm-tproxy\n    type: tproxy\n"));
        let second = translate_clash_yaml_for_meow(&out.yaml, TranslateOptions::default());
        assert_eq!(second.yaml, out.yaml);
    }

    #[test]
    fn strip_reject_proxies_respects_section_and_token_boundaries() {
        let yaml = "\
mixed-port: 7890
dns:
  nameserver:
    - https://dns.example/Block
proxy-providers:
  sub1:
    url: https://example.com/Block.yaml
proxies:
  - {name: Block, type: reject}
  - {name: Block-Drop, type: reject-drop}
proxy-groups:
  - name: Block
    type: select
    proxies:
      - Block
      - BlockList
      - \"Block-Drop\" # drop note
  - {name: InlineGroup, type: select, proxies: [Block, BlockList, 'Block-Drop']}
rules:
  - DOMAIN,Block.example.com,Block
  - DOMAIN,ads.example.com,BlockList
  - IP-CIDR,1.2.3.0/24,Block-Drop,no-resolve
  - MATCH,Block # fallback
";
        let out = translate_clash_yaml_for_meow(
            yaml,
            TranslateOptions {
                strip_reject_proxies: true,
            },
        );
        // 非 proxy-groups/rules 节绝不误改
        assert!(out.yaml.contains("https://dns.example/Block\n"));
        assert!(out.yaml.contains("url: https://example.com/Block.yaml\n"));
        // 策略组自身名与前缀匹配的其它名称不被误改
        assert!(out.yaml.contains("  - name: Block\n"));
        assert!(out.yaml.contains("      - REJECT\n"));
        assert!(out.yaml.contains("      - BlockList\n"));
        assert!(out.yaml.contains("      - REJECT-DROP # drop note\n"));
        assert!(out
            .yaml
            .contains("proxies: [REJECT, BlockList, REJECT-DROP]"));
        // 规则仅按逗号边界精确替换 target 段，不改域名与前缀匹配目标
        assert!(out.yaml.contains("- DOMAIN,Block.example.com,REJECT\n"));
        assert!(out.yaml.contains("- DOMAIN,ads.example.com,BlockList\n"));
        assert!(out
            .yaml
            .contains("- IP-CIDR,1.2.3.0/24,REJECT-DROP,no-resolve\n"));
        assert!(out.yaml.contains("- MATCH,REJECT # fallback\n"));
    }
}
