//! `clash/config.yaml` 通用策略组兼容转换层与动态规则集自动补齐器。
//!
//! 遵循无损行级改写原则：
//! - 绝不重序列化整份 YAML，完整保留注释、缩进与 `# 订阅地址相关` 备份锚点；
//! - 将任意 `type: url-test` 策略组（含经 YAML 锚点 `<<: *All` 继承）原地包壳为
//!   「外层同名 `select` + 内层 `<name>·自动`（`type: url-test`, `hidden: true`）」；
//! - 严格幂等：二次运行字节级一致，绝不重复套娃；
//! - 遇到极复杂嵌套锚点或流式单行对象时保守跳过并输出警告，绝不破坏合法订阅。

use std::collections::{BTreeMap, BTreeSet};

/// 内部自动优选子组后缀。
pub const AUTO_INNER_SUFFIX: &str = "·自动";
/// 内部自动优选子组行尾标记注释。
pub const AUTO_INNER_MARKER: &str = "# helm-auto-inner";
/// 动态直连规则集名称。
pub const DYNAMIC_DIRECT_PROVIDER: &str = "动态直连";
/// 动态代理规则集名称。
pub const DYNAMIC_PROXY_PROVIDER: &str = "动态代理";
/// 永久直连规则集名称（U4 永久保存）。
pub const PERMANENT_DIRECT_PROVIDER: &str = "永久直连";
/// 永久代理规则集名称（U4 永久保存）。
pub const PERMANENT_PROXY_PROVIDER: &str = "永久代理";

const MAX_ANCHOR_DEPTH: usize = 4;

/// `config.yaml` 规范化处理结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClashNormalizeOutcome {
    pub yaml: String,
    pub wrapped_groups: Vec<String>,
    pub dynamic_rules_injected: bool,
    pub warnings: Vec<String>,
}

/// 组合执行通用策略组兼容转换与动态规则集幂等补齐。
pub fn normalize_clash_config(yaml: &str) -> ClashNormalizeOutcome {
    let group_out = normalize_clash_url_test_groups(yaml);
    let rule_out = ensure_dynamic_rules_in_clash_yaml(&group_out.yaml);

    let mut warnings = group_out.warnings;
    warnings.extend(rule_out.warnings);

    ClashNormalizeOutcome {
        yaml: rule_out.yaml,
        wrapped_groups: group_out.wrapped_groups,
        dynamic_rules_injected: rule_out.dynamic_rules_injected,
        warnings,
    }
}

/// 将 `proxy-groups:` 中尚未包壳的 `type: url-test` 策略组原地拆分为「外层 `select` + 内层 `url-test`」。
pub fn normalize_clash_url_test_groups(yaml: &str) -> ClashNormalizeOutcome {
    let eol = detect_eol(yaml);
    let ends_with_newline = yaml.ends_with('\n');
    let lines: Vec<&str> = yaml.lines().collect();

    let anchors = collect_anchors(&lines);
    let Some((pg_header_idx, pg_end_idx)) = find_top_level_section(&lines, "proxy-groups") else {
        return ClashNormalizeOutcome {
            yaml: yaml.to_string(),
            wrapped_groups: Vec::new(),
            dynamic_rules_injected: false,
            warnings: Vec::new(),
        };
    };

    let section_lines = &lines[pg_header_idx + 1..pg_end_idx];
    let items = split_sequence_items(section_lines);
    if items.is_empty() {
        return ClashNormalizeOutcome {
            yaml: yaml.to_string(),
            wrapped_groups: Vec::new(),
            dynamic_rules_injected: false,
            warnings: Vec::new(),
        };
    }

    let mut existing_names = BTreeSet::new();
    for item in &items {
        if let Some(name) = extract_group_name(item.lines) {
            existing_names.insert(name);
        }
    }

    let mut wrapped_groups = Vec::new();
    let mut warnings = Vec::new();
    let mut rendered_section: Vec<String> = Vec::with_capacity(section_lines.len() + 16);

    // 保留 `proxy-groups:` 与首个列表项之间的前导空行/注释
    for line in &section_lines[..items[0].start] {
        rendered_section.push((*line).to_string());
    }

    for (idx, item) in items.iter().enumerate() {
        let next_start = items
            .get(idx + 1)
            .map(|n| n.start)
            .unwrap_or(section_lines.len());
        let trailing_lines = &section_lines[item.end..next_start];

        match maybe_wrap_group_item(item, &anchors, &existing_names) {
            WrapDecision::Unchanged => {
                for line in item.lines {
                    rendered_section.push((*line).to_string());
                }
            }
            WrapDecision::SkipWithWarning(w) => {
                warnings.push(w);
                for line in item.lines {
                    rendered_section.push((*line).to_string());
                }
            }
            WrapDecision::Wrapped { name, lines: out } => {
                wrapped_groups.push(name);
                rendered_section.extend(out);
            }
        }

        for line in trailing_lines {
            rendered_section.push((*line).to_string());
        }
    }

    if wrapped_groups.is_empty() {
        return ClashNormalizeOutcome {
            yaml: yaml.to_string(),
            wrapped_groups,
            dynamic_rules_injected: false,
            warnings,
        };
    }

    let mut out_lines: Vec<String> = Vec::with_capacity(lines.len() + 32);
    for line in &lines[..=pg_header_idx] {
        out_lines.push((*line).to_string());
    }
    out_lines.extend(rendered_section);
    for line in &lines[pg_end_idx..] {
        out_lines.push((*line).to_string());
    }

    let mut rendered = out_lines.join(eol);
    if ends_with_newline {
        rendered.push_str(eol);
    }

    ClashNormalizeOutcome {
        yaml: rendered,
        wrapped_groups,
        dynamic_rules_injected: false,
        warnings,
    }
}

/// 幂等补齐 `rule-providers` 中的「动态直连 / 动态代理 / 永久直连 / 永久代理」与 `rules` 顶部的对应 `RULE-SET` 条目。
pub fn ensure_dynamic_rules_in_clash_yaml(yaml: &str) -> ClashNormalizeOutcome {
    let eol = detect_eol(yaml);
    let ends_with_newline = yaml.ends_with('\n');
    let mut lines: Vec<String> = yaml.lines().map(str::to_string).collect();
    let mut changed = false;

    // 1. 检查并补齐 rule-providers 中的 动态直连 / 动态代理 / 永久直连 / 永久代理
    let (
        has_direct_provider,
        has_proxy_provider,
        has_perm_direct_provider,
        has_perm_proxy_provider,
        rp_entry_indent,
        rp_child_indent,
    ) = {
        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        if let Some((start, end)) = find_top_level_section(&refs, "rule-providers") {
            let block = &refs[start + 1..end];
            let (entry_indent, child_indent) = detect_mapping_indents(block);
            (
                section_has_mapping_key(block, DYNAMIC_DIRECT_PROVIDER),
                section_has_mapping_key(block, DYNAMIC_PROXY_PROVIDER),
                section_has_mapping_key(block, PERMANENT_DIRECT_PROVIDER),
                section_has_mapping_key(block, PERMANENT_PROXY_PROVIDER),
                entry_indent,
                child_indent,
            )
        } else {
            (
                false,
                false,
                false,
                false,
                "  ".to_string(),
                "    ".to_string(),
            )
        }
    };

    if !has_direct_provider
        || !has_proxy_provider
        || !has_perm_direct_provider
        || !has_perm_proxy_provider
    {
        let mut to_insert = Vec::new();
        if !has_direct_provider {
            to_insert.extend([
                format!("{rp_entry_indent}{DYNAMIC_DIRECT_PROVIDER}:"),
                format!("{rp_child_indent}type: file"),
                format!("{rp_child_indent}behavior: classical"),
                format!("{rp_child_indent}format: text"),
                format!("{rp_child_indent}path: ./etc/dynamic_direct.list"),
            ]);
        }
        if !has_proxy_provider {
            to_insert.extend([
                format!("{rp_entry_indent}{DYNAMIC_PROXY_PROVIDER}:"),
                format!("{rp_child_indent}type: file"),
                format!("{rp_child_indent}behavior: classical"),
                format!("{rp_child_indent}format: text"),
                format!("{rp_child_indent}path: ./etc/dynamic_proxy.list"),
            ]);
        }
        if !has_perm_direct_provider {
            to_insert.extend([
                format!("{rp_entry_indent}{PERMANENT_DIRECT_PROVIDER}:"),
                format!("{rp_child_indent}type: file"),
                format!("{rp_child_indent}behavior: classical"),
                format!("{rp_child_indent}format: text"),
                format!("{rp_child_indent}path: ./etc/permanent_direct.list"),
            ]);
        }
        if !has_perm_proxy_provider {
            to_insert.extend([
                format!("{rp_entry_indent}{PERMANENT_PROXY_PROVIDER}:"),
                format!("{rp_child_indent}type: file"),
                format!("{rp_child_indent}behavior: classical"),
                format!("{rp_child_indent}format: text"),
                format!("{rp_child_indent}path: ./etc/permanent_proxy.list"),
            ]);
        }

        let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
        if let Some((rp_start, _rp_end)) = find_top_level_section(&refs, "rule-providers") {
            let trimmed_header = strip_inline_comment(&lines[rp_start]).trim();
            if trimmed_header != "rule-providers:" {
                let comment = extract_trailing_comment(&lines[rp_start]);
                lines[rp_start] = format!("rule-providers:{comment}");
            }
            let insert_at = rp_start + 1;
            lines.splice(insert_at..insert_at, to_insert);
        } else if let Some((rules_start, _)) = find_top_level_section(&refs, "rules") {
            let mut block = Vec::with_capacity(to_insert.len() + 1);
            block.push("rule-providers:".to_string());
            block.extend(to_insert);
            lines.splice(rules_start..rules_start, block);
        } else {
            lines.push("rule-providers:".to_string());
            lines.extend(to_insert);
        }
        changed = true;
    }

    // 2. 检查并补齐 rules 顶部的 动态直连 / 动态代理 与 永久直连 / 永久代理（分层优先：动态 > 永久 > 自定义）
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    if let Some((rules_start, rules_end)) = find_top_level_section(&refs, "rules") {
        let rules_block = &refs[rules_start + 1..rules_end];
        let has_direct_rule = rules_block
            .iter()
            .any(|l| rule_line_matches_provider(l, DYNAMIC_DIRECT_PROVIDER));
        let has_proxy_rule = rules_block
            .iter()
            .any(|l| rule_line_matches_provider(l, DYNAMIC_PROXY_PROVIDER));
        let has_perm_direct_rule = rules_block
            .iter()
            .any(|l| rule_line_matches_provider(l, PERMANENT_DIRECT_PROVIDER));
        let has_perm_proxy_rule = rules_block
            .iter()
            .any(|l| rule_line_matches_provider(l, PERMANENT_PROXY_PROVIDER));

        if !has_direct_rule || !has_proxy_rule || !has_perm_direct_rule || !has_perm_proxy_rule {
            let direct_target = infer_direct_target(&refs);
            let proxy_target = infer_primary_proxy_target(&refs);
            let indent = detect_rules_indent(rules_block);

            // 定位顶部 DNS 规则之后的位置（动态规则锚点）
            let mut dyn_rel_pos = 0usize;
            while dyn_rel_pos < rules_block.len() {
                let trimmed = rules_block[dyn_rel_pos].trim();
                if trimmed.is_empty() || trimmed.starts_with('#') || is_top_dns_rule(trimmed) {
                    dyn_rel_pos += 1;
                    continue;
                }
                break;
            }

            let mut dyn_insert = Vec::new();
            if !has_direct_rule {
                dyn_insert.push(format!(
                    "{indent}- RULE-SET,{DYNAMIC_DIRECT_PROVIDER},{direct_target}"
                ));
            }
            if !has_proxy_rule {
                dyn_insert.push(format!(
                    "{indent}- RULE-SET,{DYNAMIC_PROXY_PROVIDER},{proxy_target}"
                ));
            }
            if !dyn_insert.is_empty() {
                let insert_at = rules_start + 1 + dyn_rel_pos;
                lines.splice(insert_at..insert_at, dyn_insert);
                changed = true;
            }

            // 重新定位永久规则插入点：紧跟所有动态规则之后、自定义规则之前
            if !has_perm_direct_rule || !has_perm_proxy_rule {
                let refs_after: Vec<&str> = lines.iter().map(String::as_str).collect();
                if let Some((rs2, re2)) = find_top_level_section(&refs_after, "rules") {
                    let block2 = &refs_after[rs2 + 1..re2];
                    let mut perm_rel_pos = 0usize;
                    let mut last_dyn_idx: Option<usize> = None;
                    for (idx, line) in block2.iter().enumerate() {
                        if rule_line_matches_provider(line, DYNAMIC_DIRECT_PROVIDER)
                            || rule_line_matches_provider(line, DYNAMIC_PROXY_PROVIDER)
                        {
                            last_dyn_idx = Some(idx);
                        }
                    }
                    if let Some(last_idx) = last_dyn_idx {
                        perm_rel_pos = last_idx + 1;
                    } else {
                        while perm_rel_pos < block2.len() {
                            let trimmed = block2[perm_rel_pos].trim();
                            if trimmed.is_empty()
                                || trimmed.starts_with('#')
                                || is_top_dns_rule(trimmed)
                            {
                                perm_rel_pos += 1;
                                continue;
                            }
                            break;
                        }
                    }

                    let mut perm_insert = Vec::new();
                    if !has_perm_direct_rule {
                        perm_insert.push(format!(
                            "{indent}- RULE-SET,{PERMANENT_DIRECT_PROVIDER},{direct_target}"
                        ));
                    }
                    if !has_perm_proxy_rule {
                        perm_insert.push(format!(
                            "{indent}- RULE-SET,{PERMANENT_PROXY_PROVIDER},{proxy_target}"
                        ));
                    }
                    let insert_at = rs2 + 1 + perm_rel_pos;
                    lines.splice(insert_at..insert_at, perm_insert);
                    changed = true;
                }
            }
        }
    }

    if !changed {
        return ClashNormalizeOutcome {
            yaml: yaml.to_string(),
            wrapped_groups: Vec::new(),
            dynamic_rules_injected: false,
            warnings: Vec::new(),
        };
    }

    let mut rendered = lines.join(eol);
    if ends_with_newline {
        rendered.push_str(eol);
    }

    ClashNormalizeOutcome {
        yaml: rendered,
        wrapped_groups: Vec::new(),
        dynamic_rules_injected: true,
        warnings: Vec::new(),
    }
}

/// 无损行级同步 `clash/config.yaml` 中顶层 `tun:` 区块的 `enable` 与 `device` 字段。
///
/// 返回 `(新 yaml, 是否发生变化)`；严格幂等，绝不重序列化整份 YAML，完整保留注释、订阅块与个人规则。
pub fn sync_tun_in_clash_yaml(yaml: &str, enable: bool, device: &str) -> (String, bool) {
    let eol = detect_eol(yaml);
    let ends_with_newline = yaml.ends_with('\n');
    let mut lines: Vec<String> = yaml.lines().map(str::to_string).collect();
    let refs: Vec<&str> = lines.iter().map(String::as_str).collect();
    let enable_str = if enable { "true" } else { "false" };
    let device_trimmed = device.trim();

    if let Some((tun_start, tun_end)) = find_top_level_section(&refs, "tun") {
        let mut changed = false;
        let mut enable_idx: Option<usize> = None;
        let mut device_idx: Option<usize> = None;
        let mut child_indent: Option<usize> = None;

        for (idx, line) in lines.iter().enumerate().take(tun_end).skip(tun_start + 1) {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let indent = leading_spaces(line);
            if indent == 0 {
                break;
            }
            let base = *child_indent.get_or_insert(indent);
            if indent != base {
                continue;
            }
            if let Some((k, _)) = trimmed.split_once(':') {
                let key = k.trim();
                if key == "enable" && enable_idx.is_none() {
                    enable_idx = Some(idx);
                } else if key == "device" && device_idx.is_none() {
                    device_idx = Some(idx);
                }
            }
        }

        let indent_str = " ".repeat(child_indent.unwrap_or(2));

        if let Some(idx) = enable_idx {
            let cur_val = extract_scalar_value(&lines[idx]).unwrap_or_default();
            if !cur_val.eq_ignore_ascii_case(enable_str) {
                let comment = extract_trailing_comment(&lines[idx]);
                lines[idx] = format!("{indent_str}enable: {enable_str}{comment}");
                changed = true;
            }
        } else {
            lines.insert(tun_start + 1, format!("{indent_str}enable: {enable_str}"));
            if let Some(ref mut d_idx) = device_idx {
                *d_idx += 1;
            }
            changed = true;
        }

        if enable && !device_trimmed.is_empty() {
            if let Some(idx) = device_idx {
                let cur_val = extract_scalar_value(&lines[idx]).unwrap_or_default();
                if cur_val != device_trimmed {
                    let comment = extract_trailing_comment(&lines[idx]);
                    lines[idx] = format!(
                        "{indent_str}device: {}{comment}",
                        format_yaml_scalar(device_trimmed)
                    );
                    changed = true;
                }
            } else {
                let insert_at = enable_idx.map(|i| i + 1).unwrap_or(tun_start + 2);
                lines.insert(
                    insert_at,
                    format!("{indent_str}device: {}", format_yaml_scalar(device_trimmed)),
                );
                changed = true;
            }
        }

        if !changed {
            return (yaml.to_string(), false);
        }

        let mut rendered = lines.join(eol);
        if ends_with_newline {
            rendered.push_str(eol);
        }
        return (rendered, true);
    }

    // 原始配置无 `tun:` 节：关闭时无需修改；开启时插入最小化 `tun:` 节
    if !enable {
        return (yaml.to_string(), false);
    }

    let dev = if device_trimmed.is_empty() {
        "Meta"
    } else {
        device_trimmed
    };
    let tun_block = vec![
        "tun:".to_string(),
        "  enable: true".to_string(),
        format!("  device: {}", format_yaml_scalar(dev)),
        "  stack: gvisor".to_string(),
        "  dns-hijack:".to_string(),
        "    - any:53".to_string(),
        "    - tcp://any:53".to_string(),
        "  auto-route: true".to_string(),
        "  auto-redirect: false".to_string(),
        "  auto-detect-interface: true".to_string(),
    ];

    if let Some((dns_start, _)) = find_top_level_section(&refs, "dns") {
        lines.splice(dns_start..dns_start, tun_block);
    } else {
        lines.extend(tun_block);
    }

    let mut rendered = lines.join(eol);
    if ends_with_newline || yaml.is_empty() {
        rendered.push_str(eol);
    }
    (rendered, true)
}

fn extract_trailing_comment(line: &str) -> String {
    let prefix = strip_inline_comment(line);
    if prefix.len() < line.len() {
        let trimmed_prefix_end = prefix.trim_end().len();
        line[trimmed_prefix_end..].to_string()
    } else {
        String::new()
    }
}

#[derive(Debug, Clone)]
struct AnchorDef {
    explicit_type: Option<String>,
    merges: Vec<String>,
    fields: Vec<FieldBlock>,
}

#[derive(Debug, Clone)]
struct FieldBlock {
    key: String,
    lines: Vec<String>,
}

#[derive(Debug, Clone, Copy)]
struct SeqItem<'a> {
    start: usize,
    end: usize,
    indent: usize,
    lines: &'a [&'a str],
}

enum WrapDecision {
    Unchanged,
    SkipWithWarning(String),
    Wrapped { name: String, lines: Vec<String> },
}

fn maybe_wrap_group_item(
    item: &SeqItem<'_>,
    anchors: &BTreeMap<String, AnchorDef>,
    existing_names: &BTreeSet<String>,
) -> WrapDecision {
    let first = item.lines.first().copied().unwrap_or("");
    let after_dash = first.trim_start().strip_prefix('-').unwrap_or("").trim();
    if after_dash.starts_with('{') {
        if after_dash.contains("url-test") {
            return WrapDecision::SkipWithWarning(
                "检测到流式单行 url-test 策略组，保守跳过自动包壳以保留原始语法".to_string(),
            );
        }
        return WrapDecision::Unchanged;
    }

    let has_inner_marker = item.lines.iter().any(|l| l.contains(AUTO_INNER_MARKER));
    let Some(name) = extract_group_name(item.lines) else {
        return WrapDecision::Unchanged;
    };

    if has_inner_marker || name.ends_with(AUTO_INNER_SUFFIX) {
        return WrapDecision::Unchanged;
    }
    let inner_name = format!("{name}{AUTO_INNER_SUFFIX}");
    if existing_names.contains(&inner_name) {
        return WrapDecision::Unchanged;
    }

    let fields = parse_item_fields(item.lines, item.indent);
    let explicit_type = fields
        .iter()
        .find(|f| f.key == "type")
        .and_then(|f| extract_scalar_value(&f.lines[0]));
    let merges = collect_merge_anchors(&fields);

    let resolved_type = if let Some(t) = explicit_type.clone() {
        Ok(Some(t))
    } else {
        resolve_type_from_merges(&merges, anchors, 0)
    };

    match resolved_type {
        Err(msg) => return WrapDecision::SkipWithWarning(format!("策略组 `{name}` {msg}，已跳过")),
        Ok(Some(t)) if t.eq_ignore_ascii_case("url-test") => {}
        Ok(_) => return WrapDecision::Unchanged,
    }

    let item_indent_str = " ".repeat(item.indent);
    let field_indent_str = " ".repeat(item.indent + 2);
    let quoted_inner = format_yaml_scalar(&inner_name);

    // 1. 构造外层 select 组（保留原组名，首项指向内层自动优选组）
    let mut outer_lines = Vec::new();
    outer_lines.push(format!(
        "{item_indent_str}- name: {}",
        format_yaml_scalar(&name)
    ));
    outer_lines.push(format!("{field_indent_str}type: select"));

    let mut outer_has_proxies = false;
    let mut outer_existing_keys = BTreeSet::new();
    outer_existing_keys.insert("name".to_string());
    outer_existing_keys.insert("type".to_string());

    // 预收集条目自身的显式键名，确保 `<<: *Anchor` 写在显式字段之前时也不会展开已被覆盖的同名键（如重复 `filter:`）
    let explicit_keys: BTreeSet<&str> = fields
        .iter()
        .filter(|f| f.key != "<<")
        .map(|f| f.key.as_str())
        .collect();

    for field in &fields {
        match field.key.as_str() {
            "name" | "type" | "url" | "interval" | "tolerance" | "lazy" | "hidden" => {}
            "proxies" => {
                outer_has_proxies = true;
                outer_existing_keys.insert("proxies".to_string());
                outer_lines.extend(prepend_proxy_to_field(
                    field,
                    &quoted_inner,
                    item.indent + 2,
                ));
            }
            "<<" => {
                // 如果被合并的锚点本身定义了 type: url-test，则仅展开其安全筛选/来源字段，避免污染外层
                let merge_names = extract_anchor_names_from_merge(&field.lines[0]);
                let mut all_safe_to_keep = !merge_names.is_empty();
                for m in &merge_names {
                    if anchor_defines_type(m, anchors, 0) {
                        all_safe_to_keep = false;
                        break;
                    }
                }
                if all_safe_to_keep {
                    outer_lines.extend(reindent_field_lines(&field.lines, item.indent + 2));
                } else {
                    for m in &merge_names {
                        for inherited in collect_safe_outer_fields_from_anchor(m, anchors, 0) {
                            if !explicit_keys.contains(inherited.key.as_str())
                                && outer_existing_keys.insert(inherited.key.clone())
                            {
                                outer_lines.extend(reindent_field_lines(
                                    &inherited.lines,
                                    item.indent + 2,
                                ));
                            }
                        }
                    }
                }
            }
            other => {
                outer_existing_keys.insert(other.to_string());
                outer_lines.extend(reindent_field_lines(&field.lines, item.indent + 2));
            }
        }
    }

    if !outer_has_proxies {
        outer_lines.push(format!("{field_indent_str}proxies:"));
        outer_lines.push(format!("{field_indent_str}  - {quoted_inner}"));
    }

    // 2. 构造内层 url-test 组（<name>·自动 # helm-auto-inner, hidden: true）
    let mut inner_lines = Vec::new();
    inner_lines.push(format!(
        "{item_indent_str}- name: {quoted_inner} {AUTO_INNER_MARKER}"
    ));
    let mut has_hidden = false;
    for field in &fields {
        match field.key.as_str() {
            "name" | "icon" => {}
            "hidden" => {
                has_hidden = true;
                inner_lines.push(format!("{field_indent_str}hidden: true"));
            }
            _ => {
                inner_lines.extend(reindent_field_lines(&field.lines, item.indent + 2));
            }
        }
    }
    if !has_hidden {
        inner_lines.push(format!("{field_indent_str}hidden: true"));
    }

    outer_lines.extend(inner_lines);
    WrapDecision::Wrapped {
        name,
        lines: outer_lines,
    }
}

fn collect_anchors(lines: &[&str]) -> BTreeMap<String, AnchorDef> {
    let mut anchors = BTreeMap::new();
    let mut i = 0usize;
    while i < lines.len() {
        let raw = lines[i];
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            i += 1;
            continue;
        }
        let base_indent = leading_spaces(raw);
        if let Some(anchor_name) = extract_anchor_header(trimmed) {
            let mut end = i + 1;
            while end < lines.len() {
                let candidate = lines[end];
                let c_trim = candidate.trim();
                if c_trim.is_empty() || c_trim.starts_with('#') {
                    end += 1;
                    continue;
                }
                if leading_spaces(candidate) <= base_indent {
                    break;
                }
                end += 1;
            }

            let body = &lines[i + 1..end];
            if let Some(child_indent) = body
                .iter()
                .filter(|l| {
                    let t = l.trim();
                    !t.is_empty() && !t.starts_with('#')
                })
                .map(|l| leading_spaces(l))
                .min()
            {
                let fields = parse_mapping_fields(body, child_indent);
                let explicit_type = fields
                    .iter()
                    .find(|f| f.key == "type")
                    .and_then(|f| extract_scalar_value(&f.lines[0]));
                let merges = collect_merge_anchors(&fields);
                anchors.insert(
                    anchor_name,
                    AnchorDef {
                        explicit_type,
                        merges,
                        fields,
                    },
                );
            }
            i = end;
            continue;
        }
        i += 1;
    }
    anchors
}

fn extract_anchor_header(trimmed: &str) -> Option<String> {
    let (_key, rest) = trimmed.split_once(':')?;
    let val = strip_inline_comment(rest).trim();
    let anchor = val.strip_prefix('&')?;
    let name = anchor.split_whitespace().next()?;
    if name.is_empty() || name.contains('{') || name.contains('[') {
        return None;
    }
    Some(name.to_string())
}

fn resolve_type_from_merges(
    merges: &[String],
    anchors: &BTreeMap<String, AnchorDef>,
    depth: usize,
) -> Result<Option<String>, String> {
    if depth >= MAX_ANCHOR_DEPTH {
        return Err("锚点继承层级过深或存在循环引用".to_string());
    }
    for anchor_name in merges {
        let Some(def) = anchors.get(anchor_name) else {
            continue;
        };
        if let Some(t) = &def.explicit_type {
            return Ok(Some(t.clone()));
        }
        if !def.merges.is_empty() {
            if let Some(t) = resolve_type_from_merges(&def.merges, anchors, depth + 1)? {
                return Ok(Some(t));
            }
        }
    }
    Ok(None)
}

fn anchor_defines_type(
    anchor_name: &str,
    anchors: &BTreeMap<String, AnchorDef>,
    depth: usize,
) -> bool {
    if depth >= MAX_ANCHOR_DEPTH {
        return true;
    }
    let Some(def) = anchors.get(anchor_name) else {
        return false;
    };
    if def.explicit_type.is_some() {
        return true;
    }
    def.merges
        .iter()
        .any(|m| anchor_defines_type(m, anchors, depth + 1))
}

fn collect_safe_outer_fields_from_anchor(
    anchor_name: &str,
    anchors: &BTreeMap<String, AnchorDef>,
    depth: usize,
) -> Vec<FieldBlock> {
    if depth >= MAX_ANCHOR_DEPTH {
        return Vec::new();
    }
    let Some(def) = anchors.get(anchor_name) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for field in &def.fields {
        if matches!(
            field.key.as_str(),
            "use"
                | "filter"
                | "exclude-filter"
                | "include-all"
                | "include-all-proxies"
                | "include-all-providers"
        ) {
            out.push(field.clone());
        }
    }
    for nested in &def.merges {
        out.extend(collect_safe_outer_fields_from_anchor(
            nested,
            anchors,
            depth + 1,
        ));
    }
    out
}

fn find_top_level_section(lines: &[&str], key: &str) -> Option<(usize, usize)> {
    let mut start = None;
    let prefix = format!("{key}:");
    for (i, line) in lines.iter().enumerate() {
        if line.starts_with(' ') || line.starts_with('\t') {
            continue;
        }
        let trimmed = strip_inline_comment(line).trim();
        if trimmed == prefix {
            start = Some(i);
            break;
        }
        if let Some(rest) = trimmed.strip_prefix(&prefix) {
            let val = rest.trim();
            if val == "{}" || val == "[]" {
                start = Some(i);
                break;
            }
        }
    }
    let start_idx = start?;
    let mut end_idx = lines.len();
    for (i, line) in lines.iter().enumerate().skip(start_idx + 1) {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if !line.starts_with(' ') && !line.starts_with('\t') {
            end_idx = i;
            break;
        }
    }
    Some((start_idx, end_idx))
}

fn split_sequence_items<'a>(section_lines: &'a [&'a str]) -> Vec<SeqItem<'a>> {
    let item_indent = section_lines
        .iter()
        .filter_map(|line| {
            let trimmed = line.trim_start();
            if trimmed.starts_with("- ") || trimmed == "-" {
                Some(leading_spaces(line))
            } else {
                None
            }
        })
        .min();

    let Some(indent) = item_indent else {
        return Vec::new();
    };

    let mut starts = Vec::new();
    for (idx, line) in section_lines.iter().enumerate() {
        let trimmed = line.trim_start();
        if leading_spaces(line) == indent && (trimmed.starts_with("- ") || trimmed == "-") {
            starts.push(idx);
        }
    }

    let mut items = Vec::with_capacity(starts.len());
    for (i, &start) in starts.iter().enumerate() {
        let raw_end = starts.get(i + 1).copied().unwrap_or(section_lines.len());
        // 剥离项尾部紧跟的注释/空行，避免注释归属错乱
        let mut end = raw_end;
        while end > start + 1 {
            let t = section_lines[end - 1].trim();
            if t.is_empty() || t.starts_with('#') {
                end -= 1;
            } else {
                break;
            }
        }
        items.push(SeqItem {
            start,
            end,
            indent,
            lines: &section_lines[start..end],
        });
    }
    items
}

fn parse_item_fields(item_lines: &[&str], item_indent: usize) -> Vec<FieldBlock> {
    let mut normalized: Vec<String> = Vec::with_capacity(item_lines.len());
    for (idx, &raw) in item_lines.iter().enumerate() {
        if idx == 0 {
            let trimmed = raw.trim_start();
            if let Some(after_dash) = trimmed.strip_prefix("- ") {
                normalized.push(format!("{}{}", " ".repeat(item_indent + 2), after_dash));
            }
        } else {
            normalized.push(raw.to_string());
        }
    }
    let refs: Vec<&str> = normalized.iter().map(String::as_str).collect();
    let field_indent = refs
        .iter()
        .filter(|l| {
            let t = l.trim();
            !t.is_empty() && !t.starts_with('#')
        })
        .map(|l| leading_spaces(l))
        .min()
        .unwrap_or(item_indent + 2);
    parse_mapping_fields(&refs, field_indent)
}

fn parse_mapping_fields(lines: &[&str], field_indent: usize) -> Vec<FieldBlock> {
    let mut fields: Vec<FieldBlock> = Vec::new();
    for &line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            if let Some(last) = fields.last_mut() {
                last.lines.push(line.to_string());
            }
            continue;
        }
        let indent = leading_spaces(line);
        if indent == field_indent && !trimmed.starts_with('-') {
            if let Some((k, _)) = trimmed.split_once(':') {
                fields.push(FieldBlock {
                    key: k.trim().to_string(),
                    lines: vec![line.to_string()],
                });
                continue;
            }
        }
        if let Some(last) = fields.last_mut() {
            last.lines.push(line.to_string());
        }
    }
    fields
}

fn collect_merge_anchors(fields: &[FieldBlock]) -> Vec<String> {
    let mut out = Vec::new();
    for f in fields {
        if f.key == "<<" {
            out.extend(extract_anchor_names_from_merge(&f.lines[0]));
        }
    }
    out
}

fn extract_anchor_names_from_merge(line: &str) -> Vec<String> {
    let Some((_, rest)) = line.split_once(':') else {
        return Vec::new();
    };
    let val = strip_inline_comment(rest).trim();
    if let Some(inner) = val.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        inner
            .split(',')
            .filter_map(|part| part.trim().strip_prefix('*').map(str::to_string))
            .collect()
    } else if let Some(single) = val.strip_prefix('*') {
        vec![single.trim().to_string()]
    } else {
        Vec::new()
    }
}

fn extract_group_name(item_lines: &[&str]) -> Option<String> {
    for (idx, &line) in item_lines.iter().enumerate() {
        let candidate = if idx == 0 {
            line.trim_start()
                .strip_prefix("- ")
                .unwrap_or(line.trim_start())
        } else {
            line.trim_start()
        };
        if let Some((k, _)) = candidate.split_once(':') {
            if k.trim() == "name" {
                return extract_scalar_value(candidate);
            }
        }
    }
    None
}

fn extract_scalar_value(line: &str) -> Option<String> {
    let (_, raw_v) = line.split_once(':')?;
    let cleaned = strip_inline_comment(raw_v).trim();
    if cleaned.is_empty() {
        return None;
    }
    let unquoted = cleaned
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| {
            cleaned
                .strip_prefix('\'')
                .and_then(|s| s.strip_suffix('\''))
        })
        .unwrap_or(cleaned);
    Some(unquoted.to_string())
}

fn prepend_proxy_to_field(
    field: &FieldBlock,
    quoted_inner: &str,
    target_indent: usize,
) -> Vec<String> {
    let first = &field.lines[0];
    let indent_str = " ".repeat(target_indent);
    if let Some((_, raw_v)) = first.split_once(':') {
        let val = strip_inline_comment(raw_v).trim();
        if let Some(inner) = val.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            let trimmed_inner = inner.trim();
            if trimmed_inner.is_empty() {
                return vec![format!("{indent_str}proxies: [{quoted_inner}]")];
            }
            return vec![format!(
                "{indent_str}proxies: [{quoted_inner}, {trimmed_inner}]"
            )];
        }
    }

    let reindented = reindent_field_lines(&field.lines, target_indent);
    let mut out = Vec::with_capacity(reindented.len() + 1);
    if let Some(header) = reindented.first() {
        out.push(header.clone());
    } else {
        out.push(format!("{indent_str}proxies:"));
    }
    // 对齐原有子列表缩进（默认 +2）
    let child_indent = reindented
        .iter()
        .skip(1)
        .find(|l| l.trim_start().starts_with('-'))
        .map(|l| leading_spaces(l))
        .unwrap_or(target_indent + 2);
    out.push(format!("{}- {quoted_inner}", " ".repeat(child_indent)));
    out.extend(reindented.into_iter().skip(1));
    out
}

fn reindent_field_lines(lines: &[String], target_indent: usize) -> Vec<String> {
    let Some(first) = lines.first() else {
        return Vec::new();
    };
    let orig_indent = leading_spaces(first);
    lines
        .iter()
        .map(|line| {
            if line.trim().is_empty() {
                String::new()
            } else {
                let cur = leading_spaces(line);
                let rel = cur.saturating_sub(orig_indent);
                format!("{}{}", " ".repeat(target_indent + rel), line.trim_start())
            }
        })
        .collect()
}

fn format_yaml_scalar(s: &str) -> String {
    let needs_quote = s.is_empty()
        || s.contains(": ")
        || s.contains(" #")
        || s.starts_with([
            '"', '\'', '[', '{', '&', '*', '!', '|', '>', '%', '@', '`', '-', '?',
        ])
        || s.ends_with(':');
    if needs_quote {
        let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
        format!("\"{escaped}\"")
    } else {
        s.to_string()
    }
}

fn section_has_mapping_key(section_lines: &[&str], key: &str) -> bool {
    let target = format!("{key}:");
    section_lines.iter().any(|line| {
        let trimmed = strip_inline_comment(line).trim();
        trimmed == target || trimmed.starts_with(&format!("{key}: "))
    })
}

fn rule_line_matches_provider(line: &str, provider: &str) -> bool {
    let trimmed = strip_inline_comment(line).trim();
    let Some(rest) = trimmed.strip_prefix("- ") else {
        return false;
    };
    let rule = rest.trim().trim_matches(['"', '\'']);
    rule.starts_with(&format!("RULE-SET,{provider},"))
}

fn is_top_dns_rule(trimmed: &str) -> bool {
    let Some(rest) = trimmed.strip_prefix("- ") else {
        return false;
    };
    let rule = rest.trim().trim_matches(['"', '\'']);
    rule.starts_with("DST-PORT,53,") || rule.starts_with("DST-PORT,853,")
}

fn detect_rules_indent(rules_block: &[&str]) -> String {
    for line in rules_block {
        let trimmed = line.trim_start();
        if trimmed.starts_with("- ") {
            return " ".repeat(leading_spaces(line));
        }
    }
    "  ".to_string()
}

fn detect_mapping_indents(block: &[&str]) -> (String, String) {
    let mut entry_indent: Option<usize> = None;
    let mut child_indent: Option<usize> = None;
    for line in block {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = leading_spaces(line);
        if indent == 0 {
            continue;
        }
        match entry_indent {
            None => entry_indent = Some(indent),
            Some(base) if indent < base => {
                child_indent = Some(base);
                entry_indent = Some(indent);
            }
            Some(base) if indent > base && child_indent.is_none() => {
                child_indent = Some(indent);
                break;
            }
            _ => {}
        }
    }
    let base = entry_indent.unwrap_or(2);
    let child = child_indent.unwrap_or(base + 2);
    (" ".repeat(base), " ".repeat(child))
}

fn infer_direct_target(lines: &[&str]) -> String {
    if lines.iter().any(|l| l.contains("🌐 本机·本地直连")) {
        "🌐 本机·本地直连".to_string()
    } else {
        "DIRECT".to_string()
    }
}

fn infer_primary_proxy_target(lines: &[&str]) -> String {
    let Some((pg_start, pg_end)) = find_top_level_section(lines, "proxy-groups") else {
        return "PROXY".to_string();
    };
    let items = split_sequence_items(&lines[pg_start + 1..pg_end]);
    let mut select_names = Vec::new();
    let mut all_names = Vec::new();

    for item in &items {
        if let Some(name) = extract_group_name(item.lines) {
            all_names.push(name.clone());
            let fields = parse_item_fields(item.lines, item.indent);
            let is_select = fields
                .iter()
                .find(|f| f.key == "type")
                .and_then(|f| extract_scalar_value(&f.lines[0]))
                .is_some_and(|t| t.eq_ignore_ascii_case("select"));
            if is_select {
                select_names.push(name);
            }
        }
    }

    const PREFERRED: &[&str] = &[
        "总模式",
        "TotalMode",
        "Total Mode",
        "🚀 节点选择",
        "节点选择",
        "Proxy",
        "PROXY",
    ];
    for cand in PREFERRED {
        if all_names.iter().any(|n| n == cand) {
            return (*cand).to_string();
        }
    }
    if let Some(first_select) = select_names.into_iter().next() {
        return first_select;
    }
    "PROXY".to_string()
}

fn detect_eol(text: &str) -> &'static str {
    if text.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    }
}

fn leading_spaces(line: &str) -> usize {
    line.bytes().take_while(|&b| b == b' ').count()
}

fn strip_inline_comment(raw: &str) -> &str {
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

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn repo_v81_template_keeps_regions_and_is_idempotent() {
        let yaml_path =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../helm/clash/config.yaml");
        let original = std::fs::read_to_string(&yaml_path).expect("应能读取仓库 config.yaml");

        // 新模板中 6 个地区组已是外层 select + 内层 url-test，且动态规则集已就位
        let first = normalize_clash_config(&original);
        assert!(
            !first.dynamic_rules_injected,
            "新版模板不应重复注入动态规则集"
        );
        // 6 个地区组不应被再次包壳
        for region in [
            "ALL·日本地区",
            "ALL·中国台湾",
            "ALL·香港地区",
            "ALL·美国地区",
            "ALL·狮城地区",
            "ALL·其它地区",
        ] {
            assert!(
                !first.wrapped_groups.iter().any(|g| g == region),
                "已拆分的地区组 `{region}` 不得重复套娃"
            );
        }
        // ALL·延迟最低 本身为 url-test，首次转换会被包壳；第二次必须严格字节级幂等
        assert_eq!(first.wrapped_groups, vec!["ALL·延迟最低"]);

        let second = normalize_clash_config(&first.yaml);
        assert!(second.wrapped_groups.is_empty());
        assert!(!second.dynamic_rules_injected);
        assert_eq!(second.yaml, first.yaml, "二次转换必须字节级一致");
    }

    #[test]
    fn wraps_legacy_anchor_url_test_region_groups_idempotently() {
        let legacy = "\
All: &All
  type: url-test
  use:
    - \"1.主要地址\"
proxy-groups:
  - name: 总模式
    type: select
    proxies:
      - ALL·日本地区
  - name: ALL·日本地区
    icon: \"https://example.invalid/jp.svg\"
    filter: \"(?i)(jp|日本)\"
    <<: *All
rule-providers:
  自定义规则:
    type: file
    behavior: classical
    format: text
    path: ./etc/自定义规则.list
rules:
  - DST-PORT,53,🌐 DNS_Hijack
  - MATCH,总模式
";
        let once = normalize_clash_config(legacy);
        assert_eq!(once.wrapped_groups, vec!["ALL·日本地区"]);
        assert!(once.dynamic_rules_injected);
        assert!(once.yaml.contains("- name: ALL·日本地区\n    type: select"));
        assert!(once.yaml.contains("- ALL·日本地区·自动"));
        assert!(once
            .yaml
            .contains("- name: ALL·日本地区·自动 # helm-auto-inner"));
        assert!(once.yaml.contains("hidden: true"));
        assert!(once.yaml.contains("动态直连:"));
        assert!(once.yaml.contains("- RULE-SET,动态直连,DIRECT"));
        assert!(once.yaml.contains("- RULE-SET,动态代理,总模式"));

        let twice = normalize_clash_config(&once.yaml);
        assert!(twice.wrapped_groups.is_empty());
        assert!(!twice.dynamic_rules_injected);
        assert_eq!(twice.yaml, once.yaml);
    }

    #[test]
    fn wraps_third_party_airport_config_with_explicit_proxies_and_no_rule_providers() {
        let third_party = "\
mixed-port: 7890
proxy-groups:
  - name: 🚀 节点选择
    type: select
    proxies:
      - 🇭🇰 香港节点
      - DIRECT
  - name: 🇭🇰 香港节点
    type: url-test
    url: http://www.gstatic.com/generate_204
    interval: 300
    proxies:
      - 香港 01
      - 香港 02
rules:
  - MATCH,🚀 节点选择
";
        let once = normalize_clash_config(third_party);
        assert_eq!(once.wrapped_groups, vec!["🇭🇰 香港节点"]);
        assert!(once.dynamic_rules_injected);
        assert!(once.yaml.contains("rule-providers:\n  动态直连:"));
        assert!(once.yaml.contains("- RULE-SET,动态直连,DIRECT"));
        assert!(once.yaml.contains("- RULE-SET,动态代理,🚀 节点选择"));
        assert!(once
            .yaml
            .contains("proxies:\n      - 🇭🇰 香港节点·自动\n      - 香港 01\n      - 香港 02"));

        let twice = normalize_clash_config(&once.yaml);
        assert_eq!(twice.yaml, once.yaml);
    }

    #[test]
    fn skips_cyclic_anchors_and_inline_flow_groups_safely() {
        let tricky = "\
A: &A
  <<: *B
B: &B
  <<: *A
proxy-groups:
  - {name: FlowAuto, type: url-test, proxies: [n1]}
  - name: CycleGroup
    <<: *A
rules:
  - RULE-SET,动态直连,DIRECT
  - RULE-SET,动态代理,DIRECT
  - RULE-SET,永久直连,DIRECT
  - RULE-SET,永久代理,DIRECT
rule-providers:
  动态直连:
    type: file
  动态代理:
    type: file
  永久直连:
    type: file
  永久代理:
    type: file
";
        let out = normalize_clash_config(tricky);
        assert!(out.wrapped_groups.is_empty());
        assert_eq!(out.warnings.len(), 2);
        assert_eq!(out.yaml, tricky);
    }

    #[test]
    fn injects_permanent_rules_after_dynamic_and_before_custom() {
        let existing_dyn = "\
proxy-groups:
  - name: 总模式
    type: select
    proxies:
      - DIRECT
rule-providers:
  动态直连:
    path: ./etc/dynamic_direct.list
  动态代理:
    path: ./etc/dynamic_proxy.list
  自定义规则:
    path: ./etc/自定义规则.list
rules:
  - DST-PORT,53,🌐 DNS_Hijack
  - RULE-SET,动态直连,🌐 本机·本地直连
  - RULE-SET,动态代理,总模式
  - RULE-SET,自定义规则,特殊地址
";
        let once = ensure_dynamic_rules_in_clash_yaml(existing_dyn);
        assert!(once.dynamic_rules_injected);
        assert!(once.yaml.contains("永久直连:"));
        assert!(once.yaml.contains("path: ./etc/permanent_direct.list"));
        assert!(once.yaml.contains("永久代理:"));
        assert!(once.yaml.contains("path: ./etc/permanent_proxy.list"));
        let dyn_proxy_pos = once.yaml.find("- RULE-SET,动态代理,总模式").unwrap();
        let perm_direct_pos = once
            .yaml
            .find("- RULE-SET,永久直连,🌐 本机·本地直连")
            .unwrap();
        let perm_proxy_pos = once.yaml.find("- RULE-SET,永久代理,总模式").unwrap();
        let custom_pos = once.yaml.find("- RULE-SET,自定义规则,特殊地址").unwrap();
        assert!(dyn_proxy_pos < perm_direct_pos);
        assert!(perm_direct_pos < perm_proxy_pos);
        assert!(perm_proxy_pos < custom_pos);

        let twice = ensure_dynamic_rules_in_clash_yaml(&once.yaml);
        assert!(!twice.dynamic_rules_injected);
        assert_eq!(twice.yaml, once.yaml);
    }

    #[test]
    fn sync_tun_in_clash_yaml_toggles_updates_device_and_is_idempotent() {
        let base = "\
mixed-port: 7890
tun:
  enable: false # 默认关闭
  device: Meta
  stack: gvisor
dns:
  enable: true
";
        // 1. 启用并保持 device 一致
        let (enabled, changed1) = sync_tun_in_clash_yaml(base, true, "Meta");
        assert!(changed1);
        assert!(enabled.contains("  enable: true # 默认关闭"));
        assert!(enabled.contains("  device: Meta"));

        // 幂等
        let (enabled2, changed2) = sync_tun_in_clash_yaml(&enabled, true, "Meta");
        assert!(!changed2);
        assert_eq!(enabled2, enabled);

        // 2. 更换 device 名称
        let (renamed, changed_dev) = sync_tun_in_clash_yaml(&enabled, true, "HelmTun");
        assert!(changed_dev);
        assert!(renamed.contains("  device: HelmTun"));

        // 3. 关闭 TUN
        let (disabled, changed3) = sync_tun_in_clash_yaml(&enabled, false, "Meta");
        assert!(changed3);
        assert!(disabled.contains("  enable: false # 默认关闭"));
        let (disabled2, changed4) = sync_tun_in_clash_yaml(&disabled, false, "Meta");
        assert!(!changed4);
        assert_eq!(disabled2, disabled);

        // 4. 原配置无 tun 节：关闭不变，开启最小化注入
        let no_tun = "mixed-port: 7890\ndns:\n  enable: true\n";
        let (same, c_off) = sync_tun_in_clash_yaml(no_tun, false, "Meta");
        assert!(!c_off);
        assert_eq!(same, no_tun);

        let (injected, c_on) = sync_tun_in_clash_yaml(no_tun, true, "Meta");
        assert!(c_on);
        assert!(injected.contains("tun:\n  enable: true\n  device: Meta\n"));
        assert!(injected.find("tun:").unwrap() < injected.find("dns:").unwrap());
        let (injected2, c_on2) = sync_tun_in_clash_yaml(&injected, true, "Meta");
        assert!(!c_on2);
        assert_eq!(injected2, injected);
    }

    #[test]
    fn merge_before_explicit_filter_does_not_emit_duplicate_filter_key() {
        let yaml = "\
All: &All
  type: url-test
  filter: \"(?i)(all)\"
  use:
    - \"1.主要地址\"
proxy-groups:
  - name: ALL·日本地区
    <<: *All
    filter: \"(?i)(jp|日本)\"
rule-providers: {}
rules:
  - MATCH,ALL·日本地区
";
        let out = normalize_clash_config(yaml);
        assert_eq!(out.wrapped_groups, vec!["ALL·日本地区"]);
        assert!(out.dynamic_rules_injected);
        // 外层 select 组不得出现重复 filter:，应仅保留显式 filter
        let outer_end = out
            .yaml
            .find("ALL·日本地区·自动 # helm-auto-inner")
            .unwrap();
        let outer_part = &out.yaml[..outer_end];
        assert_eq!(outer_part.matches("filter:").count(), 2); // 1 次在锚点定义，1 次在外层组
        assert!(outer_part.contains("filter: \"(?i)(jp|日本)\""));
        // rule-providers: {} 应原地展开为块映射而非重复生成第二个 rule-providers:
        assert_eq!(out.yaml.matches("rule-providers:").count(), 1);
        assert!(!out.yaml.contains("rule-providers: {}"));
    }
}
