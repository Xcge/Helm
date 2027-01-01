package com.helm.app.data

/**
 * 面向 `config.yaml` 订阅区块与「订阅更新」策略组的纯文本无损读写与脱敏导出工具：
 * - 绝不重序列化整份 YAML，完整保留注释、`&p`/`&A`/`&proxy_fp` 锚点、`filter`、`override` 与 `profile: # ↑` 标记；
 * - 脱敏导出自动替换 `proxy-providers` 中所有 `url:` 字段，防止个人订阅链接外泄。
 */
object SubscriptionSettingsPatcher {
    const val DEFAULT_SUB_PLACEHOLDER = "此处引入您的Clash订阅链接地址"
    const val REDACTED_SUB_PLACEHOLDER = "REDACTED_SUBSCRIPTION_URL"

    private const val PROVIDER_MAIN = "1.主要地址"
    private const val PROVIDER_BACKUP = "2.备用地址"
    private const val PROVIDER_EXTRA = "3.额外地址"

    private val PROVIDER_HEADER_REGEX = Regex("""^(\s*)(["']?)(1\.主要地址|2\.备用地址|3\.额外地址)\2\s*:\s*(?:#.*)?$""")
    private val URL_PREFIX_REGEX = Regex("""^(\s*url\s*:\s*)(.*)$""")

    private data class ParsedYamlUrlLine(
        val prefix: String,
        val rawValue: String,
        val trailing: String,
    )

    data class ParsedSubscriptions(
        val mainUrl: String = "",
        val backupUrl: String = "",
        val extraUrl: String = "",
    )

    /**
     * 引号感知的 YAML `url:` 键值与行尾注释拆分器：
     * - 双引号 / 单引号值内部允许任意 `#` 字符，引号闭合后的空白与 `# ...` 归为 `trailing`；
     * - 无引号标量仅在 `#` 位于首字符或前一位为空白时视作行尾注释，保留 URL 中的 `#fragment`（如 `#MyAirport`）。
     */
    internal fun splitYamlKeyValueAndComment(line: String): Triple<String, String, String>? {
        val m = URL_PREFIX_REGEX.matchEntire(line) ?: return null
        val prefix = m.groupValues[1]
        val rest = m.groupValues[2]
        if (rest.isEmpty()) return Triple(prefix, "", "")

        val (rawValue, trailing) = splitScalarAndComment(rest)
        return Triple(prefix, rawValue, trailing)
    }

    private fun parseUrlLine(line: String): ParsedYamlUrlLine? {
        val (prefix, rawValue, trailing) = splitYamlKeyValueAndComment(line) ?: return null
        return ParsedYamlUrlLine(prefix = prefix, rawValue = rawValue, trailing = trailing)
    }

    private fun splitScalarAndComment(rest: String): Pair<String, String> {
        val first = rest[0]
        if (first == '"') {
            var i = 1
            var escaped = false
            while (i < rest.length) {
                val ch = rest[i]
                if (escaped) {
                    escaped = false
                } else if (ch == '\\') {
                    escaped = true
                } else if (ch == '"') {
                    return rest.substring(0, i + 1) to rest.substring(i + 1)
                }
                i++
            }
            return rest.trimEnd() to rest.substring(rest.trimEnd().length)
        }
        if (first == '\'') {
            var i = 1
            while (i < rest.length) {
                if (rest[i] == '\'') {
                    if (i + 1 < rest.length && rest[i + 1] == '\'') {
                        i += 2
                        continue
                    }
                    return rest.substring(0, i + 1) to rest.substring(i + 1)
                }
                i++
            }
            return rest.trimEnd() to rest.substring(rest.trimEnd().length)
        }

        // 无引号标量：仅当 `#` 位于首字符或紧跟空白字符后才作为 YAML 行尾注释
        var commentStart = -1
        for (i in rest.indices) {
            if (rest[i] == '#' && (i == 0 || rest[i - 1].isWhitespace())) {
                commentStart = i
                break
            }
        }
        return if (commentStart >= 0) {
            val beforeComment = rest.substring(0, commentStart)
            val valuePart = beforeComment.trimEnd()
            val trailingPart = rest.substring(valuePart.length)
            valuePart to trailingPart
        } else {
            val valuePart = rest.trimEnd()
            valuePart to rest.substring(valuePart.length)
        }
    }

    /** 从 `# 订阅地址相关` 区块提取主/备用/额外 3 条订阅链接（占位文案自动转为空字符串）。 */
    fun parseSubscriptionsFromSubBlock(subBlock: String): ParsedSubscriptions {
        var main = ""
        var backup = ""
        var extra = ""
        var currentProvider: String? = null
        var providerIndent = -1
        var providerChildIndent = -1

        for (line in subBlock.lines()) {
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue
            val indent = line.indexOfFirst { !it.isWhitespace() }.let { if (it < 0) 0 else it }

            val headerMatch = PROVIDER_HEADER_REGEX.matchEntire(line)
            if (headerMatch != null) {
                currentProvider = headerMatch.groupValues[3]
                providerIndent = indent
                providerChildIndent = -1
                continue
            }

            if (currentProvider != null && indent <= providerIndent) {
                currentProvider = null
                providerIndent = -1
                providerChildIndent = -1
            }

            if (currentProvider != null) {
                if (providerChildIndent == -1) {
                    providerChildIndent = indent
                }
                // 仅匹配 provider 首级子键缩进的 url:，跳过 health-check.url 等更深层嵌套键
                if (indent == providerChildIndent) {
                    val parsed = parseUrlLine(line)
                    if (parsed != null) {
                        val raw = unquoteYamlScalar(parsed.rawValue.trim())
                        val cleaned = if (raw == DEFAULT_SUB_PLACEHOLDER) "" else raw
                        when (currentProvider) {
                            PROVIDER_MAIN -> main = cleaned
                            PROVIDER_BACKUP -> backup = cleaned
                            PROVIDER_EXTRA -> extra = cleaned
                        }
                        currentProvider = null
                        providerChildIndent = -1
                    }
                }
            }
        }
        return ParsedSubscriptions(mainUrl = main, backupUrl = backup, extraUrl = extra)
    }

    /** 仅原地替换 `# 订阅地址相关` 区块内 3 个 provider 的 `url:` 行，无损保留注释与结构。 */
    fun patchSubscriptionsInSubBlock(
        subBlock: String,
        mainUrl: String,
        backupUrl: String,
        extraUrl: String,
    ): String {
        val eol = if (subBlock.contains("\r\n")) "\r\n" else "\n"
        val endsWithNewline = subBlock.endsWith("\n")
        val normalizedBody = when {
            subBlock.endsWith("\r\n") -> subBlock.dropLast(2)
            subBlock.endsWith("\n") -> subBlock.dropLast(1)
            else -> subBlock
        }
        val lines = normalizedBody.lines().toMutableList()

        val targets = mapOf(
            PROVIDER_MAIN to (mainUrl.trim().ifEmpty { DEFAULT_SUB_PLACEHOLDER }),
            PROVIDER_BACKUP to (backupUrl.trim().ifEmpty { DEFAULT_SUB_PLACEHOLDER }),
            PROVIDER_EXTRA to (extraUrl.trim().ifEmpty { DEFAULT_SUB_PLACEHOLDER }),
        )

        var currentProvider: String? = null
        var providerIndent = -1
        var providerChildIndent = -1

        for (i in lines.indices) {
            val line = lines[i]
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue
            val indent = line.indexOfFirst { !it.isWhitespace() }.let { if (it < 0) 0 else it }

            val headerMatch = PROVIDER_HEADER_REGEX.matchEntire(line)
            if (headerMatch != null) {
                currentProvider = headerMatch.groupValues[3]
                providerIndent = indent
                providerChildIndent = -1
                continue
            }

            if (currentProvider != null && indent <= providerIndent) {
                currentProvider = null
                providerIndent = -1
                providerChildIndent = -1
            }

            if (currentProvider != null) {
                if (providerChildIndent == -1) {
                    providerChildIndent = indent
                }
                if (indent == providerChildIndent) {
                    val parsed = parseUrlLine(line)
                    if (parsed != null) {
                        val replacement = targets[currentProvider] ?: DEFAULT_SUB_PLACEHOLDER
                        lines[i] = "${parsed.prefix}${quoteYamlDouble(replacement)}${parsed.trailing}"
                        currentProvider = null
                        providerChildIndent = -1
                    }
                }
            }
        }

        return buildString {
            append(lines.joinToString(eol))
            if (endsWithNewline) append(eol)
        }
    }

    /** 解析 `proxy-groups` 中「订阅更新」组首选是否走代理（`false` = 直连更新，`true` = 代理更新）。 */
    fun parseSubUpdateViaProxy(clashYaml: String): Boolean {
        val lines = clashYaml.lines()
        val firstProxyIdx = findSubUpdateProxyItemIndices(lines)?.first ?: return false
        val firstVal = lines[firstProxyIdx].trim().removePrefix("-").trim()
        return !firstVal.contains("直连") && !firstVal.equals("DIRECT", ignoreCase = true)
    }

    /** 无损切换「订阅更新」策略组中直连与代理的优先顺序。 */
    fun patchSubUpdateViaProxy(clashYaml: String, viaProxy: Boolean): String {
        val eol = if (clashYaml.contains("\r\n")) "\r\n" else "\n"
        val endsWithNewline = clashYaml.endsWith("\n")
        val normalizedBody = when {
            clashYaml.endsWith("\r\n") -> clashYaml.dropLast(2)
            clashYaml.endsWith("\n") -> clashYaml.dropLast(1)
            else -> clashYaml
        }
        val lines = normalizedBody.lines().toMutableList()
        val pair = findSubUpdateProxyItemIndices(lines) ?: return clashYaml
        val (firstIdx, secondIdx) = pair

        val firstText = lines[firstIdx].trim().removePrefix("-").trim()
        val currentlyViaProxy = !firstText.contains("直连") && !firstText.equals("DIRECT", ignoreCase = true)
        if (currentlyViaProxy != viaProxy) {
            val tmp = lines[firstIdx]
            lines[firstIdx] = lines[secondIdx]
            lines[secondIdx] = tmp
        }

        return buildString {
            append(lines.joinToString(eol))
            if (endsWithNewline) append(eol)
        }
    }

    /** 脱敏导出 `config.yaml`：将 `proxy-providers:` 区块内全部 `url:` 替换为占位符。 */
    fun redactClashSubscriptions(clashYaml: String): String {
        val eol = if (clashYaml.contains("\r\n")) "\r\n" else "\n"
        val endsWithNewline = clashYaml.endsWith("\n")
        val normalizedBody = when {
            clashYaml.endsWith("\r\n") -> clashYaml.dropLast(2)
            clashYaml.endsWith("\n") -> clashYaml.dropLast(1)
            else -> clashYaml
        }
        val lines = normalizedBody.lines().toMutableList()

        var inProviders = false
        var providersIndent = -1
        var providerNameIndent = -1
        var providerChildIndent = -1
        for (i in lines.indices) {
            val line = lines[i]
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue
            val indent = line.indexOfFirst { !it.isWhitespace() }.let { if (it < 0) 0 else it }

            if (!inProviders) {
                if (trimmed.startsWith("proxy-providers:")) {
                    inProviders = true
                    providersIndent = indent
                    providerNameIndent = -1
                    providerChildIndent = -1
                }
                continue
            }

            if (indent <= providersIndent) {
                inProviders = false
                providerNameIndent = -1
                providerChildIndent = -1
                continue
            }

            if (providerNameIndent == -1 || indent <= providerNameIndent) {
                providerNameIndent = indent
                providerChildIndent = -1
                continue
            }

            if (providerChildIndent == -1) {
                providerChildIndent = indent
            }

            if (indent == providerChildIndent) {
                val parsed = parseUrlLine(line)
                if (parsed != null) {
                    lines[i] = "${parsed.prefix}\"$REDACTED_SUB_PLACEHOLDER\"${parsed.trailing}"
                }
            }
        }

        return buildString {
            append(lines.joinToString(eol))
            if (endsWithNewline) append(eol)
        }
    }

    private fun findSubUpdateProxyItemIndices(lines: List<String>): Pair<Int, Int>? {
        var inSubUpdateGroup = false
        var groupIndent = -1
        var inProxiesList = false
        var proxiesIndent = -1
        val itemIndices = mutableListOf<Int>()

        for (i in lines.indices) {
            val line = lines[i]
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue
            val indent = line.indexOfFirst { !it.isWhitespace() }.let { if (it < 0) 0 else it }

            if (!inSubUpdateGroup) {
                if (trimmed == "- name: 订阅更新" || trimmed == "- name: \"订阅更新\"" || trimmed == "- name: '订阅更新'") {
                    inSubUpdateGroup = true
                    groupIndent = indent
                }
                continue
            }

            if (indent < groupIndent || (indent == groupIndent && trimmed.startsWith("- "))) {
                break
            }

            if (!inProxiesList) {
                if (trimmed == "proxies:") {
                    inProxiesList = true
                    proxiesIndent = indent
                }
                continue
            }

            if (indent < proxiesIndent || (indent == proxiesIndent && !trimmed.startsWith("- "))) {
                break
            }
            if (trimmed.startsWith("- ")) {
                itemIndices.add(i)
                if (itemIndices.size == 2) {
                    return itemIndices[0] to itemIndices[1]
                }
            }
        }
        return null
    }

    private fun unquoteYamlScalar(raw: String): String {
        if (raw.length >= 2 && raw.startsWith("\"") && raw.endsWith("\"")) {
            val inner = raw.substring(1, raw.length - 1)
            val sb = StringBuilder(inner.length)
            var i = 0
            while (i < inner.length) {
                val ch = inner[i]
                if (ch == '\\' && i + 1 < inner.length) {
                    when (val next = inner[i + 1]) {
                        '\\' -> sb.append('\\')
                        '"' -> sb.append('"')
                        'n' -> sb.append('\n')
                        'r' -> sb.append('\r')
                        else -> {
                            sb.append('\\')
                            sb.append(next)
                        }
                    }
                    i += 2
                } else {
                    sb.append(ch)
                    i++
                }
            }
            return sb.toString()
        }
        if (raw.length >= 2 && raw.startsWith("'") && raw.endsWith("'")) {
            return raw.substring(1, raw.length - 1).replace("''", "'")
        }
        return raw
    }

    private fun quoteYamlDouble(value: String): String {
        val escaped = value
            .replace("\\", "\\\\")
            .replace("\"", "\\\"")
            .replace("\r", "\\r")
            .replace("\n", "\\n")
        return "\"$escaped\""
    }
}
