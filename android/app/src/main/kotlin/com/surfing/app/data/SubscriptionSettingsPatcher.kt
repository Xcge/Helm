package com.surfing.app.data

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
    private val URL_LINE_REGEX = Regex("""^(\s*url\s*:\s*)(.+?)(\s*(?:#.*)?)$""")

    data class ParsedSubscriptions(
        val mainUrl: String = "",
        val backupUrl: String = "",
        val extraUrl: String = "",
    )

    /** 从 `# 订阅地址相关` 区块提取主/备用/额外 3 条订阅链接（占位文案自动转为空字符串）。 */
    fun parseSubscriptionsFromSubBlock(subBlock: String): ParsedSubscriptions {
        var main = ""
        var backup = ""
        var extra = ""
        var currentProvider: String? = null
        var providerIndent = -1

        for (line in subBlock.lines()) {
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue
            val indent = line.indexOfFirst { !it.isWhitespace() }.let { if (it < 0) 0 else it }

            val headerMatch = PROVIDER_HEADER_REGEX.matchEntire(line)
            if (headerMatch != null) {
                currentProvider = headerMatch.groupValues[3]
                providerIndent = indent
                continue
            }

            if (currentProvider != null && indent <= providerIndent) {
                currentProvider = null
                providerIndent = -1
            }

            if (currentProvider != null) {
                val urlMatch = URL_LINE_REGEX.matchEntire(line)
                if (urlMatch != null) {
                    val raw = unquoteYamlScalar(urlMatch.groupValues[2].trim())
                    val cleaned = if (raw == DEFAULT_SUB_PLACEHOLDER) "" else raw
                    when (currentProvider) {
                        PROVIDER_MAIN -> main = cleaned
                        PROVIDER_BACKUP -> backup = cleaned
                        PROVIDER_EXTRA -> extra = cleaned
                    }
                    currentProvider = null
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

        for (i in lines.indices) {
            val line = lines[i]
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue
            val indent = line.indexOfFirst { !it.isWhitespace() }.let { if (it < 0) 0 else it }

            val headerMatch = PROVIDER_HEADER_REGEX.matchEntire(line)
            if (headerMatch != null) {
                currentProvider = headerMatch.groupValues[3]
                providerIndent = indent
                continue
            }

            if (currentProvider != null && indent <= providerIndent) {
                currentProvider = null
                providerIndent = -1
            }

            if (currentProvider != null) {
                val urlMatch = URL_LINE_REGEX.matchEntire(line)
                if (urlMatch != null) {
                    val replacement = targets[currentProvider] ?: DEFAULT_SUB_PLACEHOLDER
                    val prefix = urlMatch.groupValues[1]
                    val suffix = urlMatch.groupValues[3]
                    lines[i] = "$prefix${quoteYamlDouble(replacement)}$suffix"
                    currentProvider = null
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
        for (i in lines.indices) {
            val line = lines[i]
            val trimmed = line.trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue
            val indent = line.indexOfFirst { !it.isWhitespace() }.let { if (it < 0) 0 else it }

            if (!inProviders) {
                if (trimmed.startsWith("proxy-providers:")) {
                    inProviders = true
                    providersIndent = indent
                }
                continue
            }

            if (indent <= providersIndent) {
                inProviders = false
                continue
            }

            val urlMatch = URL_LINE_REGEX.matchEntire(line)
            if (urlMatch != null) {
                val prefix = urlMatch.groupValues[1]
                val suffix = urlMatch.groupValues[3]
                lines[i] = "$prefix\"$REDACTED_SUB_PLACEHOLDER\"$suffix"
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

            if (indent <= groupIndent && trimmed.startsWith("- ")) {
                break
            }

            if (!inProxiesList) {
                if (trimmed == "proxies:") {
                    inProxiesList = true
                    proxiesIndent = indent
                }
                continue
            }

            if (indent <= proxiesIndent && !trimmed.startsWith("- ")) {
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
            return raw.substring(1, raw.length - 1)
                .replace("\\\"", "\"")
                .replace("\\\\", "\\")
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
        return "\"$escaped\""
    }
}
