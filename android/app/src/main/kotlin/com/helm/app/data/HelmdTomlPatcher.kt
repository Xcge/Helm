package com.helm.app.data

/**
 * 面向 `helmd.toml` 的轻量无损键值与数组修改器：
 * 支持单行标量与单行/多行 TOML 字符串数组读写，保留用户注释、空行与其余配置段落；
 * 最终提交仍经 `helmd` 的 `HelmdTomlValidator` 强类型校验与 `ConfigTxManager` 原子落盘。
 */
object HelmdTomlPatcher {
    /** 读取 `[section]` 下标量键的原始值（去掉行尾注释与首尾引号），未找到返回 `null`。 */
    fun readValue(toml: String, section: String, key: String): String? {
        val lines = toml.lines()
        val span = findKeySpan(lines, section, key) ?: return null
        val firstLine = lines[span.first].trim()
        val eqIdx = firstLine.indexOf('=')
        if (eqIdx <= 0) return null
        val rawVal = stripInlineComment(firstLine.substring(eqIdx + 1)).trim()
        return unquoteTomlValue(rawVal)
    }

    private fun unquoteTomlValue(raw: String): String {
        if (raw.length >= 2 && raw.startsWith("\"") && raw.endsWith("\"")) {
            return parseQuotedItems(raw).firstOrNull() ?: ""
        }
        if (raw.length >= 2 && raw.startsWith("'") && raw.endsWith("'")) {
            return raw.substring(1, raw.length - 1)
        }
        return raw
    }

    /** 读取 `[section]` 下字符串数组（支持单行 `[...]` 与 `toml_pretty` 多行数组）。 */
    fun readStringArray(toml: String, section: String, key: String): List<String> {
        val lines = toml.lines()
        val span = findKeySpan(lines, section, key) ?: return emptyList()
        val joined = buildString {
            for (i in span.first..span.second) {
                val part = if (i == span.first) {
                    val raw = lines[i]
                    val eqIdx = raw.indexOf('=')
                    if (eqIdx >= 0) raw.substring(eqIdx + 1) else ""
                } else {
                    lines[i]
                }
                append(stripInlineComment(part))
                append('\n')
            }
        }
        val start = joined.indexOf('[')
        val end = joined.lastIndexOf(']')
        if (start < 0 || end <= start) return emptyList()
        return parseQuotedItems(joined.substring(start + 1, end))
    }

    /** 将字符串列表渲染为合法 TOML 字符串数组字面量。 */
    fun formatStringArray(items: List<String>): String =
        items.joinToString(prefix = "[", postfix = "]", separator = ", ") { formatString(it) }

    /** 将单个字符串转义并渲染为合法 TOML 双引号字符串字面量。 */
    fun formatString(value: String): String {
        val escaped = buildString(value.length + 4) {
            for (c in value) {
                when (c) {
                    '\\' -> append("\\\\")
                    '"' -> append("\\\"")
                    '\n' -> append("\\n")
                    '\r' -> append("\\r")
                    '\t' -> append("\\t")
                    else -> if (c.code < 0x20) {
                        append("\\u").append(c.code.toString(16).padStart(4, '0'))
                    } else {
                        append(c)
                    }
                }
            }
        }
        return "\"$escaped\""
    }

    /** 批量更新多个 `(section, key, renderedTomlLiteral)` 项，返回保留注释的新 TOML 文本。 */
    fun patchValues(toml: String, updates: List<Triple<String, String, String>>): String {
        var current = toml
        for ((section, key, valueLiteral) in updates) {
            current = patchSingleValue(current, section, key, valueLiteral)
        }
        return current
    }

    fun patchSingleValue(toml: String, section: String, key: String, valueLiteral: String): String {
        val eol = if (toml.contains("\r\n")) "\r\n" else "\n"
        val endsWithNewline = toml.endsWith("\n")
        val normalizedBody = when {
            toml.endsWith("\r\n") -> toml.dropLast(2)
            toml.endsWith("\n") -> toml.dropLast(1)
            else -> toml
        }
        val lines = if (normalizedBody.isEmpty()) mutableListOf() else normalizedBody.lines().toMutableList()

        val existingSpan = findKeySpan(lines, section, key)
        val renderedLine = "$key = $valueLiteral"

        if (existingSpan != null) {
            val trailingComment = if (existingSpan.first == existingSpan.second) {
                extractTrailingComment(lines[existingSpan.first])
            } else {
                ""
            }
            // 替换整段（支持原值为多行数组，避免残留尾行），单行替换保留原有行尾注释
            for (idx in existingSpan.second downTo existingSpan.first + 1) {
                lines.removeAt(idx)
            }
            lines[existingSpan.first] = "$renderedLine$trailingComment"
        } else {
            val sectionBounds = findSectionBounds(lines, section)
            if (sectionBounds != null) {
                var insertAt = sectionBounds.second
                while (insertAt > sectionBounds.first + 1 && lines[insertAt - 1].isBlank()) {
                    insertAt -= 1
                }
                lines.add(insertAt, renderedLine)
            } else {
                if (lines.isNotEmpty() && lines.last().isNotBlank()) {
                    lines.add("")
                }
                lines.add("[$section]")
                lines.add(renderedLine)
            }
        }

        return buildString {
            append(lines.joinToString(eol))
            if (endsWithNewline || isEmpty()) {
                append(eol)
            }
        }
    }

    private fun findSectionBounds(lines: List<String>, section: String): Pair<Int, Int>? {
        var startIdx = -1
        for (i in lines.indices) {
            val trimmed = stripInlineComment(lines[i]).trim()
            val isArrayTable = trimmed.startsWith("[[") && trimmed.endsWith("]]")
            val isStandardTable = !isArrayTable && trimmed.startsWith("[") && trimmed.endsWith("]")
            if (isArrayTable || isStandardTable) {
                if (startIdx >= 0) {
                    return startIdx to i
                }
                if (isStandardTable) {
                    val name = trimmed.substring(1, trimmed.length - 1).trim()
                    if (name == section) {
                        startIdx = i
                    }
                }
            }
        }
        return if (startIdx >= 0) startIdx to lines.size else null
    }

    /** 查找 `[section]` 下指定键占据的起止行闭区间 `(startLine, endLine)`（覆盖多行数组）。 */
    private fun findKeySpan(lines: List<String>, section: String, key: String): Pair<Int, Int>? {
        val bounds = findSectionBounds(lines, section) ?: return null
        var i = bounds.first + 1
        while (i < bounds.second) {
            val trimmed = lines[i].trim()
            if (trimmed.isEmpty() || trimmed.startsWith("#")) {
                i += 1
                continue
            }
            val eqIdx = trimmed.indexOf('=')
            if (eqIdx > 0 && trimmed.substring(0, eqIdx).trim() == key) {
                val valuePart = stripInlineComment(trimmed.substring(eqIdx + 1)).trim()
                var endLine = i
                var bracketDepth = countBracketDelta(valuePart)
                while (bracketDepth > 0 && endLine + 1 < bounds.second) {
                    endLine += 1
                    bracketDepth += countBracketDelta(stripInlineComment(lines[endLine]))
                }
                return i to endLine
            }
            i += 1
        }
        return null
    }

    private fun countBracketDelta(text: String): Int {
        var depth = 0
        var inDouble = false
        var inSingle = false
        var i = 0
        while (i < text.length) {
            val c = text[i]
            when {
                c == '\\' && inDouble -> i += 1
                c == '"' && !inSingle -> inDouble = !inDouble
                c == '\'' && !inDouble -> inSingle = !inSingle
                !inDouble && !inSingle && c == '[' -> depth += 1
                !inDouble && !inSingle && c == ']' -> depth -= 1
            }
            i += 1
        }
        return depth
    }

    private fun parseQuotedItems(inner: String): List<String> {
        val items = mutableListOf<String>()
        var i = 0
        while (i < inner.length) {
            val c = inner[i]
            if (c == '"' || c == '\'') {
                val quote = c
                i += 1
                val sb = StringBuilder()
                while (i < inner.length) {
                    val ch = inner[i]
                    if (quote == '"' && ch == '\\' && i + 1 < inner.length) {
                        val next = inner[i + 1]
                        when (next) {
                            '"' -> {
                                sb.append('"')
                                i += 2
                            }
                            '\\' -> {
                                sb.append('\\')
                                i += 2
                            }
                            'n' -> {
                                sb.append('\n')
                                i += 2
                            }
                            'r' -> {
                                sb.append('\r')
                                i += 2
                            }
                            't' -> {
                                sb.append('\t')
                                i += 2
                            }
                            'b' -> {
                                sb.append('\b')
                                i += 2
                            }
                            'f' -> {
                                sb.append('\u000C')
                                i += 2
                            }
                            'u' -> {
                                val hex = inner.substring(i + 2, (i + 6).coerceAtMost(inner.length))
                                val cp = if (hex.length == 4) hex.toIntOrNull(16) else null
                                if (cp != null) {
                                    sb.append(cp.toChar())
                                    i += 6
                                } else {
                                    sb.append('u')
                                    i += 2
                                }
                            }
                            'U' -> {
                                val hex = inner.substring(i + 2, (i + 10).coerceAtMost(inner.length))
                                val cp = if (hex.length == 8) hex.toIntOrNull(16) else null
                                if (cp != null && Character.isValidCodePoint(cp)) {
                                    sb.appendCodePoint(cp)
                                    i += 10
                                } else {
                                    sb.append('U')
                                    i += 2
                                }
                            }
                            else -> {
                                sb.append(next)
                                i += 2
                            }
                        }
                    } else if (ch == quote) {
                        i += 1
                        break
                    } else {
                        sb.append(ch)
                        i += 1
                    }
                }
                items.add(sb.toString())
            } else {
                i += 1
            }
        }
        return items
    }

    private fun extractTrailingComment(line: String): String {
        val prefix = stripInlineComment(line)
        if (prefix.length >= line.length) return ""
        val trimmedPrefixEnd = prefix.trimEnd().length
        return line.substring(trimmedPrefixEnd)
    }

    private fun stripInlineComment(raw: String): String {
        var inDouble = false
        var inSingle = false
        var i = 0
        while (i < raw.length) {
            val c = raw[i]
            when {
                c == '\\' && inDouble -> i += 1
                c == '"' && !inSingle -> inDouble = !inDouble
                c == '\'' && !inDouble -> inSingle = !inSingle
                c == '#' && !inDouble && !inSingle -> return raw.substring(0, i)
            }
            i += 1
        }
        return raw
    }
}
