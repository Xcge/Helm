package com.surfing.app.data

import com.surfing.app.core.ipc.MihomoConnectionItem
import com.surfing.app.core.proto.DynamicRuleMatchType
import com.surfing.app.core.proto.NeighborEntry

/** 活跃连接来源归属分类（三层反查结果）。 */
enum class ConnectionSourceKind {
    LOCAL_APP,
    EXTERNAL_DEVICE,
    SYSTEM_UNKNOWN,
}

/** 活跃连接来源归属摘要。 */
data class ResolvedConnectionSource(
    val kind: ConnectionSourceKind,
    val label: String,
    val subLabel: String? = null,
    val processName: String? = null,
)

/** 供规则页「当前连接」渲染的富连接视图模型。 */
data class ActiveConnectionUi(
    val id: String,
    val source: ResolvedConnectionSource,
    val host: String,
    val destinationIp: String,
    val destinationPort: String,
    val displayTarget: String,
    val upload: Long,
    val download: Long,
    val rule: String,
    val rulePayload: String,
    val ruleSummary: String,
    val chainSummary: String,
    val isDirect: Boolean,
    val defaultMatchType: DynamicRuleMatchType,
    val defaultMatchTarget: String,
    val rootDomainTarget: String?,
    val sourceIp: String = "",
    val sourcePort: String = "",
)

/**
 * 活跃连接来源归属三层反查与规则粒度构造器（纯函数，易于 JVM 单测）。
 * - L1 本机应用：`sourceIP` 属本机且 `processPath` 命中已安装包名映射（中文应用名）；
 * - L2 热点/局域网外部设备：`sourceIP` 非本机网卡 IP 或命中邻居表（`热点设备 · IP` + MAC 尾号）；
 * - L3 系统/未知兜底：无法匹配应用与外部设备时返回 `系统 · <基名>` 或 `系统 / 未知`。
 */
object ConnectionResolver {
    private val MULTI_PART_PUBLIC_SUFFIXES = setOf(
        "com.cn",
        "net.cn",
        "org.cn",
        "gov.cn",
        "edu.cn",
        "ac.cn",
        "co.jp",
        "ne.jp",
        "or.jp",
        "co.uk",
        "org.uk",
        "ac.uk",
        "com.hk",
        "com.tw",
        "org.tw",
        "edu.tw",
        "com.sg",
        "com.au",
    )

    private val PACKAGE_NAME_REGEX = Regex("^[a-zA-Z][a-zA-Z0-9_]*(\\.[a-zA-Z0-9_]+)+$")

    fun resolve(
        item: MihomoConnectionItem,
        appLabelMap: Map<String, String>,
        neighborsByIp: Map<String, NeighborEntry>,
        localIps: Set<String>,
    ): ActiveConnectionUi {
        val meta = item.metadata
        val sourceIp = meta.sourceIP.trim()
        val rawProc = meta.processPath.ifBlank { meta.process }.trim()
        val procBase = extractBaseName(rawProc)

        val source = resolveSource(
            sourceIp = sourceIp,
            procBase = procBase,
            appLabelMap = appLabelMap,
            neighborsByIp = neighborsByIp,
            localIps = localIps,
        )

        val host = meta.host.trim()
        val destIp = meta.destinationIP.trim()
        val port = meta.destinationPort.trim()
        val hostOrIp = host.ifBlank { destIp }.ifBlank { "未知目标" }
        val displayTarget = if (port.isNotBlank()) "$hostOrIp:$port" else hostOrIp

        val ruleSummary = when {
            item.rule.isBlank() -> "未命中规则"
            item.rulePayload.isBlank() -> item.rule
            else -> "${item.rule} · ${item.rulePayload}"
        }
        val chainSummary = item.chains.reversed().joinToString(" → ").ifBlank { "--" }
        val isDirect = isDirectChain(item.chains)

        val (defaultMatchType, defaultMatchTarget) = if (host.isNotBlank()) {
            DynamicRuleMatchType.DOMAIN to host
        } else {
            DynamicRuleMatchType.IP_CIDR to destIp
        }

        return ActiveConnectionUi(
            id = item.id,
            source = source,
            host = host,
            destinationIp = destIp,
            destinationPort = port,
            displayTarget = displayTarget,
            upload = item.upload,
            download = item.download,
            rule = item.rule,
            rulePayload = item.rulePayload,
            ruleSummary = ruleSummary,
            chainSummary = chainSummary,
            isDirect = isDirect,
            defaultMatchType = defaultMatchType,
            defaultMatchTarget = defaultMatchTarget,
            rootDomainTarget = extractRootDomain(host),
            sourceIp = sourceIp,
            sourcePort = meta.sourcePort.trim(),
        )
    }

    internal fun resolveSource(
        sourceIp: String,
        procBase: String,
        appLabelMap: Map<String, String>,
        neighborsByIp: Map<String, NeighborEntry>,
        localIps: Set<String>,
    ): ResolvedConnectionSource {
        val localSource = isLocalSourceIp(sourceIp, localIps)

        // L1: 本机应用
        if (localSource && procBase.isNotEmpty()) {
            val chineseLabel = appLabelMap[procBase]
            if (chineseLabel != null) {
                return ResolvedConnectionSource(
                    kind = ConnectionSourceKind.LOCAL_APP,
                    label = chineseLabel,
                    subLabel = if (chineseLabel != procBase) procBase else null,
                    processName = procBase,
                )
            }
            if (PACKAGE_NAME_REGEX.matches(procBase)) {
                return ResolvedConnectionSource(
                    kind = ConnectionSourceKind.LOCAL_APP,
                    label = procBase,
                    subLabel = null,
                    processName = procBase,
                )
            }
        }

        // L2: 热点 / 局域网外部设备
        if (sourceIp.isNotEmpty() && !localSource) {
            val neighbor = neighborsByIp[sourceIp]
            val macTail = neighbor?.mac
                ?.takeIf { it.length >= 5 }
                ?.takeLast(5)
                ?.uppercase()
            val label = if (macTail != null) {
                "热点设备 · $sourceIp · $macTail"
            } else {
                "热点设备 · $sourceIp"
            }
            val sub = neighbor?.iface?.takeIf { it.isNotBlank() }?.let { "网卡 $it" }
            return ResolvedConnectionSource(
                kind = ConnectionSourceKind.EXTERNAL_DEVICE,
                label = label,
                subLabel = sub,
                processName = null,
            )
        }

        // L3: 系统 / 未知兜底
        return if (procBase.isNotEmpty()) {
            ResolvedConnectionSource(
                kind = ConnectionSourceKind.SYSTEM_UNKNOWN,
                label = "系统 · $procBase",
                subLabel = null,
                processName = procBase,
            )
        } else {
            ResolvedConnectionSource(
                kind = ConnectionSourceKind.SYSTEM_UNKNOWN,
                label = "系统 / 未知",
                subLabel = null,
                processName = null,
            )
        }
    }

    internal fun isDirectChain(chains: List<String>): Boolean {
        val egress = chains.firstOrNull()?.trim().orEmpty()
        if (egress.equals("DIRECT", ignoreCase = true) || egress.contains("本地直连")) {
            return true
        }
        return chains.any { c ->
            val t = c.trim()
            t.equals("DIRECT", ignoreCase = true) || t.contains("本地直连")
        }
    }

    /** 提取域名的主域名（eTLD+1），用于「整个主域名 (DOMAIN-SUFFIX)」快捷粒度。 */
    internal fun extractRootDomain(host: String): String? {
        val cleaned = host.trim().trimEnd('.').lowercase()
        if (cleaned.isEmpty() || ':' in cleaned) return null
        // 排除纯 IPv4 地址
        if (cleaned.all { it.isDigit() || it == '.' }) return null
        val labels = cleaned.split('.').filter { it.isNotEmpty() }
        if (labels.size < 2) return null
        val lastTwo = "${labels[labels.size - 2]}.${labels[labels.size - 1]}"
        return if (lastTwo in MULTI_PART_PUBLIC_SUFFIXES && labels.size >= 3) {
            "${labels[labels.size - 3]}.$lastTwo"
        } else {
            lastTwo
        }
    }

    private fun isLocalSourceIp(sourceIp: String, localIps: Set<String>): Boolean {
        if (sourceIp.isEmpty()) return true
        val normalized = sourceIp.substringBefore('%')
        if (normalized == "127.0.0.1" || normalized == "::1" || normalized.startsWith("127.")) {
            return true
        }
        return normalized in localIps
    }

    private fun extractBaseName(path: String): String {
        if (path.isBlank()) return ""
        return path.substringAfterLast('/').substringAfterLast('\\').trim()
    }
}
