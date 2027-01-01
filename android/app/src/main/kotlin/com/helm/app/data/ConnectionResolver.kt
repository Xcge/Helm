package com.helm.app.data

import com.helm.app.core.ipc.MihomoConnectionItem
import com.helm.app.core.proto.DynamicRuleMatchType
import com.helm.app.core.proto.NeighborEntry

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
    val mac: String? = null,
    val iface: String? = null,
    val deviceIpv4: String? = null,
    val customAlias: String? = null,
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
    val isDnsHijack: Boolean = false,
    val isReject: Boolean = false,
    val defaultMatchType: DynamicRuleMatchType,
    val defaultMatchTarget: String,
    val rootDomainTarget: String?,
    val sourceIp: String = "",
    val sourcePort: String = "",
)

/**
 * 活跃连接来源归属三层反查与规则粒度构造器（纯函数，易于 JVM 单测）。
 * - L1 本机应用：`sourceIP` 属本机且 `processPath` 命中已安装包名映射（中文应用名）；
 * - L2 热点/局域网外部设备：`sourceIP` 非本机网卡 IP，按邻居表归并同 MAC 的 IPv4/IPv6，
 *   主标题优先显示备注名，其次简洁名 `热点设备 · XX:XX`，未命中邻居表时对 IPv6 紧凑缩略；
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

    /** 纯字符串 IP 键规范化（去 `%zone`、trim、小写，不触发任何 DNS 查询）。 */
    fun normalizeIpKey(raw: String): String =
        raw.trim().substringBefore('%').trim().lowercase()

    /** 邻居状态鲜活度权重（同 IP/同 MAC 归并时优先保留更鲜活记录）。 */
    internal fun neighborStatePriority(state: String): Int = when (state.trim().uppercase()) {
        "PERMANENT" -> 5
        "REACHABLE" -> 4
        "DELAY" -> 3
        "PROBE" -> 2
        "STALE" -> 1
        else -> 0
    }

    /** 将邻居列表按规范化 IP 建立索引，重复 IP 保留状态更鲜活的记录。 */
    fun indexNeighborsByIp(neighbors: Collection<NeighborEntry>): Map<String, NeighborEntry> {
        val out = LinkedHashMap<String, NeighborEntry>(neighbors.size)
        for (entry in neighbors) {
            val key = normalizeIpKey(entry.ip)
            if (key.isEmpty()) continue
            val existing = out[key]
            if (existing == null || neighborStatePriority(entry.state) > neighborStatePriority(existing.state)) {
                out[key] = entry
            }
        }
        return out
    }

    /** 按小写 MAC 归并设备的 IPv4 地址，优先保留状态更鲜活的记录。 */
    fun buildIpv4ByMac(neighbors: Collection<NeighborEntry>): Map<String, String> {
        val bestByMac = LinkedHashMap<String, NeighborEntry>()
        for (entry in neighbors) {
            val ip = normalizeIpKey(entry.ip)
            if (ip.isEmpty() || ':' in ip) continue
            val mac = normalizeMacKey(entry.mac)
            if (mac.isEmpty()) continue
            val existing = bestByMac[mac]
            if (existing == null || neighborStatePriority(entry.state) > neighborStatePriority(existing.state)) {
                bestByMac[mac] = entry
            }
        }
        return bestByMac.mapValues { (_, entry) -> normalizeIpKey(entry.ip) }
    }

    /** 无邻居 MAC 时的兜底紧凑地址：IPv4 原样返回，IPv6 压缩为 `IPv6 (..末段)`。 */
    internal fun compactIpFallback(ip: String): String {
        val normalized = normalizeIpKey(ip)
        if (normalized.isEmpty()) return "未知"
        if (':' !in normalized) return normalized
        val lastSeg = normalized.split(':').lastOrNull { it.isNotEmpty() }?.takeLast(6)
        return if (!lastSeg.isNullOrEmpty()) "IPv6 (..$lastSeg)" else "IPv6"
    }

    /** 根据 MAC / 自定义备注 / 源 IP 生成热点设备主标题。 */
    internal fun formatHotspotLabel(
        sourceIp: String,
        mac: String?,
        customAlias: String?,
    ): String {
        val alias = customAlias?.trim()?.takeIf { it.isNotEmpty() }
        if (alias != null) return alias
        val macTail = mac?.takeIf { it.length >= 5 }?.takeLast(5)?.uppercase()
        if (macTail != null) return "热点设备 · $macTail"
        return "热点设备 · ${compactIpFallback(sourceIp)}"
    }

    fun resolve(
        item: MihomoConnectionItem,
        appLabelMap: Map<String, String>,
        neighborsByIp: Map<String, NeighborEntry>,
        localIps: Set<String>,
        deviceAliasesByMac: Map<String, String> = emptyMap(),
        ipv4ByMac: Map<String, String> = buildIpv4ByMac(neighborsByIp.values),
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
            deviceAliasesByMac = deviceAliasesByMac,
            ipv4ByMac = ipv4ByMac,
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
        val isDnsHijack = isDnsHijackChain(item.chains)
        val isReject = !isDnsHijack && isRejectChain(item.chains)
        val isDirect = !isDnsHijack && !isReject && isDirectChain(item.chains)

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
            isDnsHijack = isDnsHijack,
            isReject = isReject,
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
        deviceAliasesByMac: Map<String, String> = emptyMap(),
        ipv4ByMac: Map<String, String> = buildIpv4ByMac(neighborsByIp.values),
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

        // L2: 热点 / 局域网外部设备（按规范化 IP 查邻居并按 MAC 归并同设备 IPv4/IPv6）
        if (sourceIp.isNotEmpty() && !localSource) {
            val normalizedSourceIp = normalizeIpKey(sourceIp)
            val neighbor = neighborsByIp[normalizedSourceIp] ?: neighborsByIp[sourceIp]
            val mac = neighbor?.mac?.let(::normalizeMacKey)?.takeIf { it.isNotEmpty() }
            val iface = neighbor?.iface?.trim()?.takeIf { it.isNotEmpty() }
            val deviceIpv4 = mac?.let { ipv4ByMac[it] }
                ?: normalizedSourceIp.takeIf { it.isNotEmpty() && ':' !in it }
            val alias = mac?.let { deviceAliasesByMac[it] }?.trim()?.takeIf { it.isNotEmpty() }

            val label = formatHotspotLabel(
                sourceIp = normalizedSourceIp,
                mac = mac,
                customAlias = alias,
            )
            val subParts = buildList {
                if (mac != null) add("MAC $mac")
                if (iface != null) add("网卡 $iface")
                if (deviceIpv4 != null) add(deviceIpv4)
            }
            return ResolvedConnectionSource(
                kind = ConnectionSourceKind.EXTERNAL_DEVICE,
                label = label,
                subLabel = subParts.takeIf { it.isNotEmpty() }?.joinToString(" · "),
                processName = null,
                mac = mac,
                iface = iface,
                deviceIpv4 = deviceIpv4,
                customAlias = alias,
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

    internal fun isDnsHijackChain(chains: List<String>): Boolean =
        chains.any { c ->
            val t = c.trim()
            t.contains("DNS_Hijack", ignoreCase = true) || t.equals("DNS", ignoreCase = true)
        }

    internal fun isRejectChain(chains: List<String>): Boolean =
        chains.any { c ->
            val t = c.trim()
            t.equals("REJECT", ignoreCase = true) ||
                t.equals("REJECT-DROP", ignoreCase = true) ||
                t.contains("拦截")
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
        val normalized = normalizeIpKey(sourceIp)
        if (normalized == "127.0.0.1" || normalized == "::1" || normalized.startsWith("127.")) {
            return true
        }
        return normalized in localIps || sourceIp.substringBefore('%') in localIps
    }

    private fun extractBaseName(path: String): String {
        if (path.isBlank()) return ""
        return path.substringAfterLast('/').substringAfterLast('\\').trim()
    }
}
