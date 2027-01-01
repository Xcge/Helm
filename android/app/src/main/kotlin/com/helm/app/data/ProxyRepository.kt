package com.helm.app.data

import android.content.Context
import com.helm.app.core.ipc.MihomoConnectionsResponse
import com.helm.app.core.ipc.MihomoDelayHistory
import com.helm.app.core.ipc.MihomoGateway
import com.helm.app.core.ipc.MihomoProxyItem
import com.helm.app.core.ipc.MihomoProxyProvider
import com.helm.app.core.ipc.runSuspendCatching
import java.time.OffsetDateTime
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

/** 带记录时间戳的节点延迟条目（用于与 Mihomo 后台 health-check 最新历史样本比较先后）。 */
data class TimedDelay(
    val delayMs: Int,
    val recordedAtMs: Long,
)

/** 节点最新测速延迟持久存储接口（单测使用内存实现，真机使用 SharedPreferences）。 */
interface NodeDelayStore {
    fun load(): Map<String, Int>
    fun save(delays: Map<String, Int>)
    fun loadTimestamps(): Map<String, Long> = emptyMap()
    fun saveTimestamps(timestamps: Map<String, Long>) = Unit
}

/** 供 JVM 单元测试与默认构造使用的纯内存存储。 */
class InMemoryNodeDelayStore(
    initial: Map<String, Int> = emptyMap(),
    initialTimestamps: Map<String, Long> = emptyMap(),
) : NodeDelayStore {
    private var snapshot: Map<String, Int> = initial.toMap()
    private var tsSnapshot: Map<String, Long> = initialTimestamps.toMap()

    override fun load(): Map<String, Int> = snapshot

    override fun save(delays: Map<String, Int>) {
        snapshot = delays.toMap()
    }

    override fun loadTimestamps(): Map<String, Long> = tsSnapshot

    override fun saveTimestamps(timestamps: Map<String, Long>) {
        tsSnapshot = timestamps.toMap()
    }
}

/** Android 端轻量 SharedPreferences 节点延迟与测速时间戳持久存储（切 Tab / 重启保留）。 */
class SharedPrefsNodeDelayStore(
    context: Context,
) : NodeDelayStore {
    private val prefs = context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    override fun load(): Map<String, Int> = buildMap {
        for ((k, v) in prefs.all) {
            if (!k.startsWith(TS_KEY_PREFIX) && v is Int) {
                put(k, v)
            }
        }
    }

    override fun save(delays: Map<String, Int>) {
        val existingTs = loadTimestamps()
        prefs.edit().apply {
            clear()
            for ((k, v) in delays) {
                putInt(k, v)
            }
            for ((k, ts) in existingTs) {
                if (k in delays) {
                    putLong("$TS_KEY_PREFIX$k", ts)
                }
            }
            apply()
        }
    }

    override fun loadTimestamps(): Map<String, Long> = buildMap {
        for ((k, v) in prefs.all) {
            if (k.startsWith(TS_KEY_PREFIX) && v is Long) {
                put(k.removePrefix(TS_KEY_PREFIX), v)
            }
        }
    }

    override fun saveTimestamps(timestamps: Map<String, Long>) {
        prefs.edit().apply {
            for ((k, ts) in timestamps) {
                putLong("$TS_KEY_PREFIX$k", ts)
            }
            apply()
        }
    }

    companion object {
        private const val PREFS_NAME = "helm_node_delays"
        private const val TS_KEY_PREFIX = "ts::"
    }
}

/** 策略组运行模式：自动优选（走内层 `url-test` 或纯 `url-test`）vs 自定义锁定（外层 `select` 锁定具体子节点）vs 直连。 */
enum class GroupSelectionMode {
    AUTO_OPTIMAL,
    CUSTOM_LOCKED,
    DIRECT,
}

/** 供旧总览页兼容读取的策略组视图模型。 */
data class ProxyGroupUi(
    val name: String,
    val type: String,
    val current: String,
    val nodes: List<ProxyNodeUi>,
    val isSelectable: Boolean,
)

/** 供节点页渲染的可展开策略组卡片模型（v8.1）。 */
data class ExpandableGroupUi(
    val name: String,
    val type: String,
    val isPrimaryActive: Boolean,
    val isSelectable: Boolean,
    val mode: GroupSelectionMode,
    val autoInnerGroupName: String?,
    val effectiveNodeName: String,
    val effectiveDelayMs: Int?,
    val canExpand: Boolean,
    val nodes: List<ProxyNodeUi>,
)

/** 供 UI 渲染的单个代理节点条目（含历史样本与稳定性评估）。 */
data class ProxyNodeUi(
    val name: String,
    val protocol: String,
    val delayMs: Int?,
    val udp: Boolean,
    val isGroupRef: Boolean = false,
    val history: List<MihomoDelayHistory> = emptyList(),
    val stability: NodeStability = NodeStabilityCalculator.evaluate(history),
)

/** 节点页聚合数据快照。 */
data class ProxySnapshot(
    val clashMode: String,
    val primaryGroupName: String,
    val expandableGroups: List<ExpandableGroupUi>,
    val groups: List<ProxyGroupUi>,
    val providers: List<MihomoProxyProvider>,
) {
    /** 提取总览页展示的主出口节点摘要（优先穿透到真实生效子节点及其延迟）。 */
    val primarySelection: Pair<ProxyGroupUi, ProxyNodeUi?>?
        get() {
            val activeExpandable = expandableGroups.firstOrNull { it.isPrimaryActive }
                ?: expandableGroups.firstOrNull()
            if (activeExpandable != null) {
                val effectiveNode = activeExpandable.nodes.firstOrNull {
                    it.name == activeExpandable.effectiveNodeName
                } ?: ProxyNodeUi(
                    name = activeExpandable.effectiveNodeName.ifBlank { activeExpandable.name },
                    protocol = if (activeExpandable.mode == GroupSelectionMode.DIRECT) "Direct" else activeExpandable.type,
                    delayMs = activeExpandable.effectiveDelayMs,
                    udp = false,
                )
                val compatGroup = ProxyGroupUi(
                    name = activeExpandable.name,
                    type = activeExpandable.type,
                    current = activeExpandable.effectiveNodeName.ifBlank { activeExpandable.name },
                    nodes = activeExpandable.nodes,
                    isSelectable = activeExpandable.isSelectable,
                )
                return compatGroup to effectiveNode
            }
            val group = groups.firstOrNull { it.isSelectable } ?: groups.firstOrNull() ?: return null
            val node = group.nodes.firstOrNull { it.name == group.current }
            return group to node
        }
}

/**
 * 策略组、节点切换、延迟测速（含持久缓存）、订阅刷新与活跃连接仓库。
 */
class ProxyRepository(
    private val gateway: MihomoGateway,
    private val delayStore: NodeDelayStore = InMemoryNodeDelayStore(),
) {
    private val _delayCache = MutableStateFlow(delayStore.load())
    val delayCache: StateFlow<Map<String, Int>> = _delayCache.asStateFlow()

    private val delayTimestamps = delayStore.loadTimestamps().toMutableMap()

    /** 合并并持久化最新测速结果，绝不清空未参与本轮测速的其余节点延迟。 */
    fun recordDelays(
        updates: Map<String, Int>,
        recordedAtMs: Long = System.currentTimeMillis(),
    ) {
        if (updates.isEmpty()) return
        var mergedSnapshot: Map<String, Int> = emptyMap()
        val tsSnapshot: Map<String, Long>
        synchronized(delayTimestamps) {
            for (name in updates.keys) {
                delayTimestamps[name] = recordedAtMs
            }
            tsSnapshot = delayTimestamps.toMap()
        }
        _delayCache.update { cur ->
            val merged = cur.toMutableMap()
            merged.putAll(updates)
            mergedSnapshot = merged
            merged
        }
        runCatching {
            delayStore.save(mergedSnapshot)
            delayStore.saveTimestamps(tsSnapshot)
        }
    }

    fun recordSingleDelay(
        nodeName: String,
        delayMs: Int,
        recordedAtMs: Long = System.currentTimeMillis(),
    ) {
        if (nodeName.isBlank()) return
        recordDelays(mapOf(nodeName to delayMs), recordedAtMs)
    }

    /**
     * 吸收 Mihomo 后台 `health-check` 产生的更新时间戳样本：
     * - 若 Mihomo `history` 拥有比本地缓存更新的正数延迟，则自动跟进吸收（避免被开机冷启动高延迟锁死）；
     * - 若 `history` 为空或早于手工测速时间，则保留本地持久延迟不清空。
     */
    internal fun absorbNewerHistoryDelays(raw: Map<String, MihomoProxyItem>) {
        val updates = mutableMapOf<String, Int>()
        val updatedTs = mutableMapOf<String, Long>()
        val currentDelays = _delayCache.value

        synchronized(delayTimestamps) {
            for ((name, item) in raw) {
                if (item.isGroup) continue
                val latest = item.history.lastOrNull() ?: continue
                if (latest.delay <= 0) continue

                val historyTs = parseHistoryTimestampMs(latest.time)
                val localTs = delayTimestamps[name]
                val hasLocal = name in currentDelays

                val shouldAdopt = when {
                    !hasLocal -> true
                    historyTs != null && (localTs == null || historyTs > localTs) -> true
                    else -> false
                }
                if (shouldAdopt) {
                    updates[name] = latest.delay
                    if (historyTs != null) {
                        updatedTs[name] = historyTs
                    }
                }
            }
            for ((name, ts) in updatedTs) {
                delayTimestamps[name] = ts
            }
        }

        if (updates.isNotEmpty()) {
            var mergedSnapshot: Map<String, Int> = emptyMap()
            _delayCache.update { cur ->
                val merged = cur.toMutableMap()
                merged.putAll(updates)
                mergedSnapshot = merged
                merged
            }
            val tsSnapshot = synchronized(delayTimestamps) { delayTimestamps.toMap() }
            runCatching {
                delayStore.save(mergedSnapshot)
                delayStore.saveTimestamps(tsSnapshot)
            }
        }
    }

    suspend fun fetchSnapshot(): ProxySnapshot {
        val proxiesResp = gateway.getProxies()
        absorbNewerHistoryDelays(proxiesResp.proxies)
        val clashMode = runSuspendCatching { gateway.getConfigs().mode.lowercase() }.getOrDefault("rule")
        val providers = runSuspendCatching {
            gateway.getProxyProviders().providers.values
                .filter {
                    it.vehicleType.equals("HTTP", ignoreCase = true) ||
                        it.vehicleType.equals("File", ignoreCase = true)
                }
                .sortedBy { it.name }
        }.getOrDefault(emptyList())

        val (primaryName, expandable) = buildExpandableGroups(proxiesResp.proxies)
        val compatGroups = buildOrderedGroups(proxiesResp.proxies)
        return ProxySnapshot(
            clashMode = clashMode,
            primaryGroupName = primaryName,
            expandableGroups = expandable,
            groups = compatGroups,
            providers = providers,
        )
    }

    suspend fun selectNode(
        groupName: String,
        nodeName: String,
        closeOldConnections: Boolean = false,
    ) {
        gateway.selectProxy(groupName, nodeName)
        if (closeOldConnections) {
            runSuspendCatching { gateway.closeAllConnections() }
        }
    }

    suspend fun testSingleNode(nodeName: String): Int {
        val raw = runSuspendCatching { gateway.testProxyDelay(nodeName) }.getOrDefault(-1)
        val normalized = if (raw > 0) raw else -1
        recordSingleDelay(nodeName, normalized)
        return normalized
    }

    suspend fun testGroup(groupName: String): Map<String, Int> =
        gateway.testGroupDelay(groupName)

    suspend fun setClashMode(mode: String) {
        gateway.setMode(mode)
    }

    data class ProviderUpdateSummary(
        val total: Int,
        val succeeded: Int,
        val activeFailedNames: List<String> = emptyList(),
        val skippedEmptyNames: List<String> = emptyList(),
    )

    suspend fun updateAllProviders(): ProviderUpdateSummary {
        val providers = gateway.getProxyProviders().providers.values
            .filter { it.vehicleType.equals("HTTP", ignoreCase = true) }
            .sortedBy { it.name }
        if (providers.isEmpty()) {
            return ProviderUpdateSummary(total = 0, succeeded = 0)
        }
        var succeeded = 0
        val activeFailed = mutableListOf<String>()
        val skippedEmpty = mutableListOf<String>()
        var firstError: Throwable? = null

        for (provider in providers) {
            val res = runSuspendCatching { gateway.updateProxyProvider(provider.name) }
            if (res.isSuccess) {
                succeeded += 1
            } else {
                val err = res.exceptionOrNull()
                if (firstError == null) firstError = err
                // 从未拉取成功且当前无节点的占位订阅（如未填写的「2.备用地址 / 3.额外地址」）不阻断有效订阅刷新
                if (provider.proxies.isEmpty() && isUnsetProviderTimestamp(provider.updatedAt)) {
                    skippedEmpty += provider.name
                } else {
                    activeFailed += provider.name
                }
            }
        }

        if (succeeded == 0 && firstError != null) {
            throw firstError
        }
        return ProviderUpdateSummary(
            total = providers.size,
            succeeded = succeeded,
            activeFailedNames = activeFailed,
            skippedEmptyNames = skippedEmpty,
        )
    }

    private fun isUnsetProviderTimestamp(raw: String?): Boolean {
        val t = raw?.trim().orEmpty()
        return t.isEmpty() || t.startsWith("0001-") || t.startsWith("1970-")
    }

    suspend fun fetchConnections(): MihomoConnectionsResponse = gateway.getConnections()

    suspend fun closeConnection(id: String) = gateway.closeConnection(id)

    suspend fun closeAllConnections() = gateway.closeAllConnections()

    companion object {
        const val AUTO_INNER_SUFFIX = "·自动"

        internal fun parseHistoryTimestampMs(rawTime: String): Long? {
            val trimmed = rawTime.trim()
            if (trimmed.isEmpty()) return null
            return runCatching { OffsetDateTime.parse(trimmed).toInstant().toEpochMilli() }.getOrNull()
        }

        private val SELECTABLE_TYPES = setOf("Selector", "Select")
        private val EXCLUDED_GROUP_NAMES = setOf("ALL·负载均衡", "ALL·故障转移")
        private val EXCLUDED_GROUP_TYPES = setOf("LoadBalance", "Fallback")
        private val BUILTIN_SKIP = setOf("GLOBAL", "DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE")
        private val PRIMARY_GROUP_CANDIDATES = listOf(
            "总模式",
            "TotalMode",
            "Total Mode",
            "GlobalMode",
            "Global Mode",
            "🚀 节点选择",
            "节点选择",
            "Proxy",
            "PROXY",
        )

        internal fun findPrimaryGroupName(raw: Map<String, MihomoProxyItem>): String? {
            for (candidate in PRIMARY_GROUP_CANDIDATES) {
                val item = raw[candidate]
                if (item != null && item.isGroup && item.type in SELECTABLE_TYPES) {
                    return candidate
                }
            }
            val globalOrder = raw["GLOBAL"]?.all.orEmpty()
            for (name in globalOrder) {
                val item = raw[name] ?: continue
                if (item.isGroup && name !in BUILTIN_SKIP && item.type in SELECTABLE_TYPES && !name.endsWith(AUTO_INNER_SUFFIX)) {
                    return name
                }
            }
            return raw.entries
                .sortedBy { it.key }
                .firstOrNull { (name, item) ->
                    item.isGroup && name !in BUILTIN_SKIP && item.type in SELECTABLE_TYPES && !name.endsWith(AUTO_INNER_SUFFIX)
                }
                ?.key
        }

        /**
         * 构建 v8.1 节点页精简可展开卡片列表：
         * - 移除 `ALL·负载均衡` / `ALL·故障转移`（及 `LoadBalance`/`Fallback` 组）；
         * - 移除应用分流组，仅展示主出口组下属的地区/自动优选组与本地直连；
         * - 自动识别外层 `select` + 内层 `<name>·自动` 双层结构，穿透解析真实生效子节点与延迟。
         */
        internal fun buildExpandableGroups(
            raw: Map<String, MihomoProxyItem>,
        ): Pair<String, List<ExpandableGroupUi>> {
            val primaryName = findPrimaryGroupName(raw)
                ?: return "总模式" to emptyList()
            val primaryItem = raw[primaryName]
                ?: return primaryName to emptyList()

            val subCandidates = primaryItem.all.filter { childName ->
                if (childName in EXCLUDED_GROUP_NAMES || childName.endsWith(AUTO_INNER_SUFFIX)) {
                    return@filter false
                }
                val child = raw[childName]
                if (child != null && child.isGroup && child.type in EXCLUDED_GROUP_TYPES) {
                    return@filter false
                }
                true
            }

            // 若主出口组引用了至少一个子策略组，按主出口组顺序展示其下属子组与直连；否则（极简单层订阅）展示主出口组自身
            val hasChildGroup = subCandidates.any { name -> raw[name]?.isGroup == true }
            if (!hasChildGroup) {
                val singleCard = buildGroupCard(
                    name = primaryName,
                    item = primaryItem,
                    raw = raw,
                    isPrimaryActive = true,
                )
                return primaryName to listOf(singleCard)
            }

            val cards = mutableListOf<ExpandableGroupUi>()
            val seen = HashSet<String>()
            for (candidateName in subCandidates) {
                if (!seen.add(candidateName)) continue
                val detail = raw[candidateName]
                val isActive = primaryItem.now == candidateName

                if (detail == null || !detail.isGroup) {
                    val isDirect = candidateName.equals("DIRECT", ignoreCase = true) ||
                        candidateName.contains("本地直连") ||
                        detail?.type.equals("Direct", ignoreCase = true)
                    if (isDirect) {
                        cards.add(
                            ExpandableGroupUi(
                                name = candidateName,
                                type = detail?.type?.ifBlank { "Direct" } ?: "Direct",
                                isPrimaryActive = isActive,
                                isSelectable = false,
                                mode = GroupSelectionMode.DIRECT,
                                autoInnerGroupName = null,
                                effectiveNodeName = "本机直连出站",
                                effectiveDelayMs = null,
                                canExpand = false,
                                nodes = emptyList(),
                            ),
                        )
                    }
                    continue
                }

                cards.add(
                    buildGroupCard(
                        name = candidateName,
                        item = detail,
                        raw = raw,
                        isPrimaryActive = isActive,
                    ),
                )
            }

            return primaryName to cards
        }

        private fun buildGroupCard(
            name: String,
            item: MihomoProxyItem,
            raw: Map<String, MihomoProxyItem>,
            isPrimaryActive: Boolean,
        ): ExpandableGroupUi {
            val isSelectable = item.type in SELECTABLE_TYPES
            val expectedInnerName = "$name$AUTO_INNER_SUFFIX"
            val innerItem = raw[expectedInnerName]?.takeIf { it.isGroup }
            val autoInnerName = if (innerItem != null && expectedInnerName in item.all) {
                expectedInnerName
            } else {
                null
            }

            val mode = when {
                !isSelectable -> GroupSelectionMode.AUTO_OPTIMAL
                autoInnerName != null && item.now == autoInnerName -> GroupSelectionMode.AUTO_OPTIMAL
                else -> GroupSelectionMode.CUSTOM_LOCKED
            }

            val effectiveNodeName = when {
                autoInnerName != null && item.now == autoInnerName ->
                    resolveLeafNodeName(raw, autoInnerName)
                else -> resolveLeafNodeName(raw, item.now.orEmpty())
            }

            val nodeNames = item.all.filter { nodeName ->
                nodeName != autoInnerName &&
                    nodeName !in EXCLUDED_GROUP_NAMES &&
                    !nodeName.endsWith(AUTO_INNER_SUFFIX)
            }
            val nodes = nodeNames.map { nodeName ->
                val detail = raw[nodeName]
                val history = detail?.history.orEmpty()
                ProxyNodeUi(
                    name = nodeName,
                    protocol = detail?.type?.ifBlank { "Direct" } ?: "Proxy",
                    delayMs = detail?.latestDelayMs,
                    udp = detail?.udp ?: false,
                    isGroupRef = detail?.isGroup ?: false,
                    history = history,
                    stability = NodeStabilityCalculator.evaluate(history),
                )
            }

            val effectiveDelayMs = raw[effectiveNodeName]?.latestDelayMs
                ?: nodes.firstOrNull { it.name == effectiveNodeName }?.delayMs

            return ExpandableGroupUi(
                name = name,
                type = item.type,
                isPrimaryActive = isPrimaryActive,
                isSelectable = isSelectable,
                mode = mode,
                autoInnerGroupName = autoInnerName,
                effectiveNodeName = effectiveNodeName,
                effectiveDelayMs = effectiveDelayMs,
                canExpand = true,
                nodes = nodes,
            )
        }

        private fun resolveLeafNodeName(
            raw: Map<String, MihomoProxyItem>,
            startName: String,
            maxDepth: Int = 4,
        ): String {
            var current = startName
            var depth = 0
            while (depth < maxDepth) {
                val item = raw[current] ?: break
                if (!item.isGroup || item.now.isNullOrBlank() || item.now == current) {
                    break
                }
                current = item.now
                depth += 1
            }
            return current
        }

        internal fun buildOrderedGroups(raw: Map<String, MihomoProxyItem>): List<ProxyGroupUi> {
            val globalOrder = raw["GLOBAL"]?.all.orEmpty()
            val candidateNames = linkedSetOf<String>()
            for (name in globalOrder) {
                val item = raw[name] ?: continue
                if (item.isGroup && name !in BUILTIN_SKIP && !name.endsWith(AUTO_INNER_SUFFIX)) {
                    candidateNames.add(name)
                }
            }
            for ((name, item) in raw.entries.sortedBy { it.key }) {
                if (item.isGroup && name !in BUILTIN_SKIP && !name.endsWith(AUTO_INNER_SUFFIX)) {
                    candidateNames.add(name)
                }
            }

            return candidateNames.mapNotNull { groupName ->
                val group = raw[groupName] ?: return@mapNotNull null
                val nodes = group.all.map { nodeName ->
                    val detail = raw[nodeName]
                    val history = detail?.history.orEmpty()
                    ProxyNodeUi(
                        name = nodeName,
                        protocol = detail?.type?.ifBlank { "Direct" } ?: "Proxy",
                        delayMs = detail?.latestDelayMs,
                        udp = detail?.udp ?: false,
                        isGroupRef = detail?.isGroup ?: false,
                        history = history,
                        stability = NodeStabilityCalculator.evaluate(history),
                    )
                }
                ProxyGroupUi(
                    name = groupName,
                    type = group.type,
                    current = group.now.orEmpty(),
                    nodes = nodes,
                    isSelectable = group.type in SELECTABLE_TYPES,
                )
            }
        }
    }
}
