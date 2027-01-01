package com.helm.app.feature.nodes

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.helm.app.core.ipc.HelmRpcException
import com.helm.app.core.ipc.runSuspendCatching
import com.helm.app.data.ExpandableGroupUi
import com.helm.app.data.GroupSelectionMode
import com.helm.app.data.NodeStabilityCalculator
import com.helm.app.data.ProxyNodeUi
import com.helm.app.data.ProxyRepository
import kotlinx.coroutines.Job
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.coroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class NodesUiState(
    val primaryGroupName: String = "总模式",
    val groups: List<ExpandableGroupUi> = emptyList(),
    val expandedGroupNames: Set<String> = emptySet(),
    val providersCount: Int = 0,
    val delayOverrides: Map<String, Int> = emptyMap(),
    val testingNodes: Set<String> = emptySet(),
    val testingGroups: Set<String> = emptySet(),
    val sortByDelay: Boolean = false,
    val isUpdatingSub: Boolean = false,
    val isLoading: Boolean = false,
    val errorMessage: String? = null,
) {
    val isTestingAny: Boolean
        get() = testingGroups.isNotEmpty()

    /** 返回指定策略组融合最新测速与稳定性评估（及可选延迟排序）后的子节点列表。 */
    fun nodesForGroup(group: ExpandableGroupUi): List<ProxyNodeUi> {
        val enriched = group.nodes.map { node ->
            val override = delayOverrides[node.name]
            if (override != null) {
                node.copy(
                    delayMs = override,
                    stability = NodeStabilityCalculator.evaluate(node.history, override),
                )
            } else {
                node
            }
        }
        if (!sortByDelay) return enriched
        return enriched.sortedBy { node ->
            val d = node.delayMs
            when {
                d == null -> Int.MAX_VALUE - 1
                d < 0 -> Int.MAX_VALUE
                else -> d
            }
        }
    }

    /** 返回指定策略组当前生效节点的最新延迟（优先取本地最新测速覆盖值）。 */
    fun effectiveDelayFor(group: ExpandableGroupUi): Int? {
        val override = delayOverrides[group.effectiveNodeName]
        return override ?: group.effectiveDelayMs
    }
}

class NodesViewModel(
    private val proxyRepo: ProxyRepository,
) : ViewModel() {

    private val _uiState = MutableStateFlow(
        NodesUiState(delayOverrides = proxyRepo.delayCache.value),
    )
    val uiState: StateFlow<NodesUiState> = _uiState.asStateFlow()

    private val _messages = Channel<String>(Channel.BUFFERED)
    val messages = _messages.receiveAsFlow()

    private var refreshJob: Job? = null

    init {
        viewModelScope.launch {
            proxyRepo.delayCache.collect { cached ->
                _uiState.update { it.copy(delayOverrides = cached) }
            }
        }
    }

    fun refresh() {
        refreshJob?.cancel()
        refreshJob = viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, errorMessage = null) }
            runSuspendCatching { proxyRepo.fetchSnapshot() }
                .onSuccess { snap ->
                    _uiState.update { st ->
                        val validNames = snap.expandableGroups.map { it.name }.toSet()
                        val retainedExpanded = st.expandedGroupNames.intersect(validNames)
                        val nextExpanded = if (retainedExpanded.isEmpty() && snap.expandableGroups.size == 1 && snap.expandableGroups.first().canExpand) {
                            setOf(snap.expandableGroups.first().name)
                        } else {
                            retainedExpanded
                        }
                        st.copy(
                            primaryGroupName = snap.primaryGroupName,
                            groups = snap.expandableGroups,
                            expandedGroupNames = nextExpanded,
                            providersCount = snap.providers.size,
                            isLoading = false,
                            errorMessage = null,
                        )
                    }
                }
                .onFailure { err ->
                    _uiState.update {
                        it.copy(
                            isLoading = false,
                            errorMessage = err.message ?: "获取节点列表失败（请确认代理核心正在运行）",
                        )
                    }
                }
        }
    }

    /** 点击卡片主体：可展开策略组切换展开/折叠；不可展开的直连项直接切为主出口。 */
    fun toggleGroupExpanded(groupName: String) {
        val group = _uiState.value.groups.firstOrNull { it.name == groupName } ?: return
        if (!group.canExpand) {
            selectDirect(group.name)
            return
        }
        _uiState.update { st ->
            val next = if (groupName in st.expandedGroupNames) {
                st.expandedGroupNames - groupName
            } else {
                st.expandedGroupNames + groupName
            }
            st.copy(expandedGroupNames = next)
        }
    }

    /** 切换指定策略组为「自动优选」模式，并将其设为主出口。 */
    fun selectGroupAuto(groupName: String) {
        val st = _uiState.value
        val group = st.groups.firstOrNull { it.name == groupName } ?: return
        if (group.mode == GroupSelectionMode.DIRECT) {
            selectDirect(groupName)
            return
        }
        viewModelScope.launch {
            runSuspendCatching {
                if (group.isSelectable && group.autoInnerGroupName != null) {
                    proxyRepo.selectNode(group.name, group.autoInnerGroupName)
                }
                if (group.name != st.primaryGroupName) {
                    proxyRepo.selectNode(st.primaryGroupName, group.name)
                }
            }.onSuccess {
                _uiState.update { cur ->
                    cur.copy(
                        groups = cur.groups.map { g ->
                            val active = g.name == group.name
                            if (active) {
                                g.copy(
                                    isPrimaryActive = true,
                                    mode = GroupSelectionMode.AUTO_OPTIMAL,
                                )
                            } else {
                                g.copy(isPrimaryActive = false)
                            }
                        },
                    )
                }
                _messages.trySend("已启用「${group.name}」自动优选")
                refresh()
            }.onFailure { err ->
                _messages.trySend(err.message ?: "切换自动优选失败")
            }
        }
    }

    /** 锁定指定策略组内的某个具体子节点，并将其设为主出口（重启由 store-selected: true 记忆）。 */
    fun lockNode(groupName: String, nodeName: String) {
        val st = _uiState.value
        val group = st.groups.firstOrNull { it.name == groupName } ?: return
        if (!group.isSelectable) {
            _messages.trySend("「${group.name}」为旧版纯自动测速组，保存一次配置即可自动升级支持自定义锁定")
            return
        }
        viewModelScope.launch {
            runSuspendCatching {
                proxyRepo.selectNode(group.name, nodeName)
                if (group.name != st.primaryGroupName) {
                    proxyRepo.selectNode(st.primaryGroupName, group.name)
                }
            }.onSuccess {
                val targetDelay = st.delayOverrides[nodeName]
                    ?: group.nodes.firstOrNull { it.name == nodeName }?.delayMs
                _uiState.update { cur ->
                    cur.copy(
                        groups = cur.groups.map { g ->
                            if (g.name == group.name) {
                                g.copy(
                                    isPrimaryActive = true,
                                    mode = GroupSelectionMode.CUSTOM_LOCKED,
                                    effectiveNodeName = nodeName,
                                    effectiveDelayMs = targetDelay,
                                )
                            } else {
                                g.copy(isPrimaryActive = false)
                            }
                        },
                    )
                }
                _messages.trySend("已自定义锁定「${group.name}」→ $nodeName")
            }.onFailure { err ->
                _messages.trySend(err.message ?: "锁定节点失败")
            }
        }
    }

    /** 将主出口切换至本地直连卡片。 */
    fun selectDirect(directName: String) {
        val primary = _uiState.value.primaryGroupName
        viewModelScope.launch {
            runSuspendCatching {
                proxyRepo.selectNode(primary, directName)
            }.onSuccess {
                _uiState.update { cur ->
                    cur.copy(
                        groups = cur.groups.map { g ->
                            g.copy(isPrimaryActive = g.name == directName)
                        },
                    )
                }
                _messages.trySend("主出口已切为 $directName")
            }.onFailure { err ->
                _messages.trySend(err.message ?: "切换直连失败")
            }
        }
    }

    private sealed interface GroupTestOutcome {
        data class Success(val okCount: Int) : GroupTestOutcome
        data object AllTimeout : GroupTestOutcome
        data class Failed(val message: String) : GroupTestOutcome
    }

    /** 顶部「⚡ 一键测速」：按最小节点覆盖去重测速（不重复轰炸同一批节点），节点超时静默标记不弹窗，全部完成后最多聚合提示 1 条。 */
    fun testAllTargetGroups() {
        val st = _uiState.value
        if (st.isTestingAny) return
        val expandable = st.groups.filter { it.canExpand && it.nodes.isNotEmpty() }
        if (expandable.isEmpty()) return
        val targets = selectMinimalTestTargets(expandable, st.expandedGroupNames)
        if (targets.isEmpty()) return

        viewModelScope.launch {
            val outcomes = coroutineScope {
                targets.map { group ->
                    async { runGroupDelayTest(group) }
                }.awaitAll()
            }
            val totalOk = outcomes.sumOf { (it as? GroupTestOutcome.Success)?.okCount ?: 0 }
            val failures = outcomes.filterIsInstance<GroupTestOutcome.Failed>()
            when {
                totalOk > 0 -> _messages.trySend("测速完成 · $totalOk 个节点可用")
                failures.size == outcomes.size && failures.isNotEmpty() ->
                    _messages.trySend(failures.first().message)
                // 节点/整组超时静默完成，不弹出超时提醒
                else -> Unit
            }
        }
    }

    /** 对单个策略组执行批量并发测速（节点超时静默处理，保留上次其余节点延迟）。 */
    fun testGroup(groupName: String) {
        val st = _uiState.value
        val group = st.groups.firstOrNull { it.name == groupName } ?: return
        if (groupName in st.testingGroups || !group.canExpand) return

        viewModelScope.launch {
            when (val outcome = runGroupDelayTest(group)) {
                is GroupTestOutcome.Success -> {
                    if (outcome.okCount > 0) {
                        _messages.trySend("「${group.name}」测速完成 · ${outcome.okCount} 个可用")
                    }
                }
                GroupTestOutcome.AllTimeout -> Unit
                is GroupTestOutcome.Failed -> _messages.trySend(outcome.message)
            }
        }
    }

    private suspend fun runGroupDelayTest(group: ExpandableGroupUi): GroupTestOutcome {
        val groupName = group.name
        val nodeNames = group.nodes.map { it.name }.toSet()
        val apiGroupName = group.autoInnerGroupName ?: group.name

        _uiState.update {
            it.copy(
                testingGroups = it.testingGroups + groupName,
                testingNodes = it.testingNodes + nodeNames,
            )
        }
        return runSuspendCatching { proxyRepo.testGroup(apiGroupName) }
            .fold(
                onSuccess = { results ->
                    val updates = buildMap(nodeNames.size) {
                        for (name in nodeNames) {
                            val raw = results[name]
                            put(name, if (raw != null && raw > 0) raw else -1)
                        }
                    }
                    proxyRepo.recordDelays(updates)
                    _uiState.update { cur ->
                        cur.copy(
                            delayOverrides = proxyRepo.delayCache.value,
                            testingGroups = cur.testingGroups - groupName,
                            testingNodes = cur.testingNodes - nodeNames,
                        )
                    }
                    val okCount = updates.values.count { it > 0 }
                    if (okCount > 0) GroupTestOutcome.Success(okCount) else GroupTestOutcome.AllTimeout
                },
                onFailure = { err ->
                    if (isDelayTimeoutError(err)) {
                        // 全组节点超时（HTTP 408/504 或测速超时）：标记本组节点超时，不弹提醒
                        val timeoutUpdates = nodeNames.associateWith { -1 }
                        proxyRepo.recordDelays(timeoutUpdates)
                        _uiState.update { cur ->
                            cur.copy(
                                delayOverrides = proxyRepo.delayCache.value,
                                testingGroups = cur.testingGroups - groupName,
                                testingNodes = cur.testingNodes - nodeNames,
                            )
                        }
                        GroupTestOutcome.AllTimeout
                    } else {
                        // 非超时类核心断开异常：保留既有延迟不清空
                        _uiState.update { cur ->
                            cur.copy(
                                testingGroups = cur.testingGroups - groupName,
                                testingNodes = cur.testingNodes - nodeNames,
                            )
                        }
                        GroupTestOutcome.Failed("无法连接代理核心，请确认核心正在运行")
                    }
                },
            )
    }

    /** 对单个节点测速并实时持久化更新延迟与稳定性徽标（超时静默标记不弹窗）。 */
    fun testSingleNode(nodeName: String) {
        if (nodeName in _uiState.value.testingNodes) return
        viewModelScope.launch {
            _uiState.update { it.copy(testingNodes = it.testingNodes + nodeName) }
            proxyRepo.testSingleNode(nodeName)
            _uiState.update { st ->
                st.copy(
                    delayOverrides = proxyRepo.delayCache.value,
                    testingNodes = st.testingNodes - nodeName,
                )
            }
        }
    }

    companion object {
        /**
         * 计算一键测速的最小节点覆盖策略组集合：
         * - 若用户展开了特定组，仅在已展开组中做覆盖去重；
         * - 若未展开任何组，按节点数降序贪心覆盖（例如 `ALL·延迟最低` 已覆盖全机场所有节点时，
         *   仅测该汇总组 1 次即可通过共享缓存刷新所有地区组延迟，彻底消除 2 倍并发轰炸拥塞）。
         */
        internal fun selectMinimalTestTargets(
            expandable: List<ExpandableGroupUi>,
            expandedNames: Set<String>,
        ): List<ExpandableGroupUi> {
            val pool = expandable.filter { it.name in expandedNames }.ifEmpty { expandable }
            if (pool.size <= 1) return pool

            val ordered = pool.sortedByDescending { it.nodes.size }
            val covered = HashSet<String>()
            val selected = mutableListOf<ExpandableGroupUi>()
            for (group in ordered) {
                val hasUncovered = group.nodes.any { it.name !in covered }
                if (hasUncovered) {
                    selected.add(group)
                    for (node in group.nodes) {
                        covered.add(node.name)
                    }
                }
            }
            return selected
        }

        internal fun isDelayTimeoutError(err: Throwable): Boolean {
            val msg = err.message.orEmpty().lowercase()
            if ("超时" in msg || "timeout" in msg || "timed out" in msg || "http 504" in msg || "http 408" in msg) {
                return true
            }
            if (err is HelmRpcException && ("504" in msg || "408" in msg)) {
                return true
            }
            return false
        }
    }

    fun toggleSortByDelay() {
        val next = !_uiState.value.sortByDelay
        _uiState.update { it.copy(sortByDelay = next) }
        _messages.trySend(if (next) "已按延迟由低到高排序" else "已恢复原始节点顺序")
    }

    fun updateProviders() {
        if (_uiState.value.isUpdatingSub) return
        viewModelScope.launch {
            _uiState.update { it.copy(isUpdatingSub = true) }
            runSuspendCatching { proxyRepo.updateAllProviders() }
                .onSuccess { summary ->
                    _uiState.update { it.copy(isUpdatingSub = false) }
                    val msg = when {
                        summary.total == 0 -> "当前配置未定义外部 HTTP Proxy Provider"
                        summary.activeFailedNames.isEmpty() -> "已刷新 ${summary.succeeded} 个机场订阅"
                        else -> "已刷新 ${summary.succeeded} 个订阅，${summary.activeFailedNames.joinToString("、")} 刷新失败"
                    }
                    _messages.trySend(msg)
                    if (summary.succeeded > 0) {
                        refresh()
                    }
                }
                .onFailure { err ->
                    _uiState.update { it.copy(isUpdatingSub = false) }
                    _messages.trySend(err.message ?: "更新订阅失败")
                }
        }
    }
}
