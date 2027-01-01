package com.helm.app.feature.rules

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.helm.app.core.ipc.MihomoRuleItem
import com.helm.app.core.ipc.runSuspendCatching
import com.helm.app.core.proto.DynamicRuleAction
import com.helm.app.core.proto.DynamicRuleMatchType
import com.helm.app.core.proto.DynamicRuleRecord
import com.helm.app.core.proto.WifiStatusResult
import com.helm.app.data.ActiveConnectionUi
import com.helm.app.data.AppFilterItem
import com.helm.app.data.AppFilterRepository
import com.helm.app.data.ConfigRepository
import com.helm.app.data.ConnectionResolver
import com.helm.app.data.ConnectionSourceKind
import com.helm.app.data.DynamicRuleRepository
import com.helm.app.data.NetworkPolicySettings
import com.helm.app.data.RuleProviderUi
import com.helm.app.data.StatusRepository
import com.helm.app.data.normalizeMacKey
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

/** 规则页顶部清爽 3 格分段导航（v8.2）。 */
enum class RulesSubTab(val label: String) {
    CONNECTIONS("当前连接"),
    APP_FILTER("应用分流"),
    RULES_AND_NETWORK("规则与网络"),
}

/** 应用分流子页内部双模式切换。 */
enum class AppFilterMode(val label: String) {
    PROXY("绕过代理"),
    BLOCK("彻底断网"),
}

/** 「当前连接」子页多维筛选胶囊（已移除不可用的本机应用筛选，并将未知来源单独统计）。 */
enum class ConnectionFilter(val label: String) {
    ALL("全部"),
    PROXY("代理中"),
    DIRECT("直连中"),
    HOTSPOT("热点设备"),
    UNKNOWN("未知"),
}

data class RulesUiState(
    val activeSubTab: RulesSubTab = RulesSubTab.CONNECTIONS,
    val appFilterMode: AppFilterMode = AppFilterMode.PROXY,
    val proxyMode: String = "blacklist",
    val gidList: List<String> = emptyList(),
    val apps: List<AppFilterItem> = emptyList(),
    val pmPermissionLimited: Boolean = false,
    val appQuery: String = "",
    val hideSystemApps: Boolean = true,
    val hasUnsavedProxyFilter: Boolean = false,
    val hasUnsavedBlockList: Boolean = false,
    // 当前连接与动态规则闭环状态
    val connectionsConnected: Boolean = false,
    val connectionsLoading: Boolean = false,
    val connectionsError: String? = null,
    val uploadTotal: Long = 0L,
    val downloadTotal: Long = 0L,
    val activeConnections: List<ActiveConnectionUi> = emptyList(),
    val connectionQuery: String = "",
    val connectionFilter: ConnectionFilter = ConnectionFilter.ALL,
    val dynamicRecords: List<DynamicRuleRecord> = emptyList(),
    val dynamicDirectCount: Int = 0,
    val dynamicProxyCount: Int = 0,
    val showAuditSheet: Boolean = false,
    val showResetAuditConfirm: Boolean = false,
    // Wi-Fi / 热点与规则集
    val currentWifi: WifiStatusResult? = null,
    val policy: NetworkPolicySettings = NetworkPolicySettings(),
    val newSsidInput: String = "",
    val mihomoRules: List<MihomoRuleItem> = emptyList(),
    val ruleProviders: List<RuleProviderUi> = emptyList(),
    val ruleProvidersLoaded: Boolean = false,
    val ruleQuery: String = "",
    val isLoading: Boolean = false,
    val busyAction: String? = null,
    val errorMessage: String? = null,
    val wifiErrorMessage: String? = null,
    val rulesErrorMessage: String? = null,
) {
    val filteredApps: List<AppFilterItem>
        get() {
            val q = appQuery.trim().lowercase()
            return apps.filter { app ->
                if (hideSystemApps && app.isSystem && !app.inProxyList && !app.isBlocked) {
                    return@filter false
                }
                if (q.isEmpty()) return@filter true
                app.label.lowercase().contains(q) ||
                    app.packageName.lowercase().contains(q) ||
                    app.userPackageKey.lowercase().contains(q)
            }
        }

    val unknownConnectionsCount: Int
        get() = activeConnections.count { it.source.kind == ConnectionSourceKind.SYSTEM_UNKNOWN }

    val hotspotConnectionsCount: Int
        get() = activeConnections.count { it.source.kind == ConnectionSourceKind.EXTERNAL_DEVICE }

    val filteredConnections: List<ActiveConnectionUi>
        get() {
            val q = connectionQuery.trim().lowercase()
            return activeConnections.filter { conn ->
                val matchesFilter = when (connectionFilter) {
                    ConnectionFilter.ALL -> true
                    ConnectionFilter.PROXY -> !conn.isDirect && !conn.isDnsHijack && !conn.isReject
                    ConnectionFilter.DIRECT -> conn.isDirect
                    ConnectionFilter.HOTSPOT -> conn.source.kind == ConnectionSourceKind.EXTERNAL_DEVICE
                    ConnectionFilter.UNKNOWN -> conn.source.kind == ConnectionSourceKind.SYSTEM_UNKNOWN
                }
                if (!matchesFilter) return@filter false
                if (q.isEmpty()) return@filter true
                conn.source.label.lowercase().contains(q) ||
                    conn.source.subLabel.orEmpty().lowercase().contains(q) ||
                    conn.source.mac.orEmpty().lowercase().contains(q) ||
                    conn.source.deviceIpv4.orEmpty().lowercase().contains(q) ||
                    conn.host.lowercase().contains(q) ||
                    conn.destinationIp.lowercase().contains(q) ||
                    conn.sourceIp.lowercase().contains(q) ||
                    conn.displayTarget.lowercase().contains(q) ||
                    conn.ruleSummary.lowercase().contains(q) ||
                    conn.chainSummary.lowercase().contains(q)
            }
        }

    val appLabelMap: Map<String, String>
        get() = buildMap(apps.size) {
            for (app in apps) {
                putIfAbsent(app.packageName, app.label)
            }
        }

    val activeWifiSsidList: List<String>
        get() = if (policy.wifiListMode == "whitelist") {
            policy.whitelistWifiSsids
        } else {
            policy.blacklistWifiSsids
        }

    val filteredMihomoRules: List<MihomoRuleItem>
        get() {
            val q = ruleQuery.trim().lowercase()
            if (q.isEmpty()) return mihomoRules.take(150)
            return mihomoRules.filter { r ->
                r.payload.lowercase().contains(q) ||
                    r.proxy.lowercase().contains(q) ||
                    r.type.lowercase().contains(q)
            }.take(150)
        }
}

class RulesViewModel(
    private val appFilterRepo: AppFilterRepository,
    private val configRepo: ConfigRepository,
    private val statusRepo: StatusRepository,
    private val dynamicRuleRepo: DynamicRuleRepository,
) : ViewModel() {

    private val _uiState = MutableStateFlow(RulesUiState())
    val uiState: StateFlow<RulesUiState> = _uiState.asStateFlow()

    private val _messages = Channel<String>(Channel.BUFFERED)
    val messages = _messages.receiveAsFlow()

    private var wifiLoadJob: Job? = null
    private var appsLoadJob: Job? = null
    private var rulesLoadJob: Job? = null
    private var connectionsPollJob: Job? = null
    private var connectionsRefreshJob: Job? = null

    fun selectSubTab(tab: RulesSubTab) {
        _uiState.update { it.copy(activeSubTab = tab) }
        if (tab != RulesSubTab.CONNECTIONS) {
            stopConnectionsPolling()
        }
        when (tab) {
            RulesSubTab.CONNECTIONS -> {
                if (_uiState.value.apps.isEmpty()) loadApps()
                refreshDynamicRules()
                refreshConnections()
            }
            RulesSubTab.APP_FILTER -> {
                if (_uiState.value.apps.isEmpty()) loadApps()
            }
            RulesSubTab.RULES_AND_NETWORK -> {
                loadWifiAndHotspot()
                loadMihomoRules()
            }
        }
    }

    fun selectAppFilterMode(mode: AppFilterMode) {
        _uiState.update { it.copy(appFilterMode = mode) }
    }

    fun loadApps() {
        if (appsLoadJob?.isActive == true) return
        appsLoadJob = viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, errorMessage = null) }
            runSuspendCatching { appFilterRepo.loadSnapshot() }
                .onSuccess { snap ->
                    _uiState.update {
                        it.copy(
                            proxyMode = snap.proxyMode,
                            gidList = snap.gidList,
                            apps = snap.apps,
                            pmPermissionLimited = snap.pmPermissionLimited,
                            hasUnsavedProxyFilter = false,
                            hasUnsavedBlockList = false,
                            isLoading = false,
                        )
                    }
                }
                .onFailure { err ->
                    _uiState.update {
                        it.copy(isLoading = false, errorMessage = err.message ?: "加载应用列表失败")
                    }
                }
        }
    }

    fun updateAppQuery(query: String) {
        _uiState.update { it.copy(appQuery = query) }
    }

    fun toggleHideSystemApps() {
        _uiState.update { it.copy(hideSystemApps = !it.hideSystemApps) }
    }

    fun selectProxyMode(mode: String) {
        _uiState.update { it.copy(proxyMode = mode, hasUnsavedProxyFilter = true) }
    }

    fun toggleAppProxy(userPackageKey: String) {
        _uiState.update { st ->
            st.copy(
                apps = st.apps.map { app ->
                    if (app.userPackageKey == userPackageKey) {
                        app.copy(inProxyList = !app.inProxyList)
                    } else {
                        app
                    }
                },
                hasUnsavedProxyFilter = true,
            )
        }
    }

    fun toggleAppBlock(userPackageKey: String) {
        _uiState.update { st ->
            st.copy(
                apps = st.apps.map { app ->
                    if (app.userPackageKey == userPackageKey) {
                        app.copy(isBlocked = !app.isBlocked)
                    } else {
                        app
                    }
                },
                hasUnsavedBlockList = true,
            )
        }
    }

    fun saveProxyFilter() {
        val st = _uiState.value
        val selected = st.apps.filter { it.inProxyList }.map { it.userPackageKey }
        runBusy("正在保存应用分流并重建规则...") {
            appFilterRepo.saveProxyFilter(
                proxyMode = st.proxyMode,
                userPackagesList = selected,
                gidList = st.gidList,
                applyNow = true,
            )
            _uiState.update { it.copy(hasUnsavedProxyFilter = false) }
            _messages.trySend("分流已生效（模式：${st.proxyMode}，共 ${selected.size} 项）")
        }
    }

    fun saveBlockList() {
        val blocked = _uiState.value.apps.filter { it.isBlocked }.map { it.userPackageKey }
        runBusy("正在保存 UID 断网名单并重建规则...") {
            appFilterRepo.saveBlockList(blockedUserPackages = blocked, applyNow = true)
            _uiState.update { it.copy(hasUnsavedBlockList = false) }
            _messages.trySend("已保存断网名单（共 ${blocked.size} 项）")
        }
    }

    // ==================== 当前连接与动态规则闭环 ====================

    fun startConnectionsPolling(intervalMs: Long = CONNECTIONS_POLL_INTERVAL_MS) {
        connectionsPollJob?.cancel()
        connectionsPollJob = viewModelScope.launch {
            if (_uiState.value.apps.isEmpty()) {
                loadApps()
            }
            refreshDynamicRules()
            while (isActive) {
                fetchConnectionsOnce(showLoading = _uiState.value.activeConnections.isEmpty())
                delay(intervalMs)
            }
        }
    }

    fun stopConnectionsPolling() {
        connectionsPollJob?.cancel()
        connectionsPollJob = null
    }

    fun refreshConnections() {
        connectionsRefreshJob?.cancel()
        connectionsRefreshJob = viewModelScope.launch {
            fetchConnectionsOnce(showLoading = true)
        }
    }

    private suspend fun fetchConnectionsOnce(showLoading: Boolean) {
        if (showLoading) {
            _uiState.update { it.copy(connectionsLoading = true) }
        }
        val labels = _uiState.value.appLabelMap
        runSuspendCatching { dynamicRuleRepo.fetchActiveConnections(labels) }
            .onSuccess { snap ->
                _uiState.update {
                    it.copy(
                        connectionsConnected = true,
                        connectionsLoading = false,
                        connectionsError = null,
                        uploadTotal = snap.uploadTotal,
                        downloadTotal = snap.downloadTotal,
                        activeConnections = snap.connections,
                    )
                }
            }
            .onFailure { err ->
                _uiState.update {
                    it.copy(
                        connectionsConnected = false,
                        connectionsLoading = false,
                        connectionsError = err.message ?: "无法连接 Mihomo 核心",
                    )
                }
            }
    }

    fun updateConnectionQuery(query: String) {
        _uiState.update { it.copy(connectionQuery = query) }
    }

    fun selectConnectionFilter(filter: ConnectionFilter) {
        _uiState.update { it.copy(connectionFilter = filter) }
    }

    /** 按 MAC 保存或清除热点设备备注名，并立即刷新当前连接列表展示。 */
    fun setHotspotDeviceAlias(mac: String, alias: String) {
        val macKey = normalizeMacKey(mac)
        if (macKey.isEmpty()) return
        val cleaned = alias.trim().take(32)
        dynamicRuleRepo.setHotspotDeviceAlias(macKey, cleaned)

        _uiState.update { st ->
            st.copy(
                activeConnections = st.activeConnections.map { conn ->
                    if (conn.source.kind == ConnectionSourceKind.EXTERNAL_DEVICE &&
                        conn.source.mac?.let(::normalizeMacKey) == macKey
                    ) {
                        val nextAlias = cleaned.takeIf { it.isNotEmpty() }
                        val nextLabel = ConnectionResolver.formatHotspotLabel(
                            sourceIp = conn.sourceIp,
                            mac = conn.source.mac,
                            customAlias = nextAlias,
                        )
                        conn.copy(
                            source = conn.source.copy(
                                label = nextLabel,
                                customAlias = nextAlias,
                            ),
                        )
                    } else {
                        conn
                    }
                },
            )
        }

        if (cleaned.isNotEmpty()) {
            _messages.trySend("已备注热点设备：$cleaned")
        } else {
            _messages.trySend("已清除热点设备备注")
        }
        viewModelScope.launch {
            fetchConnectionsOnce(showLoading = false)
        }
    }

    /** 一键将单条连接切换为直连或代理（支持默认粒度与展开自定义粒度）。 */
    fun switchConnectionRule(
        conn: ActiveConnectionUi,
        targetAction: DynamicRuleAction,
        matchType: DynamicRuleMatchType = conn.defaultMatchType,
        target: String = conn.defaultMatchTarget,
    ) {
        if (target.isBlank()) {
            _messages.trySend("当前连接缺少可用的域名或目标 IP，无法写入动态规则")
            return
        }
        val actionText = if (targetAction == DynamicRuleAction.DIRECT) "直连" else "代理"
        runBusy("正在写入动态$actionText 规则...") {
            val res = dynamicRuleRepo.applyDynamicRule(
                matchType = matchType,
                target = target,
                action = targetAction,
                sourceLabel = conn.source.label,
                prevAction = if (conn.isDirect) "DIRECT" else "PROXY",
                prevRule = conn.ruleSummary,
                closeMatchingConns = true,
            )
            refreshDynamicRulesSync()
            fetchConnectionsOnce(showLoading = false)
            val reloadHint = if (res.reloaded) "已热重载" else "已落盘（核心未运行）"
            _messages.trySend("已改为$actionText：${res.record.ruleLine}（$reloadHint，断开 ${res.closedConns} 条旧连接）")
        }
    }

    fun closeConnection(id: String) {
        viewModelScope.launch {
            runSuspendCatching { dynamicRuleRepo.closeConnection(id) }
                .onSuccess {
                    _messages.trySend("已断开该连接")
                    fetchConnectionsOnce(showLoading = false)
                }
                .onFailure { err -> _messages.trySend(err.message ?: "断开连接失败") }
        }
    }

    fun closeAllConnections() {
        viewModelScope.launch {
            runSuspendCatching { dynamicRuleRepo.closeAllConnections() }
                .onSuccess {
                    _messages.trySend("已清空全部活跃连接")
                    fetchConnectionsOnce(showLoading = false)
                }
                .onFailure { err -> _messages.trySend(err.message ?: "清空连接失败") }
        }
    }

    fun refreshDynamicRules() {
        viewModelScope.launch {
            runSuspendCatching { refreshDynamicRulesSync() }
        }
    }

    private suspend fun refreshDynamicRulesSync() {
        val list = dynamicRuleRepo.listDynamicRules()
        _uiState.update {
            it.copy(
                dynamicRecords = list.entries,
                dynamicDirectCount = list.directCount,
                dynamicProxyCount = list.proxyCount,
            )
        }
    }

    fun openAuditSheet() {
        _uiState.update { it.copy(showAuditSheet = true) }
        refreshDynamicRules()
    }

    fun dismissAuditSheet() {
        _uiState.update { it.copy(showAuditSheet = false) }
    }

    fun undoDynamicRule(recordId: String) {
        runBusy("正在撤销临时变更...") {
            val res = dynamicRuleRepo.undoDynamicRule(recordId, closeMatchingConns = true)
            refreshDynamicRulesSync()
            fetchConnectionsOnce(showLoading = false)
            _messages.trySend("已撤销临时变更（断开 ${res.closedConns} 条旧连接）")
        }
    }

    fun promoteDynamicRule(recordId: String) {
        runBusy("正在永久保存规则...") {
            val res = dynamicRuleRepo.promoteDynamicRule(recordId, closeMatchingConns = true)
            refreshDynamicRulesSync()
            fetchConnectionsOnce(showLoading = false)
            val groupLabel = if (res.action == DynamicRuleAction.DIRECT) "永久直连" else "永久代理"
            val reloadHint = if (res.reloaded) "已生效" else "已落盘"
            _messages.trySend("已永久保存至$groupLabel：${res.ruleLine}（$reloadHint，已从临时变更清理）")
        }
    }

    fun requestResetDynamicRules() {
        _uiState.update { it.copy(showResetAuditConfirm = true) }
    }

    fun dismissResetDynamicRules() {
        _uiState.update { it.copy(showResetAuditConfirm = false) }
    }

    fun confirmResetDynamicRules() {
        _uiState.update { it.copy(showResetAuditConfirm = false) }
        runBusy("正在一键恢复全部临时变更...") {
            val res = dynamicRuleRepo.resetDynamicRules(closeMatchingConns = true)
            refreshDynamicRulesSync()
            fetchConnectionsOnce(showLoading = false)
            _messages.trySend("已清空 ${res.clearedCount} 条临时变更并恢复默认分流")
        }
    }

    // ==================== Wi-Fi / 热点与规则集 ====================

    private var lastCommittedPolicy: NetworkPolicySettings? = null

    fun loadWifiAndHotspot() {
        wifiLoadJob?.cancel()
        wifiLoadJob = viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, wifiErrorMessage = null) }
            runSuspendCatching {
                val wifi = runSuspendCatching { statusRepo.fetchWifiStatus() }.getOrNull()
                val policy = configRepo.loadNetworkPolicySettings()
                wifi to policy
            }.onSuccess { (wifi, policy) ->
                lastCommittedPolicy = policy
                _uiState.update {
                    it.copy(currentWifi = wifi, policy = policy, isLoading = false, wifiErrorMessage = null)
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(isLoading = false, wifiErrorMessage = err.message ?: "读取网络策略失败")
                }
            }
        }
    }

    fun updatePolicy(transform: (NetworkPolicySettings) -> NetworkPolicySettings) {
        if (_uiState.value.busyAction != null) return
        _uiState.update { it.copy(policy = transform(it.policy)) }
    }

    /** 开关或名单变更后直接原子保存生效（未加载配置或正在提交时安全跳过，失败自动回滚本地状态）。 */
    fun updateAndSavePolicy(transform: (NetworkPolicySettings) -> NetworkPolicySettings) {
        if (_uiState.value.busyAction != null) return
        val previousPolicy = _uiState.value.policy
        if (previousPolicy.sha256.isBlank()) {
            _messages.trySend("配置尚未加载，请先刷新")
            return
        }
        val next = transform(previousPolicy)
        _uiState.update { it.copy(policy = next) }
        runBusy(
            label = "正在保存网络策略...",
            onFailure = { _uiState.update { it.copy(policy = previousPolicy) } },
        ) {
            val saved = configRepo.saveNetworkPolicySettings(next)
            lastCommittedPolicy = saved
            _uiState.update { it.copy(policy = saved, wifiErrorMessage = null) }
            _messages.trySend("网络策略已生效")
        }
    }

    fun updateNewSsidInput(value: String) {
        _uiState.update { it.copy(newSsidInput = value) }
    }

    fun addSsidToActiveList(ssidRaw: String) {
        if (_uiState.value.busyAction != null) return
        val ssid = ssidRaw.trim()
        if (ssid.isEmpty()) return
        _uiState.update { st ->
            val p = st.policy
            val nextPolicy = if (p.wifiListMode == "whitelist") {
                if (ssid in p.whitelistWifiSsids) p else p.copy(whitelistWifiSsids = listOf(ssid) + p.whitelistWifiSsids)
            } else {
                if (ssid in p.blacklistWifiSsids) p else p.copy(blacklistWifiSsids = listOf(ssid) + p.blacklistWifiSsids)
            }
            st.copy(policy = nextPolicy, newSsidInput = "")
        }
    }

    fun removeSsidFromActiveList(ssid: String) {
        if (_uiState.value.busyAction != null) return
        _uiState.update { st ->
            val p = st.policy
            val nextPolicy = if (p.wifiListMode == "whitelist") {
                p.copy(whitelistWifiSsids = p.whitelistWifiSsids - ssid)
            } else {
                p.copy(blacklistWifiSsids = p.blacklistWifiSsids - ssid)
            }
            st.copy(policy = nextPolicy)
        }
    }

    fun saveWifiAndHotspot() {
        if (_uiState.value.busyAction != null) return
        val policy = _uiState.value.policy
        if (policy.sha256.isBlank()) {
            _messages.trySend("尚未成功加载当前配置，已阻止空表单覆盖，请先重试加载")
            return
        }
        val rollbackTarget = lastCommittedPolicy
        runBusy(
            label = "正在原子提交 Wi-Fi 与热点策略...",
            onFailure = {
                if (rollbackTarget != null) {
                    _uiState.update { it.copy(policy = rollbackTarget) }
                }
            },
        ) {
            val saved = configRepo.saveNetworkPolicySettings(policy)
            lastCommittedPolicy = saved
            _uiState.update { it.copy(policy = saved, wifiErrorMessage = null) }
            _messages.trySend("Wi-Fi 旁路与热点策略已保存生效")
        }
    }

    fun loadMihomoRules() {
        rulesLoadJob?.cancel()
        rulesLoadJob = viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, rulesErrorMessage = null) }
            runSuspendCatching {
                val rules = configRepo.fetchMihomoRules()
                val providers = runSuspendCatching { configRepo.fetchRuleProviders() }.getOrDefault(emptyList())
                rules to providers
            }.onSuccess { (rules, providers) ->
                _uiState.update {
                    it.copy(
                        mihomoRules = rules,
                        ruleProviders = providers,
                        ruleProvidersLoaded = true,
                        isLoading = false,
                        rulesErrorMessage = null,
                    )
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(isLoading = false, rulesErrorMessage = err.message ?: "读取分流规则失败（请确认核心正在运行）")
                }
            }
        }
    }

    /** 静默按需加载规则集数量（供诊断页「运行概况」卡片透传展示，不干扰规则页加载态）。 */
    fun ensureRuleProvidersLoaded() {
        if (_uiState.value.ruleProvidersLoaded && _uiState.value.ruleProviders.isNotEmpty()) return
        viewModelScope.launch {
            runSuspendCatching { configRepo.fetchRuleProviders() }
                .onSuccess { providers ->
                    _uiState.update {
                        it.copy(ruleProviders = providers, ruleProvidersLoaded = true)
                    }
                }
        }
    }

    fun updateRuleQuery(query: String) {
        _uiState.update { it.copy(ruleQuery = query) }
    }

    fun refreshRuleProvider(name: String) {
        runBusy("正在更新规则库...") {
            configRepo.updateRuleProvider(name)
            _messages.trySend("规则集「$name」已更新")
            loadMihomoRules()
        }
    }

    /** 一键批量更新全部规则库。 */
    fun refreshAllRuleProviders() {
        val providers = _uiState.value.ruleProviders
        if (providers.isEmpty()) {
            loadMihomoRules()
            _messages.trySend("正在刷新规则库...")
            return
        }
        runBusy("正在更新规则库...") {
            var success = 0
            for (provider in providers) {
                if (runSuspendCatching { configRepo.updateRuleProvider(provider.name) }.isSuccess) {
                    success += 1
                }
            }
            _messages.trySend("已更新 $success / ${providers.size} 项规则库")
            loadMihomoRules()
        }
    }

    private fun runBusy(
        label: String,
        onFailure: ((Throwable) -> Unit)? = null,
        block: suspend () -> Unit,
    ) {
        if (_uiState.value.busyAction != null) return
        viewModelScope.launch {
            _uiState.update { it.copy(busyAction = label) }
            runSuspendCatching { block() }.onFailure { err ->
                onFailure?.invoke(err)
                _messages.trySend(err.message ?: "操作执行失败")
            }
            _uiState.update { it.copy(busyAction = null) }
        }
    }

    override fun onCleared() {
        stopConnectionsPolling()
        super.onCleared()
    }

    companion object {
        const val CONNECTIONS_POLL_INTERVAL_MS: Long = 2_000L
    }
}
