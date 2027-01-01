package com.helm.app.feature.overview

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.helm.app.core.ipc.ConnectionState
import com.helm.app.core.ipc.runSuspendCatching
import com.helm.app.core.proto.CoreState
import com.helm.app.core.proto.DaemonEventPayload
import com.helm.app.core.proto.FirewallPhase
import com.helm.app.core.proto.GateState
import com.helm.app.core.proto.StatusSnapshot
import com.helm.app.core.proto.WifiStatusResult
import com.helm.app.core.proto.formatCoreEngineLabel
import com.helm.app.data.ConnectivityProbeItem
import com.helm.app.data.ConnectivityProbeRepository
import com.helm.app.data.ConnectivityProbeTarget
import com.helm.app.data.GroupSelectionMode
import com.helm.app.data.ProxyMethodOption
import com.helm.app.data.ProxyRepository
import com.helm.app.data.StatusRepository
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
import kotlinx.coroutines.sync.Mutex

data class OverviewUiState(
    val connectionState: ConnectionState = ConnectionState.Disconnected,
    val status: StatusSnapshot? = null,
    val wifi: WifiStatusResult? = null,
    val wifiControlEnabled: Boolean = false,
    val clashMode: String = "rule",
    val primaryGroupName: String? = null,
    val primaryNodeName: String? = null,
    val primaryNodeProtocol: String? = null,
    val primaryNodeDelayMs: Int? = null,
    val directProxyName: String? = null,
    val isTestingPrimaryDelay: Boolean = false,
    val connectivityProbes: List<ConnectivityProbeItem> =
        ConnectivityProbeTarget.entries.map { ConnectivityProbeItem(it) },
    val isLoading: Boolean = false,
    val busyLabel: String? = null,
    val errorMessage: String? = null,
) {
    val isRunning: Boolean
        get() = status?.coreState == CoreState.RUNNING || status?.firewallPhase == FirewallPhase.READY

    val isGateArmed: Boolean
        get() = status?.gateState != GateState.DISARMED

    val activeMethod: ProxyMethodOption
        get() = status?.let { StatusRepository.resolveMethodOption(it) } ?: ProxyMethodOption.TPROXY

    val isOfflineFallback: Boolean
        get() = (connectionState as? ConnectionState.Connected)?.isOfflineFallback == true

    val coreEngineLabel: String
        get() = formatCoreEngineLabel(status?.coreEngine)

    val coreVersion: String?
        get() = status?.coreVersion?.takeIf { it.isNotBlank() }
}

class OverviewViewModel(
    private val statusRepo: StatusRepository,
    private val proxyRepo: ProxyRepository,
    private val connectivityRepo: ConnectivityProbeRepository? = null,
) : ViewModel() {

    private val _uiState = MutableStateFlow(OverviewUiState())
    val uiState: StateFlow<OverviewUiState> = _uiState.asStateFlow()

    private val _messages = Channel<String>(Channel.BUFFERED)
    val messages = _messages.receiveAsFlow()

    private var primaryDelayTestJob: Job? = null
    private var connectivityPollJob: Job? = null
    private var connectivitySingleJob: Job? = null
    private var lastConnectivityUsedCore: Boolean = false

    init {
        observeConnectionAndEvents()
        observeSharedDelayCache()
        refresh()
    }

    private fun observeSharedDelayCache() {
        viewModelScope.launch {
            proxyRepo.delayCache.collect { cache ->
                _uiState.update { st ->
                    val nodeName = st.primaryNodeName ?: return@update st
                    val cached = cache[nodeName] ?: return@update st
                    if (st.primaryNodeDelayMs == cached) st else st.copy(primaryNodeDelayMs = cached)
                }
            }
        }
    }

    private fun observeConnectionAndEvents() {
        viewModelScope.launch {
            var prevStableState: ConnectionState = _uiState.value.connectionState
            statusRepo.connectionState.collect { conn ->
                _uiState.update { it.copy(connectionState = conn) }
                val upgradedToDirect =
                    conn is ConnectionState.Connected && !conn.isOfflineFallback &&
                        (
                            (prevStableState as? ConnectionState.Connected)?.isOfflineFallback == true ||
                                prevStableState is ConnectionState.Disconnected ||
                                prevStableState is ConnectionState.Error
                            )
                if (conn !is ConnectionState.Connecting) {
                    prevStableState = conn
                }
                if (upgradedToDirect && (_uiState.value.status == null ||
                        _uiState.value.errorMessage != null ||
                        _uiState.value.status?.coreState != CoreState.RUNNING)
                ) {
                    refresh()
                }
            }
        }
        viewModelScope.launch {
            statusRepo.events.collect { event ->
                when (val payload = event.parsePayload()) {
                    is DaemonEventPayload.CoreStateChanged -> {
                        _uiState.update { st ->
                            val cur = st.status ?: return@update st
                            st.copy(
                                status = cur.copy(
                                    coreState = payload.state,
                                    corePid = payload.pid ?: cur.corePid,
                                ),
                            )
                        }
                    }
                    is DaemonEventPayload.FirewallPhaseChanged -> {
                        _uiState.update { st ->
                            val cur = st.status ?: return@update st
                            st.copy(
                                status = cur.copy(
                                    firewallPhase = payload.phase,
                                    gateState = payload.gate,
                                ),
                            )
                        }
                    }
                    is DaemonEventPayload.NetworkChanged -> {
                        _uiState.update { st ->
                            val cur = st.status ?: return@update st
                            st.copy(status = cur.copy(wifiBypassed = payload.wifiBypassed))
                        }
                        runSuspendCatching { statusRepo.fetchWifiStatus() }.onSuccess { w ->
                            _uiState.update { it.copy(wifi = w) }
                        }
                    }
                    is DaemonEventPayload.CoreRolledBack -> {
                        // 回滚提示统一由 DiagnosticsViewModel 负责去重展示，总览仅同步刷新状态
                        refresh()
                    }
                    else -> Unit
                }
            }
        }
    }

    private var refreshJob: Job? = null

    fun refresh() {
        refreshJob?.cancel()
        refreshJob = viewModelScope.launch {
            _uiState.update { it.copy(isLoading = true, errorMessage = null) }
            runSuspendCatching {
                statusRepo.connectAndSubscribe()
                val status = statusRepo.fetchStatus()
                val wifi = runSuspendCatching { statusRepo.fetchWifiStatus() }.getOrNull()
                val wifiCtrl = runSuspendCatching { statusRepo.isWifiControlEnabled() }
                    .getOrDefault(wifi?.networkControlEnabled ?: false)

                val proxySnap = if (status.coreState == CoreState.RUNNING) {
                    runSuspendCatching { proxyRepo.fetchSnapshot() }.getOrNull()
                } else {
                    null
                }
                val primary = proxySnap?.primarySelection
                val resolvedNodeName = primary?.second?.name ?: primary?.first?.effectiveNodeName?.ifBlank { primary.first.name }
                val resolvedProtocol = primary?.second?.protocol
                val cachedDelay = resolvedNodeName?.let { proxyRepo.delayCache.value[it] }
                val resolvedDelay = cachedDelay ?: primary?.second?.delayMs
                val directName = proxySnap?.expandableGroups
                    ?.firstOrNull { it.mode == GroupSelectionMode.DIRECT }
                    ?.name

                _uiState.update {
                    it.copy(
                        status = status,
                        wifi = wifi,
                        wifiControlEnabled = wifiCtrl,
                        clashMode = proxySnap?.clashMode ?: it.clashMode,
                        primaryGroupName = primary?.first?.name,
                        primaryNodeName = resolvedNodeName,
                        primaryNodeProtocol = resolvedProtocol,
                        primaryNodeDelayMs = resolvedDelay,
                        directProxyName = directName ?: it.directProxyName,
                        isLoading = false,
                        errorMessage = null,
                    )
                }

                // 若前台连通性轮询已启动、且之前是在状态未就绪/停机时测的，核心与出口就绪后立即走 Mihomo 统一延迟补测一次
                if (status.coreState == CoreState.RUNNING &&
                    connectivityPollJob?.isActive == true &&
                    !lastConnectivityUsedCore
                ) {
                    refreshConnectivityNow()
                }

                // 若当前出口核心运行中、非直连且尚无有效延迟记录，静默补测一次确保总览页可见真实延迟
                val isDirectExit = resolvedProtocol.equals("Direct", ignoreCase = true) ||
                    resolvedNodeName.equals("DIRECT", ignoreCase = true) ||
                    resolvedNodeName?.contains("本地直连") == true
                if (status.coreState == CoreState.RUNNING &&
                    !isDirectExit &&
                    !resolvedNodeName.isNullOrBlank() &&
                    resolvedDelay == null
                ) {
                    testPrimaryNodeDelay()
                }
            }.onFailure { err ->
                _uiState.update {
                    it.copy(
                        isLoading = false,
                        errorMessage = err.message ?: "连接守护进程失败",
                    )
                }
            }
        }
    }

    fun toggleMaster(enable: Boolean) {
        runAction(if (enable) "正在启动代理..." else "正在停止代理...") {
            val next = statusRepo.setMasterEnabled(enable)
            _uiState.update { it.copy(status = next) }
            _messages.trySend(if (enable) "代理已启动并挂载防火墙规则" else "代理已停止，防火墙规则已清零")
            refresh()
            triggerConnectivityRefreshIfActive()
        }
    }

    fun toggleGate() {
        val current = _uiState.value
        if (!current.isRunning) {
            _messages.trySend("请先开启代理服务")
            return
        }
        if (current.activeMethod == ProxyMethodOption.TUN || current.status?.gateState == GateState.UNKNOWN) {
            _messages.trySend("当前 TUN 模式不支持暂停直连门控，请使用总开关启停")
            return
        }
        val targetArmed = !current.isGateArmed
        runAction(if (targetArmed) "正在恢复代理..." else "正在瞬时暂停...") {
            val next = statusRepo.setGateArmed(targetArmed)
            _uiState.update { it.copy(status = next) }
            _messages.trySend(if (targetArmed) "已恢复代理接管 (Arm)" else "已瞬时放行直连 (Disarm)")
            triggerConnectivityRefreshIfActive()
        }
    }

    fun restartCore() {
        runAction("正在重启 ${_uiState.value.coreEngineLabel} 核心...") {
            val next = statusRepo.restartCore()
            _uiState.update { it.copy(status = next) }
            _messages.trySend("核心重启成功（PID ${next.corePid ?: "-"}）")
            refresh()
            triggerConnectivityRefreshIfActive()
        }
    }

    fun selectProxyMethod(option: ProxyMethodOption) {
        if (_uiState.value.status?.coreEngine.equals("meow", ignoreCase = true) &&
            (option == ProxyMethodOption.MIXED || option == ProxyMethodOption.TUN)
        ) {
            _messages.trySend("当前核心 meow 仅支持 TPROXY / REDIRECT；如需 MIXED / TUN 请切换至 mihomo 核心")
            return
        }
        if (option == _uiState.value.activeMethod) return
        runAction("正在切换为 ${option.label}...") {
            val next = statusRepo.setProxyMethod(option)
            _uiState.update { it.copy(status = next) }
            _messages.trySend("已切换透明代理方式为 ${option.label}")
            triggerConnectivityRefreshIfActive()
        }
    }

    fun selectClashMode(mode: String) {
        if (mode == _uiState.value.clashMode) return
        runAction("正在切换分流模式...") {
            proxyRepo.setClashMode(mode)
            _uiState.update { it.copy(clashMode = mode) }
            val label = when (mode) {
                "global" -> "全局代理"
                "direct" -> "全局直连"
                else -> "规则分流"
            }
            _messages.trySend("Clash 模式已切为 $label")
            triggerConnectivityRefreshIfActive()
        }
    }

    /** 原地单测当前主出口节点延迟并同步写入共享持久缓存（超时静默标记不弹提醒）。 */
    fun testPrimaryNodeDelay() {
        val st = _uiState.value
        val nodeName = st.primaryNodeName?.takeIf { it.isNotBlank() } ?: return
        if (!st.isRunning || st.isTestingPrimaryDelay) return
        if (st.primaryNodeProtocol.equals("Direct", ignoreCase = true) ||
            nodeName.equals("DIRECT", ignoreCase = true) ||
            nodeName.contains("本地直连")
        ) {
            return
        }
        primaryDelayTestJob?.cancel()
        primaryDelayTestJob = viewModelScope.launch {
            _uiState.update { it.copy(isTestingPrimaryDelay = true) }
            val delayMs = runSuspendCatching { proxyRepo.testSingleNode(nodeName) }.getOrDefault(-1)
            _uiState.update { cur ->
                if (cur.primaryNodeName == nodeName) {
                    cur.copy(primaryNodeDelayMs = delayMs, isTestingPrimaryDelay = false)
                } else {
                    cur.copy(isTestingPrimaryDelay = false)
                }
            }
        }
    }

    /** 仅在总览页前台（ON_RESUME）启动：立即探测一次并每 15 秒低频刷新 Huawei / Google / Cloudflare 延迟。 */
    fun startConnectivityPolling(intervalMs: Long = CONNECTIVITY_POLL_INTERVAL_MS) {
        if (connectivityRepo == null) return
        connectivityPollJob?.cancel()
        connectivityPollJob = viewModelScope.launch {
            while (isActive) {
                runConnectivityProbeOnce()
                delay(intervalMs)
            }
        }
    }

    /** 离开总览页或切入后台（ON_PAUSE / onDispose）时立即停止自动刷新与在途请求，零后台流量。 */
    fun stopConnectivityPolling() {
        connectivityPollJob?.cancel()
        connectivityPollJob = null
        connectivitySingleJob?.cancel()
        connectivitySingleJob = null
        _uiState.update { st ->
            st.copy(connectivityProbes = st.connectivityProbes.map { it.copy(isTesting = false) })
        }
    }

    /** 用户手动点击连通性延迟栏时立即触发一次重测。 */
    fun refreshConnectivityNow() {
        if (connectivityRepo == null) return
        connectivitySingleJob?.cancel()
        connectivitySingleJob = viewModelScope.launch {
            runConnectivityProbeOnce()
        }
    }

    private fun triggerConnectivityRefreshIfActive() {
        if (connectivityPollJob?.isActive == true) {
            refreshConnectivityNow()
        }
    }

    private val connectivityProbeMutex = Mutex()

    private suspend fun runConnectivityProbeOnce() {
        val repo = connectivityRepo ?: return
        if (!connectivityProbeMutex.tryLock()) return
        try {
            val snapshot = _uiState.value
            val useCore = snapshot.isRunning
            lastConnectivityUsedCore = useCore
            val exitProxy = snapshot.primaryGroupName?.takeIf { it.isNotBlank() }
                ?: snapshot.primaryNodeName?.takeIf { it.isNotBlank() }
            val directProxy = snapshot.directProxyName

            _uiState.update { st ->
                st.copy(connectivityProbes = st.connectivityProbes.map { it.copy(isTesting = true) })
            }
            try {
                repo.probeAll(
                    primaryProxyName = exitProxy,
                    directProxyName = directProxy,
                    coreRunning = useCore,
                ) { target, delayMs ->
                    _uiState.update { st ->
                        st.copy(
                            connectivityProbes = st.connectivityProbes.map { item ->
                                if (item.target == target) {
                                    item.copy(delayMs = delayMs, isTesting = false)
                                } else {
                                    item
                                }
                            },
                        )
                    }
                }
            } finally {
                _uiState.update { st ->
                    st.copy(connectivityProbes = st.connectivityProbes.map { it.copy(isTesting = false) })
                }
            }
        } finally {
            connectivityProbeMutex.unlock()
        }
    }

    override fun onCleared() {
        stopConnectivityPolling()
        super.onCleared()
    }

    companion object {
        const val CONNECTIVITY_POLL_INTERVAL_MS: Long = 15_000L
    }

    fun toggleIpv6(enabled: Boolean) {
        runAction("正在更新 IPv6 代理配置...") {
            val next = statusRepo.setIpv6Enabled(enabled)
            _uiState.update { it.copy(status = next) }
            _messages.trySend(if (enabled) "已开启 IPv6 双栈代理" else "已禁用 IPv6 并挂载防泄露保护")
        }
    }

    fun toggleWifiAutoBypass(enabled: Boolean) {
        runAction("正在更新 Wi-Fi 自动旁路...") {
            val next = statusRepo.setWifiControlEnabled(enabled)
            _uiState.update { it.copy(status = next, wifiControlEnabled = enabled) }
            _messages.trySend(if (enabled) "已开启 Wi-Fi 自动旁路策略" else "已关闭 Wi-Fi 自动旁路")
        }
    }

    private fun runAction(label: String, block: suspend () -> Unit) {
        if (_uiState.value.busyLabel != null) return
        viewModelScope.launch {
            _uiState.update { it.copy(busyLabel = label, errorMessage = null) }
            runSuspendCatching { block() }.onFailure { err ->
                val msg = err.message ?: "操作执行失败"
                _uiState.update { it.copy(errorMessage = msg) }
                _messages.trySend(msg)
            }
            _uiState.update { it.copy(busyLabel = null) }
        }
    }
}
