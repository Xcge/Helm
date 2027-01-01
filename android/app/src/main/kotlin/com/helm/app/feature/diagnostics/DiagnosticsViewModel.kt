package com.helm.app.feature.diagnostics

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.helm.app.core.ipc.ConnectionState
import com.helm.app.core.ipc.runSuspendCatching
import com.helm.app.core.proto.ConfigAuditResult
import com.helm.app.core.proto.CoreEngineInfo
import com.helm.app.core.proto.CoreEnginesResult
import com.helm.app.core.proto.DaemonCaps
import com.helm.app.core.proto.DaemonEventPayload
import com.helm.app.core.proto.FirewallCheckResult
import com.helm.app.core.proto.FirewallRepairResult
import com.helm.app.core.proto.LogChannel
import com.helm.app.core.proto.LogTailChannel
import com.helm.app.core.proto.StatusSnapshot
import com.helm.app.core.proto.formatCoreEngineLabel
import com.helm.app.data.DiagnosticsRepository
import com.helm.app.data.StatusRepository
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.channels.Channel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.receiveAsFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import java.util.concurrent.atomic.AtomicLong

enum class LogViewTab(val label: String) {
    LIVE_ALL("实时"),
    HELMD("helmd"),
    MIHOMO("mihomo"),
    MIHOMO_ERROR("报错日志"),
    FIREWALL("fw"),
}

data class LiveLogLine(
    val id: Long = 0L,
    val channel: LogChannel,
    val level: String,
    val line: String,
    val rendered: String = "[${level}] [${channel.name.lowercase()}] $line",
)

data class DiagnosticsUiState(
    val isOfflineFallback: Boolean = false,
    val fwCheck: FirewallCheckResult? = null,
    val fwRepair: FirewallRepairResult? = null,
    val audit: ConfigAuditResult? = null,
    val selectedLogTab: LogViewTab = LogViewTab.LIVE_ALL,
    val liveLogs: List<LiveLogLine> = emptyList(),
    val tailedLogs: List<String> = emptyList(),
    val dnsDomain: String = "www.google.com",
    val dnsResult: String? = null,
    val showEmergencyDialog: Boolean = false,
    val busyAction: String? = null,
    val coreEngines: CoreEnginesResult? = null,
    val isLoadingEngines: Boolean = false,
    val isSwitchingCore: Boolean = false,
    val pendingSwitchTarget: String? = null,
    val lastCoreRollbackReason: String? = null,
    val lastCoreSwitchError: String? = null,
    val coreSwitchSupported: Boolean = false,
    val runtimeStatus: StatusSnapshot? = null,
) {
    val activeEngine: String
        get() = coreEngines?.activeEngine ?: runtimeStatus?.coreEngine ?: "mihomo"

    val activeEngineLabel: String
        get() = formatCoreEngineLabel(activeEngine)

    val mihomoEngineInfo: CoreEngineInfo?
        get() = coreEngines?.engines?.firstOrNull { it.engine.equals("mihomo", ignoreCase = true) }

    val meowEngineInfo: CoreEngineInfo?
        get() = coreEngines?.engines?.firstOrNull { it.engine.equals("meow", ignoreCase = true) }

    val activeEngineInfo: CoreEngineInfo?
        get() = coreEngines?.engines?.firstOrNull { it.engine.equals(activeEngine, ignoreCase = true) }

    val isMeowAvailable: Boolean
        get() = meowEngineInfo?.available == true

    val displayedLogLines: List<String>
        get() = when (selectedLogTab) {
            LogViewTab.LIVE_ALL -> liveLogs.map { it.rendered }
            LogViewTab.FIREWALL -> liveLogs
                .filter { it.channel == LogChannel.FIREWALL }
                .map { "[${it.level}] [fw] ${it.line}" }
            LogViewTab.HELMD,
            LogViewTab.MIHOMO,
            LogViewTab.MIHOMO_ERROR -> tailedLogs
        }
}

class DiagnosticsViewModel(
    private val statusRepo: StatusRepository,
    private val diagRepo: DiagnosticsRepository,
) : ViewModel() {

    private val _uiState = MutableStateFlow(DiagnosticsUiState())
    val uiState: StateFlow<DiagnosticsUiState> = _uiState.asStateFlow()

    private val _messages = Channel<String>(Channel.BUFFERED)
    val messages = _messages.receiveAsFlow()

    private val nextLogId = AtomicLong(1L)
    private val pendingLiveLogsLock = Any()
    private val pendingLiveLogs = ArrayDeque<LiveLogLine>()
    private var logFlushJob: Job? = null
    private var tailLoadJob: Job? = null
    private var enginesLoadJob: Job? = null
    private var statusLoadJob: Job? = null
    private var lightCheckJob: Job? = null

    init {
        viewModelScope.launch {
            statusRepo.connectionState.collect { conn ->
                val connected = conn as? ConnectionState.Connected
                val offline = connected?.isOfflineFallback == true
                val supported = connected?.hasCap(DaemonCaps.CORE_SWITCH) == true
                _uiState.update {
                    it.copy(
                        isOfflineFallback = offline,
                        coreSwitchSupported = supported,
                    )
                }
                if (connected != null && !offline) {
                    refreshRuntimeStatus()
                }
                if (supported && !offline) {
                    refreshCoreEngines(silent = true)
                }
            }
        }
        viewModelScope.launch {
            diagRepo.events.collect { event ->
                when (val payload = event.parsePayload()) {
                    is DaemonEventPayload.LogLine -> {
                        val entry = LiveLogLine(
                            id = nextLogId.getAndIncrement(),
                            channel = payload.channel,
                            level = payload.level,
                            line = payload.line,
                        )
                        synchronized(pendingLiveLogsLock) {
                            pendingLiveLogs.addFirst(entry)
                            while (pendingLiveLogs.size > 200) {
                                pendingLiveLogs.removeLast()
                            }
                        }
                        scheduleLiveLogFlush()
                    }
                    is DaemonEventPayload.CoreStateChanged,
                    is DaemonEventPayload.FirewallPhaseChanged -> {
                        refreshRuntimeStatus()
                    }
                    is DaemonEventPayload.CoreRolledBack -> {
                        val fromLabel = formatCoreEngineLabel(payload.from)
                        val toLabel = formatCoreEngineLabel(payload.to)
                        val detail = payload.reason.trim().ifEmpty { "新内核探活失败" }
                        // 主动切核在途时由 executeSwitchCore 统一更新横幅并弹出一次 Toast，避免事件流重复弹第 2 条
                        if (!_uiState.value.isSwitchingCore) {
                            val summary = "$fromLabel → $toLabel：$detail"
                            _uiState.update {
                                it.copy(
                                    lastCoreRollbackReason = summary,
                                    lastCoreSwitchError = null,
                                )
                            }
                            _messages.trySend("$fromLabel 已自动回滚至 $toLabel：$detail")
                        }
                        refreshRuntimeStatus()
                        refreshCoreEnginesIfSupported()
                    }
                    else -> Unit
                }
            }
        }
    }

    fun refreshRuntimeStatus() {
        statusLoadJob?.cancel()
        statusLoadJob = viewModelScope.launch {
            runSuspendCatching { statusRepo.fetchStatus() }
                .onSuccess { snap ->
                    _uiState.update { it.copy(runtimeStatus = snap) }
                }
        }
    }

    private fun scheduleLiveLogFlush() {
        if (logFlushJob?.isActive == true) return
        logFlushJob = viewModelScope.launch {
            delay(150L)
            val batch = synchronized(pendingLiveLogsLock) {
                if (pendingLiveLogs.isEmpty()) return@synchronized emptyList()
                val copy = pendingLiveLogs.toList()
                pendingLiveLogs.clear()
                copy
            }
            if (batch.isNotEmpty()) {
                _uiState.update { st ->
                    st.copy(liveLogs = (batch + st.liveLogs).take(200))
                }
            }
        }
    }

    /** 进诊断页按需轻量巡检：非离线且尚无巡检结果时静默刷新 `fwCheck`，不抢占 `busyAction` 也不弹 Toast。 */
    fun ensureFirewallChecked() {
        val st = _uiState.value
        if (st.isOfflineFallback || st.fwCheck != null || lightCheckJob?.isActive == true) return
        lightCheckJob = viewModelScope.launch {
            runSuspendCatching { diagRepo.checkFirewall() }
                .onSuccess { res ->
                    _uiState.update { it.copy(fwCheck = res) }
                }
        }
    }

    fun runFirewallCheck() {
        runAction("正在巡检防火墙...") {
            val res = diagRepo.checkFirewall()
            _uiState.update { it.copy(fwCheck = res) }
            _messages.trySend(
                if (res.ok) "防火墙巡检通过（${res.elapsedMs}ms）" else "巡检发现 ${res.issues.size} 项缺失",
            )
        }
    }

    fun runFirewallRepair() {
        runAction("正在执行防火墙巡检自愈...") {
            val res = diagRepo.repairFirewall()
            _uiState.update { it.copy(fwRepair = res) }
            runSuspendCatching { diagRepo.checkFirewall() }.onSuccess { checked ->
                _uiState.update { it.copy(fwCheck = checked) }
            }
            refreshRuntimeStatus()
            _messages.trySend(
                if (res.repaired) {
                    "已自动修复 ${res.issuesBefore.size} 项异常规则（${res.elapsedMs}ms）"
                } else {
                    "规则完整健康，无需重建（${res.elapsedMs}ms）"
                },
            )
        }
    }

    fun runConfigAudit() {
        runAction("正在执行安全基线审计...") {
            val res = diagRepo.auditConfig()
            _uiState.update { it.copy(audit = res) }
            _messages.trySend(
                if (res.ok) "配置安全与端口一致性审计通过" else "审计发现潜在风险或端口不一致",
            )
        }
    }

    fun selectLogTab(tab: LogViewTab) {
        _uiState.update { it.copy(selectedLogTab = tab) }
        val tailChannel = when (tab) {
            LogViewTab.HELMD -> LogTailChannel.HELMD
            LogViewTab.MIHOMO -> LogTailChannel.MIHOMO
            LogViewTab.MIHOMO_ERROR -> LogTailChannel.MIHOMO_ERROR
            LogViewTab.LIVE_ALL, LogViewTab.FIREWALL -> null
        }
        if (tailChannel != null) {
            loadTailLogs(tailChannel)
        }
    }

    fun refreshLogs() {
        selectLogTab(_uiState.value.selectedLogTab)
    }

    private fun loadTailLogs(channel: LogTailChannel) {
        tailLoadJob?.cancel()
        tailLoadJob = viewModelScope.launch {
            runSuspendCatching { diagRepo.tailLogs(channel, maxLines = 150) }
                .onSuccess { res ->
                    _uiState.update { it.copy(tailedLogs = res.lines.reversed()) }
                }
                .onFailure { err ->
                    _messages.trySend(err.message ?: "读取日志文件失败")
                }
        }
    }

    fun syncLocalIps() {
        runAction("正在同步本机防回环 IP...") {
            val updated = diagRepo.syncLocalIps()
            _messages.trySend(if (updated) "已刷新 LOCAL_IP_V4/V6 防回环链" else "本机 IP 无变化，已跳过")
        }
    }

    fun flushFakeIpCache() {
        runAction("正在清理 Fake-IP 缓存...") {
            diagRepo.flushFakeIpCache()
            _messages.trySend("Fake-IP 缓存已清理")
        }
    }

    fun updateDnsDomain(domain: String) {
        _uiState.update { it.copy(dnsDomain = domain) }
    }

    fun runDnsQuery() {
        val domain = _uiState.value.dnsDomain.trim()
        if (domain.isEmpty()) return
        runAction("正在查询 DNS...") {
            val res = diagRepo.queryDns(domain)
            _uiState.update { it.copy(dnsResult = res.toString()) }
        }
    }

    fun requestEmergencyClean() {
        _uiState.update { it.copy(showEmergencyDialog = true) }
    }

    fun dismissEmergencyDialog() {
        _uiState.update { it.copy(showEmergencyDialog = false) }
    }

    fun confirmEmergencyClean() {
        _uiState.update { it.copy(showEmergencyDialog = false) }
        runAction("正在执行紧急逃生清理...") {
            val (ok, issues) = diagRepo.emergencyClean()
            _messages.trySend(
                if (ok) {
                    "紧急逃生清理完成，已恢复 tether_offload=1 与直连网络"
                } else {
                    "清理后仍有残留项：${issues.joinToString(", ")}"
                },
            )
        }
    }

    fun refreshCoreEnginesIfSupported() {
        val conn = statusRepo.connectionState.value as? ConnectionState.Connected
        val supported = conn?.hasCap(DaemonCaps.CORE_SWITCH) == true || _uiState.value.coreSwitchSupported
        if (!supported || conn?.isOfflineFallback == true) return
        refreshCoreEngines(silent = true)
    }

    fun refreshCoreEngines(silent: Boolean = false) {
        enginesLoadJob?.cancel()
        enginesLoadJob = viewModelScope.launch {
            _uiState.update { it.copy(isLoadingEngines = true) }
            runSuspendCatching { diagRepo.getCoreEngines() }
                .onSuccess { res ->
                    _uiState.update {
                        it.copy(
                            coreEngines = res,
                            isLoadingEngines = false,
                            coreSwitchSupported = true,
                        )
                    }
                }
                .onFailure { err ->
                    _uiState.update { it.copy(isLoadingEngines = false) }
                    if (!silent) {
                        _messages.trySend(err.message ?: "读取可用代理内核失败")
                    }
                }
        }
    }

    fun requestSwitchCore(targetEngine: String) {
        val st = _uiState.value
        val normalized = targetEngine.trim().lowercase()
        if (st.busyAction != null || st.isSwitchingCore) return
        if (normalized == st.activeEngine.lowercase()) return
        if (normalized == "meow" && !st.isMeowAvailable) {
            _messages.trySend("未检测到 meow 内核二进制，无法切换")
            return
        }
        _uiState.update { it.copy(pendingSwitchTarget = normalized) }
    }

    fun dismissSwitchCoreDialog() {
        _uiState.update { it.copy(pendingSwitchTarget = null) }
    }

    fun confirmSwitchCore() {
        val target = _uiState.value.pendingSwitchTarget ?: return
        _uiState.update { it.copy(pendingSwitchTarget = null) }
        executeSwitchCore(target)
    }

    private fun executeSwitchCore(targetEngine: String) {
        if (_uiState.value.busyAction != null || _uiState.value.isSwitchingCore) return
        val targetLabel = formatCoreEngineLabel(targetEngine)
        viewModelScope.launch {
            _uiState.update {
                it.copy(
                    isSwitchingCore = true,
                    busyAction = "正在切换至 $targetLabel...",
                    lastCoreRollbackReason = null,
                    lastCoreSwitchError = null,
                )
            }
            try {
                val res = diagRepo.switchCore(
                    targetEngine = targetEngine,
                    verifyTimeoutMs = 10_000L,
                    autoRollback = true,
                )
                if (res.rolledBack) {
                    val activeLabel = formatCoreEngineLabel(res.activeEngine)
                    val reason = res.reason?.trim()?.takeIf { it.isNotEmpty() } ?: "新内核探活失败"
                    _uiState.update {
                        it.copy(
                            lastCoreRollbackReason = reason,
                            lastCoreSwitchError = null,
                        )
                    }
                    _messages.trySend("切换失败并已自动回滚至 $activeLabel：$reason")
                } else {
                    val activeLabel = formatCoreEngineLabel(res.activeEngine)
                    _messages.trySend("已热切换至 $activeLabel（耗时 ${res.elapsedMs}ms，PID ${res.corePid}）")
                }
            } catch (err: CancellationException) {
                throw err
            } catch (err: Throwable) {
                val msg = err.message?.takeIf { it.isNotBlank() } ?: "切换内核失败"
                _uiState.update {
                    it.copy(
                        lastCoreRollbackReason = null,
                        lastCoreSwitchError = msg,
                    )
                }
                _messages.trySend(msg)
            } finally {
                _uiState.update { it.copy(isSwitchingCore = false, busyAction = null) }
                refreshRuntimeStatus()
                refreshCoreEnginesIfSupported()
                val curTab = _uiState.value.selectedLogTab
                if (curTab == LogViewTab.MIHOMO || curTab == LogViewTab.MIHOMO_ERROR) {
                    refreshLogs()
                }
            }
        }
    }

    private fun runAction(label: String, block: suspend () -> Unit) {
        if (_uiState.value.busyAction != null) return
        viewModelScope.launch {
            _uiState.update { it.copy(busyAction = label) }
            runSuspendCatching { block() }.onFailure { err ->
                _messages.trySend(err.message ?: "诊断操作失败")
            }
            _uiState.update { it.copy(busyAction = null) }
        }
    }
}
