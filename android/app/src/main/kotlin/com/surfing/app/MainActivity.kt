package com.surfing.app

import android.graphics.Color as AndroidColor
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.PredictiveBackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarDuration
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel
import com.surfing.app.core.designsystem.HyperToastHost
import com.surfing.app.core.designsystem.SurfingTheme
import com.surfing.app.core.ipc.ConnectionState
import com.surfing.app.feature.config.ConfigViewModel
import com.surfing.app.feature.diagnostics.DiagnosticsScreen
import com.surfing.app.feature.diagnostics.DiagnosticsViewModel
import com.surfing.app.feature.nodes.NodesScreen
import com.surfing.app.feature.nodes.NodesViewModel
import com.surfing.app.feature.overview.OverviewScreen
import com.surfing.app.feature.overview.OverviewViewModel
import com.surfing.app.feature.rules.RulesScreen
import com.surfing.app.feature.rules.RulesViewModel
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

private enum class MainTab(
    val label: String,
    val glyph: String,
    val pageTitle: String,
    val defaultSub: String,
) {
    OVERVIEW("总览", "◉", "Surfing", "UDS 直连免 Root"),
    NODES("节点", "⇄", "节点与测速", "自动优选 · 自定义锁定 · 稳定性分级"),
    RULES("规则", "◫", "连接与分流", "当前连接动态改直连/代理 · 应用分流"),
    DIAG("诊断", "✦", "诊断与排障", "防火墙自愈 · 安全基线 · 离线兜底"),
}

/**
 * 方案 A（澎湃 OS 4 原生极简卡片风）单 Activity 入口：
 * Edge-to-Edge 全屏沉浸 + Predictive Back 预测性返回 + 4 Tab 底部导航。
 */
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        val app = application as SurfingApp
        val vmFactory = object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T = when (modelClass) {
                OverviewViewModel::class.java -> OverviewViewModel(
                    app.statusRepository,
                    app.proxyRepository,
                    app.connectivityProbeRepository,
                ) as T
                NodesViewModel::class.java -> NodesViewModel(app.proxyRepository) as T
                DiagnosticsViewModel::class.java -> DiagnosticsViewModel(
                    app.statusRepository,
                    app.diagnosticsRepository,
                ) as T
                RulesViewModel::class.java -> RulesViewModel(
                    app.appFilterRepository,
                    app.configRepository,
                    app.statusRepository,
                    app.dynamicRuleRepository,
                ) as T
                ConfigViewModel::class.java -> ConfigViewModel(app.configRepository) as T
                else -> throw IllegalArgumentException("Unknown ViewModel: ${modelClass.name}")
            }
        }

        setContent {
            val systemDark = isSystemInDarkTheme()
            var darkOverride by rememberSaveable { mutableStateOf<Boolean?>(null) }
            val useDark = darkOverride ?: systemDark

            // 跟随浅/深色切换实时刷新 Android 17 Edge-to-Edge 状态栏与导航栏图标对比度
            DisposableEffect(useDark) {
                val barStyle = if (useDark) {
                    SystemBarStyle.dark(AndroidColor.TRANSPARENT)
                } else {
                    SystemBarStyle.light(AndroidColor.TRANSPARENT, AndroidColor.TRANSPARENT)
                }
                enableEdgeToEdge(
                    statusBarStyle = barStyle,
                    navigationBarStyle = barStyle,
                )
                onDispose {}
            }

            SurfingTheme(darkTheme = useDark) {
                SurfingMainShell(
                    vmFactory = vmFactory,
                    onToggleTheme = { darkOverride = !useDark },
                )
            }
        }
    }
}

@Composable
private fun SurfingMainShell(
    vmFactory: ViewModelProvider.Factory,
    onToggleTheme: () -> Unit,
) {
    val overviewVm: OverviewViewModel = viewModel(factory = vmFactory)
    val nodesVm: NodesViewModel = viewModel(factory = vmFactory)
    val rulesVm: RulesViewModel = viewModel(factory = vmFactory)
    val diagVm: DiagnosticsViewModel = viewModel(factory = vmFactory)
    val configVm: ConfigViewModel = viewModel(factory = vmFactory)

    var currentTab by rememberSaveable { mutableStateOf(MainTab.OVERVIEW) }
    val snackbarHostState = remember { SnackbarHostState() }
    val toastScope = rememberCoroutineScope()
    var activeToastJob by remember { mutableStateOf<Job?>(null) }

    fun showToast(message: String) {
        if (message.isBlank()) return
        activeToastJob?.cancel()
        snackbarHostState.currentSnackbarData?.dismiss()
        activeToastJob = toastScope.launch {
            val showJob = launch {
                snackbarHostState.showSnackbar(
                    message = message,
                    duration = SnackbarDuration.Indefinite,
                )
            }
            delay(2_200L)
            snackbarHostState.currentSnackbarData?.dismiss()
            showJob.cancel()
        }
    }

    LaunchedEffect(Unit) {
        overviewVm.messages.collect { showToast(it) }
    }
    LaunchedEffect(Unit) {
        nodesVm.messages.collect { showToast(it) }
    }
    LaunchedEffect(Unit) {
        rulesVm.messages.collect { showToast(it) }
    }
    LaunchedEffect(Unit) {
        diagVm.messages.collect { showToast(it) }
    }
    LaunchedEffect(Unit) {
        configVm.messages.collect { showToast(it) }
    }

    // Android 17 Predictive Back：非总览页侧滑返回先优雅回到总览页
    PredictiveBackHandler(enabled = currentTab != MainTab.OVERVIEW) { progress ->
        try {
            progress.collect { }
            currentTab = MainTab.OVERVIEW
        } catch (_: CancellationException) {
        }
    }

    Scaffold(
        modifier = Modifier.fillMaxSize(),
        containerColor = MaterialTheme.colorScheme.background,
        snackbarHost = { HyperToastHost(hostState = snackbarHostState) },
        topBar = {
            SurfingTopBar(
                currentTab = currentTab,
                overviewVm = overviewVm,
                onToggleTheme = onToggleTheme,
            )
        },
        bottomBar = {
            HyperBottomNavBar(
                currentTab = currentTab,
                onSelect = { tab ->
                    currentTab = tab
                    when (tab) {
                        MainTab.OVERVIEW -> overviewVm.refresh()
                        MainTab.NODES -> nodesVm.refresh()
                        MainTab.DIAG -> diagVm.refreshCoreEnginesIfSupported()
                        else -> Unit
                    }
                },
            )
        },
    ) { innerPadding ->
        Box(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding),
        ) {
            when (currentTab) {
                MainTab.OVERVIEW -> {
                    val overviewState by overviewVm.uiState.collectAsStateWithLifecycle()
                    OverviewScreen(
                        state = overviewState,
                        onToggleMaster = overviewVm::toggleMaster,
                        onToggleGate = overviewVm::toggleGate,
                        onRestartCore = overviewVm::restartCore,
                        onNavigateNodes = {
                            currentTab = MainTab.NODES
                            nodesVm.refresh()
                        },
                        onTestPrimaryDelay = overviewVm::testPrimaryNodeDelay,
                        onStartConnectivityPolling = overviewVm::startConnectivityPolling,
                        onStopConnectivityPolling = overviewVm::stopConnectivityPolling,
                        onRefreshConnectivityNow = overviewVm::refreshConnectivityNow,
                        onSelectMethod = overviewVm::selectProxyMethod,
                        onSelectClashMode = overviewVm::selectClashMode,
                        onToggleIpv6 = overviewVm::toggleIpv6,
                        onToggleWifiBypass = overviewVm::toggleWifiAutoBypass,
                        onRefresh = overviewVm::refresh,
                    )
                }
                MainTab.NODES -> {
                    val nodesState by nodesVm.uiState.collectAsStateWithLifecycle()
                    NodesScreen(
                        state = nodesState,
                        onRefresh = nodesVm::refresh,
                        onToggleExpand = nodesVm::toggleGroupExpanded,
                        onSelectGroupAuto = nodesVm::selectGroupAuto,
                        onLockNode = nodesVm::lockNode,
                        onTestAll = nodesVm::testAllTargetGroups,
                        onTestGroup = nodesVm::testGroup,
                        onTestNode = nodesVm::testSingleNode,
                        onToggleSort = nodesVm::toggleSortByDelay,
                        onUpdateProviders = nodesVm::updateProviders,
                    )
                }
                MainTab.RULES -> {
                    val rulesState by rulesVm.uiState.collectAsStateWithLifecycle()
                    RulesScreen(
                        state = rulesState,
                        onSelectSubTab = rulesVm::selectSubTab,
                        onSelectAppFilterMode = rulesVm::selectAppFilterMode,
                        onReloadApps = rulesVm::loadApps,
                        onAppQueryChange = rulesVm::updateAppQuery,
                        onToggleHideSystem = rulesVm::toggleHideSystemApps,
                        onSelectProxyMode = rulesVm::selectProxyMode,
                        onToggleAppProxy = rulesVm::toggleAppProxy,
                        onToggleAppBlock = rulesVm::toggleAppBlock,
                        onSaveProxyFilter = rulesVm::saveProxyFilter,
                        onSaveBlockList = rulesVm::saveBlockList,
                        onStartConnectionsPolling = rulesVm::startConnectionsPolling,
                        onStopConnectionsPolling = rulesVm::stopConnectionsPolling,
                        onRefreshConnections = rulesVm::refreshConnections,
                        onConnectionQueryChange = rulesVm::updateConnectionQuery,
                        onSelectConnectionFilter = rulesVm::selectConnectionFilter,
                        onSwitchConnectionRule = rulesVm::switchConnectionRule,
                        onCloseConnection = rulesVm::closeConnection,
                        onCloseAllConnections = rulesVm::closeAllConnections,
                        onOpenAuditSheet = rulesVm::openAuditSheet,
                        onDismissAuditSheet = rulesVm::dismissAuditSheet,
                        onUndoDynamicRule = rulesVm::undoDynamicRule,
                        onRequestResetDynamicRules = rulesVm::requestResetDynamicRules,
                        onDismissResetDynamicRules = rulesVm::dismissResetDynamicRules,
                        onConfirmResetDynamicRules = rulesVm::confirmResetDynamicRules,
                        onUpdatePolicy = rulesVm::updatePolicy,
                        onNewSsidChange = rulesVm::updateNewSsidInput,
                        onAddSsid = rulesVm::addSsidToActiveList,
                        onRemoveSsid = rulesVm::removeSsidFromActiveList,
                        onSaveWifiAndHotspot = rulesVm::saveWifiAndHotspot,
                        onReloadWifiAndHotspot = rulesVm::loadWifiAndHotspot,
                        onRuleQueryChange = rulesVm::updateRuleQuery,
                        onRefreshRuleProvider = rulesVm::refreshRuleProvider,
                        onReloadRules = rulesVm::loadMihomoRules,
                    )
                }
                MainTab.DIAG -> {
                    val diagState by diagVm.uiState.collectAsStateWithLifecycle()
                    val configState by configVm.uiState.collectAsStateWithLifecycle()
                    DiagnosticsScreen(
                        state = diagState,
                        configState = configState,
                        onFirewallCheck = diagVm::runFirewallCheck,
                        onFirewallRepair = diagVm::runFirewallRepair,
                        onConfigAudit = diagVm::runConfigAudit,
                        onSelectLogTab = diagVm::selectLogTab,
                        onRefreshLogs = diagVm::refreshLogs,
                        onSyncLocalIps = diagVm::syncLocalIps,
                        onFlushFakeIp = diagVm::flushFakeIpCache,
                        onDnsDomainChange = diagVm::updateDnsDomain,
                        onDnsQuery = diagVm::runDnsQuery,
                        onRequestEmergencyClean = diagVm::requestEmergencyClean,
                        onDismissEmergencyDialog = diagVm::dismissEmergencyDialog,
                        onConfirmEmergencyClean = diagVm::confirmEmergencyClean,
                        onSelectConfigTarget = configVm::selectTarget,
                        onOpenConfigEditor = configVm::openFullEditor,
                        onImportConfigDraft = configVm::openImportedDraft,
                        onOpenSubBlockEditor = configVm::openSubBlockEditor,
                        onConfigDraftChange = configVm::updateDraftContent,
                        onConfigReasonChange = configVm::updateDraftReason,
                        onCloseConfigEditor = configVm::closeEditor,
                        onConfigDryRun = { configVm.submitEditor(dryRun = true) },
                        onConfigCommit = { configVm.submitEditor(dryRun = false) },
                        onRequestRollback = configVm::requestRollback,
                        onDismissRollback = configVm::dismissRollbackDialog,
                        onConfirmRollback = configVm::confirmRollback,
                        onDismissConfigAlert = configVm::dismissValidationAlert,
                        onRefreshIpcWhitelist = configVm::refreshIpcWhitelist,
                        onEnrollIpcWhitelist = configVm::enrollIpcWhitelist,
                        onNotifyConfigMessage = configVm::postMessage,
                        onRefreshCoreEngines = diagVm::refreshCoreEngines,
                        onRequestSwitchCore = diagVm::requestSwitchCore,
                        onDismissSwitchCoreDialog = diagVm::dismissSwitchCoreDialog,
                        onConfirmSwitchCore = diagVm::confirmSwitchCore,
                    )
                }
            }
        }
    }
}

@Composable
private fun HyperBottomNavBar(
    currentTab: MainTab,
    onSelect: (MainTab) -> Unit,
) {
    Surface(
        modifier = Modifier.fillMaxWidth(),
        color = MaterialTheme.colorScheme.surface.copy(alpha = 0.94f),
    ) {
        Column {
            HorizontalDivider(color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f))
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .navigationBarsPadding()
                    .padding(vertical = 8.dp, horizontal = 8.dp),
                horizontalArrangement = Arrangement.SpaceEvenly,
            ) {
                for (tab in MainTab.entries) {
                    val active = tab == currentTab
                    val color = if (active) {
                        MaterialTheme.colorScheme.primary
                    } else {
                        MaterialTheme.colorScheme.onSurfaceVariant
                    }
                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .clickable { onSelect(tab) }
                            .padding(vertical = 4.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Text(text = tab.glyph, fontSize = 19.sp, color = color)
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = tab.label,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.SemiBold,
                            color = color,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun SurfingTopBar(
    currentTab: MainTab,
    overviewVm: OverviewViewModel,
    onToggleTheme: () -> Unit,
) {
    val headerSubtitle = if (currentTab == MainTab.OVERVIEW) {
        val overviewState by overviewVm.uiState.collectAsStateWithLifecycle()
        when (val conn = overviewState.connectionState) {
            is ConnectionState.Connected -> "surfd v${conn.daemonVersion} · ${conn.mode.label}"
            ConnectionState.Connecting -> "正在连接 surfd..."
            is ConnectionState.Error -> "连接异常 · 点击卡片重试"
            ConnectionState.Disconnected -> "尚未连接守护进程"
        }
    } else {
        currentTab.defaultSub
    }

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .statusBarsPadding()
            .padding(start = 22.dp, end = 22.dp, top = 10.dp, bottom = 10.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
            Text(
                text = currentTab.pageTitle,
                fontSize = 24.sp,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onBackground,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Spacer(modifier = Modifier.height(2.dp))
            Text(
                text = headerSubtitle,
                fontSize = 12.sp,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }
        Surface(
            modifier = Modifier
                .size(38.dp)
                .clickable(onClick = onToggleTheme),
            shape = CircleShape,
            color = MaterialTheme.colorScheme.surface,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.onSurface.copy(alpha = 0.08f)),
            shadowElevation = 1.dp,
        ) {
            Box(contentAlignment = Alignment.Center) {
                Text("◐", fontSize = 16.sp, color = MaterialTheme.colorScheme.onSurface)
            }
        }
    }
}
