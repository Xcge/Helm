package com.helm.app

import android.graphics.Color as AndroidColor
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.SystemBarStyle
import androidx.activity.compose.PredictiveBackHandler
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.slideInHorizontally
import androidx.compose.animation.slideOutHorizontally
import androidx.compose.animation.togetherWith
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.statusBarsPadding
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.MaterialTheme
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
import com.helm.app.core.designsystem.FloatingGlassNavBar
import com.helm.app.core.designsystem.FloatingNavItem
import com.helm.app.core.designsystem.HyperMotionTokens
import com.helm.app.core.designsystem.HyperToastHost
import com.helm.app.core.designsystem.LocalMotionReduced
import com.helm.app.core.designsystem.HelmTheme
import com.helm.app.feature.config.ConfigValidationAlertDialog
import com.helm.app.feature.config.ConfigViewModel
import com.helm.app.feature.config.EditorMode
import com.helm.app.feature.config.SecurityAuthScreen
import com.helm.app.feature.config.SubscriptionSettingsScreen
import com.helm.app.feature.diagnostics.DiagnosticsScreen
import com.helm.app.feature.diagnostics.DiagnosticsViewModel
import com.helm.app.feature.nodes.NodesScreen
import com.helm.app.feature.nodes.NodesViewModel
import com.helm.app.feature.overview.OverviewScreen
import com.helm.app.feature.overview.OverviewViewModel
import com.helm.app.feature.rules.RulesScreen
import com.helm.app.feature.rules.RulesViewModel
import dev.chrisbanes.haze.hazeSource
import dev.chrisbanes.haze.rememberHazeState
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch

private enum class DiagSubPage {
    NONE,
    SUBSCRIPTION_SETTINGS,
    SECURITY_AUTH,
}

private enum class MainTab(
    val label: String,
    val glyph: String,
    val pageTitle: String,
) {
    OVERVIEW("总览", "◉", "Helm"),
    NODES("节点", "⇄", "节点"),
    RULES("规则", "◫", "规则"),
    DIAG("诊断", "✦", "诊断"),
}

/**
 * 方案 A（澎湃 OS 4 原生极简卡片风）单 Activity 入口：
 * Edge-to-Edge 全屏沉浸 + Predictive Back 预测性返回 + 4 Tab 底部导航。
 */
class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        val app = application as HelmApp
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

            HelmTheme(darkTheme = useDark) {
                HelmMainShell(
                    vmFactory = vmFactory,
                    onToggleTheme = { darkOverride = !useDark },
                )
            }
        }
    }
}

@Composable
private fun HelmMainShell(
    vmFactory: ViewModelProvider.Factory,
    onToggleTheme: () -> Unit,
) {
    val overviewVm: OverviewViewModel = viewModel(factory = vmFactory)
    val nodesVm: NodesViewModel = viewModel(factory = vmFactory)
    val rulesVm: RulesViewModel = viewModel(factory = vmFactory)
    val diagVm: DiagnosticsViewModel = viewModel(factory = vmFactory)
    val configVm: ConfigViewModel = viewModel(factory = vmFactory)

    var currentTab by rememberSaveable { mutableStateOf(MainTab.OVERVIEW) }
    var diagSubPage by rememberSaveable { mutableStateOf(DiagSubPage.NONE) }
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

    // Android 17 Predictive Back：非总览页侧滑返回先优雅回到总览页（二级页由各自内部 PredictiveBackHandler 优先消费）
    PredictiveBackHandler(enabled = diagSubPage == DiagSubPage.NONE && currentTab != MainTab.OVERVIEW) { progress ->
        try {
            progress.collect { }
            currentTab = MainTab.OVERVIEW
        } catch (_: CancellationException) {
        }
    }

    val hazeState = rememberHazeState()
    val reducedMotion = LocalMotionReduced.current
    val navItems = remember {
        MainTab.entries.map { FloatingNavItem(value = it, label = it.label, glyph = it.glyph) }
    }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
    ) {
        // 下层内容区：标记为 hazeSource，列表滚过底部胶囊下方即可呈现真实磨砂透视
        Column(
            modifier = Modifier
                .fillMaxSize()
                .hazeSource(state = hazeState),
        ) {
            HelmTopBar(
                currentTab = currentTab,
                onToggleTheme = onToggleTheme,
            )

            AnimatedContent(
                targetState = currentTab,
                modifier = Modifier
                    .weight(1f)
                    .fillMaxWidth(),
                transitionSpec = {
                    val forward = targetState.ordinal >= initialState.ordinal
                    val enterAnim = fadeIn(HyperMotionTokens.tabFadeIn(reducedMotion)) +
                        slideInHorizontally(HyperMotionTokens.tabSlideOffset(reducedMotion)) { w ->
                            if (forward) w / 16 else -w / 16
                        }
                    val exitAnim = fadeOut(HyperMotionTokens.tabFadeOut(reducedMotion))
                    enterAnim togetherWith exitAnim
                },
                label = "main_tab_transition",
            ) { tab ->
                when (tab) {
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
                            onSetHotspotDeviceAlias = rulesVm::setHotspotDeviceAlias,
                            onOpenAuditSheet = rulesVm::openAuditSheet,
                            onDismissAuditSheet = rulesVm::dismissAuditSheet,
                            onUndoDynamicRule = rulesVm::undoDynamicRule,
                            onPromoteDynamicRule = rulesVm::promoteDynamicRule,
                            onRequestResetDynamicRules = rulesVm::requestResetDynamicRules,
                            onDismissResetDynamicRules = rulesVm::dismissResetDynamicRules,
                            onConfirmResetDynamicRules = rulesVm::confirmResetDynamicRules,
                            onUpdatePolicy = rulesVm::updatePolicy,
                            onUpdateAndSavePolicy = rulesVm::updateAndSavePolicy,
                            onNewSsidChange = rulesVm::updateNewSsidInput,
                            onAddSsid = rulesVm::addSsidToActiveList,
                            onRemoveSsid = rulesVm::removeSsidFromActiveList,
                            onSaveWifiAndHotspot = rulesVm::saveWifiAndHotspot,
                            onReloadWifiAndHotspot = rulesVm::loadWifiAndHotspot,
                            onRuleQueryChange = rulesVm::updateRuleQuery,
                            onRefreshAllRuleProviders = rulesVm::refreshAllRuleProviders,
                            onReloadRules = rulesVm::loadMihomoRules,
                        )
                    }
                    MainTab.DIAG -> {
                        val diagState by diagVm.uiState.collectAsStateWithLifecycle()
                        val configState by configVm.uiState.collectAsStateWithLifecycle()
                        val overviewState by overviewVm.uiState.collectAsStateWithLifecycle()
                        val rulesState by rulesVm.uiState.collectAsStateWithLifecycle()
                        DiagnosticsScreen(
                            state = diagState,
                            configState = configState,
                            runtimeStatus = diagState.runtimeStatus ?: overviewState.status,
                            ruleProviderCount = rulesState.ruleProviders.size.takeIf {
                                rulesState.ruleProvidersLoaded || it > 0
                            },
                            onFirewallRepair = diagVm::runFirewallRepair,
                            onSelectLogTab = diagVm::selectLogTab,
                            onRefreshLogs = diagVm::refreshLogs,
                            onSyncLocalIps = diagVm::syncLocalIps,
                            onFlushFakeIp = diagVm::flushFakeIpCache,
                            onDnsDomainChange = diagVm::updateDnsDomain,
                            onDnsQuery = diagVm::runDnsQuery,
                            onOpenSubSettings = { diagSubPage = DiagSubPage.SUBSCRIPTION_SETTINGS },
                            onOpenSecurityAuth = { diagSubPage = DiagSubPage.SECURITY_AUTH },
                            onOpenSourceEditor = configVm::openFullEditor,
                            onImportConfigDraft = configVm::openImportedDraft,
                            onConfigDraftChange = configVm::updateDraftContent,
                            onConfigReasonChange = configVm::updateDraftReason,
                            onCloseConfigEditor = configVm::closeEditor,
                            onConfigDryRun = { configVm.submitEditor(dryRun = true) },
                            onConfigCommit = { configVm.submitEditor(dryRun = false) },
                            onDismissConfigAlert = configVm::dismissValidationAlert,
                            onNotifyConfigMessage = configVm::postMessage,
                            onRefreshCoreEngines = diagVm::refreshCoreEngines,
                            onEnsureFirewallChecked = diagVm::ensureFirewallChecked,
                            onRequestSwitchCore = diagVm::requestSwitchCore,
                            onDismissSwitchCoreDialog = diagVm::dismissSwitchCoreDialog,
                            onConfirmSwitchCore = diagVm::confirmSwitchCore,
                        )
                    }
                }
            }
        }

        // 上层悬浮毛玻璃胶囊导航
        FloatingGlassNavBar(
            items = navItems,
            selected = currentTab,
            hazeState = hazeState,
            onSelect = { tab ->
                currentTab = tab
                when (tab) {
                    MainTab.OVERVIEW -> overviewVm.refresh()
                    MainTab.NODES -> nodesVm.refresh()
                    MainTab.DIAG -> {
                        diagVm.refreshRuntimeStatus()
                        diagVm.refreshCoreEnginesIfSupported()
                        diagVm.ensureFirewallChecked()
                        rulesVm.ensureRuleProvidersLoaded()
                        configVm.refreshIpcWhitelist()
                    }
                    MainTab.RULES -> {
                        if (rulesVm.uiState.value.activeSubTab == com.helm.app.feature.rules.RulesSubTab.RULES_AND_NETWORK) {
                            rulesVm.loadWifiAndHotspot()
                        }
                    }
                }
            },
            modifier = Modifier.align(Alignment.BottomCenter),
        )

        // 全屏二级页叠加层（订阅与设置 / 安全与授权），覆盖在悬浮胶囊之上
        AnimatedVisibility(
            visible = diagSubPage == DiagSubPage.SUBSCRIPTION_SETTINGS,
            enter = slideInHorizontally(HyperMotionTokens.tabSlideOffset(reducedMotion)) { it } +
                fadeIn(HyperMotionTokens.tabFadeIn(reducedMotion)),
            exit = slideOutHorizontally(HyperMotionTokens.tabSlideOffset(reducedMotion)) { it } +
                fadeOut(HyperMotionTokens.tabFadeOut(reducedMotion)),
        ) {
            val configState by configVm.uiState.collectAsStateWithLifecycle()
            SubscriptionSettingsScreen(
                configState = configState,
                onBack = {
                    configVm.clearSubscriptionFormCheck()
                    diagSubPage = DiagSubPage.NONE
                },
                onReload = configVm::loadSubscriptionForm,
                onUpdateForm = configVm::updateSubscriptionForm,
                onSave = {
                    configVm.saveSubscriptionForm(
                        onCommitted = {
                            overviewVm.refresh()
                            nodesVm.refresh()
                        },
                    )
                },
                onImportFile = configVm::validateImportedFileForSettings,
                onConfirmImport = {
                    configVm.confirmPendingImport(
                        onCommitted = {
                            overviewVm.refresh()
                            nodesVm.refresh()
                        },
                    )
                },
                onDismissImport = configVm::dismissPendingImport,
                onPrepareExport = configVm::buildExportContent,
                onRequestRollback = configVm::requestRollback,
                onConfirmRollback = {
                    configVm.confirmRollback(
                        onCommitted = {
                            overviewVm.refresh()
                            nodesVm.refresh()
                        },
                    )
                },
                onDismissRollback = configVm::dismissRollbackDialog,
                onNotify = configVm::postMessage,
            )
        }

        AnimatedVisibility(
            visible = diagSubPage == DiagSubPage.SECURITY_AUTH,
            enter = slideInHorizontally(HyperMotionTokens.tabSlideOffset(reducedMotion)) { it } +
                fadeIn(HyperMotionTokens.tabFadeIn(reducedMotion)),
            exit = slideOutHorizontally(HyperMotionTokens.tabSlideOffset(reducedMotion)) { it } +
                fadeOut(HyperMotionTokens.tabFadeOut(reducedMotion)),
        ) {
            val diagState by diagVm.uiState.collectAsStateWithLifecycle()
            val configState by configVm.uiState.collectAsStateWithLifecycle()
            SecurityAuthScreen(
                status = configState.ipcWhitelist,
                audit = diagState.audit,
                isBusy = configState.isWhitelistBusy || configState.isBusy || diagState.busyAction != null,
                onBack = { diagSubPage = DiagSubPage.NONE },
                onRefreshWhitelist = configVm::refreshIpcWhitelist,
                onEnrollWhitelist = configVm::enrollIpcWhitelist,
                onRunAudit = diagVm::runConfigAudit,
                onNotify = configVm::postMessage,
            )
        }

        // 全局配置校验 / 授权失败弹窗（上移顶层，避免安全与授权页失败静默吞错及残留幽灵弹窗）
        ConfigValidationAlertOverlay(configVm = configVm)

        // 悬浮 Toast（自动避让底部毛玻璃胶囊，同步浅/深毛玻璃态）
        HyperToastHost(
            hostState = snackbarHostState,
            hazeState = hazeState,
            modifier = Modifier.align(Alignment.BottomCenter),
        )
    }
}

@Composable
private fun ConfigValidationAlertOverlay(configVm: ConfigViewModel) {
    val configState by configVm.uiState.collectAsStateWithLifecycle()
    ConfigValidationAlertDialog(
        alert = configState.validationAlert,
        hasDraft = configState.editorMode != EditorMode.NONE,
        onDismiss = configVm::dismissValidationAlert,
    )
}

@Composable
private fun HelmTopBar(
    currentTab: MainTab,
    onToggleTheme: () -> Unit,
) {
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .statusBarsPadding()
            .padding(start = 20.dp, end = 20.dp, top = 10.dp, bottom = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(
            text = currentTab.pageTitle,
            fontSize = 24.sp,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.onBackground,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f).padding(end = 10.dp),
        )
        Surface(
            modifier = Modifier
                .size(36.dp)
                .clickable(onClick = onToggleTheme),
            shape = CircleShape,
            color = MaterialTheme.colorScheme.surface,
            border = BorderStroke(1.dp, MaterialTheme.colorScheme.onSurface.copy(alpha = 0.08f)),
            shadowElevation = 1.dp,
        ) {
            Box(contentAlignment = Alignment.Center) {
                Text("◐", fontSize = 15.sp, color = MaterialTheme.colorScheme.onSurface)
            }
        }
    }
}
