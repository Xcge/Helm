package com.helm.app.feature.rules

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.asPaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBars
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalDensity
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.helm.app.core.designsystem.BadgeTone
import com.helm.app.core.designsystem.HyperBadge
import com.helm.app.core.designsystem.HyperCard
import com.helm.app.core.designsystem.HyperCollapsibleSection
import com.helm.app.core.designsystem.ConfirmTone
import com.helm.app.core.designsystem.HyperConfirmDialog
import com.helm.app.core.designsystem.HyperListEntryRow
import com.helm.app.core.designsystem.HyperMotionTokens
import com.helm.app.core.designsystem.HyperOsTokens
import com.helm.app.core.designsystem.HyperPillShape
import com.helm.app.core.designsystem.HyperSearchBar
import com.helm.app.core.designsystem.HyperSegmentedControl
import com.helm.app.core.designsystem.HyperSwitchRow
import com.helm.app.core.designsystem.LocalMotionReduced
import com.helm.app.core.proto.DynamicRuleAction
import com.helm.app.core.proto.DynamicRuleMatchType
import com.helm.app.core.proto.DynamicRuleRecord
import com.helm.app.data.ActiveConnectionUi
import com.helm.app.data.AppFilterItem
import com.helm.app.data.ConnectionSourceKind
import com.helm.app.data.NetworkPolicySettings
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun RulesScreen(
    state: RulesUiState,
    onSelectSubTab: (RulesSubTab) -> Unit,
    onSelectAppFilterMode: (AppFilterMode) -> Unit,
    onReloadApps: () -> Unit,
    onAppQueryChange: (String) -> Unit,
    onToggleHideSystem: () -> Unit,
    @Suppress("UNUSED_PARAMETER") onSelectProxyMode: (String) -> Unit,
    onToggleAppProxy: (String) -> Unit,
    onToggleAppBlock: (String) -> Unit,
    onSaveProxyFilter: () -> Unit,
    onSaveBlockList: () -> Unit,
    onStartConnectionsPolling: () -> Unit,
    onStopConnectionsPolling: () -> Unit,
    onRefreshConnections: () -> Unit,
    onConnectionQueryChange: (String) -> Unit,
    onSelectConnectionFilter: (ConnectionFilter) -> Unit,
    onSwitchConnectionRule: (ActiveConnectionUi, DynamicRuleAction, DynamicRuleMatchType, String) -> Unit,
    onCloseConnection: (String) -> Unit,
    @Suppress("UNUSED_PARAMETER") onCloseAllConnections: () -> Unit,
    onSetHotspotDeviceAlias: (String, String) -> Unit = { _, _ -> },
    onOpenAuditSheet: () -> Unit,
    onDismissAuditSheet: () -> Unit,
    onUndoDynamicRule: (String) -> Unit,
    onPromoteDynamicRule: (String) -> Unit,
    onRequestResetDynamicRules: () -> Unit,
    onDismissResetDynamicRules: () -> Unit,
    onConfirmResetDynamicRules: () -> Unit,
    onUpdatePolicy: ((NetworkPolicySettings) -> NetworkPolicySettings) -> Unit,
    onUpdateAndSavePolicy: ((NetworkPolicySettings) -> NetworkPolicySettings) -> Unit,
    onNewSsidChange: (String) -> Unit,
    onAddSsid: (String) -> Unit,
    onRemoveSsid: (String) -> Unit,
    onSaveWifiAndHotspot: () -> Unit,
    onReloadWifiAndHotspot: () -> Unit,
    onRuleQueryChange: (String) -> Unit,
    onRefreshAllRuleProviders: () -> Unit,
    onReloadRules: () -> Unit,
) {
    val lifecycleOwner = LocalLifecycleOwner.current
    var showActiveRulesSheet by remember { mutableStateOf(false) }

    LaunchedEffect(Unit) {
        if (state.apps.isEmpty() && !state.isLoading) {
            onReloadApps()
        }
    }

    // 授权返回前台后自动刷新应用列表与图标缓存
    DisposableEffect(lifecycleOwner, state.pmPermissionLimited) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME && state.pmPermissionLimited) {
                AppIconCache.clearMissing()
                onReloadApps()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 16.dp, vertical = 4.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        // 顶部清爽 3 格分段器
        HyperSegmentedControl(
            options = RulesSubTab.entries.map { it to it.label },
            selected = state.activeSubTab,
            onSelect = onSelectSubTab,
        )

        when (state.activeSubTab) {
            RulesSubTab.CONNECTIONS -> ActiveConnectionsPanel(
                state = state,
                onStartPolling = onStartConnectionsPolling,
                onStopPolling = onStopConnectionsPolling,
                onRefresh = onRefreshConnections,
                onQueryChange = onConnectionQueryChange,
                onSelectFilter = onSelectConnectionFilter,
                onSwitchRule = onSwitchConnectionRule,
                onCloseOne = onCloseConnection,
                onSetDeviceAlias = onSetHotspotDeviceAlias,
                onOpenAudit = onOpenAuditSheet,
            )
            RulesSubTab.APP_FILTER -> AppFilterContainerPanel(
                state = state,
                onSelectMode = onSelectAppFilterMode,
                onQueryChange = onAppQueryChange,
                onToggleHideSystem = onToggleHideSystem,
                onToggleAppProxy = onToggleAppProxy,
                onToggleAppBlock = onToggleAppBlock,
                onSaveProxy = onSaveProxyFilter,
                onSaveBlock = onSaveBlockList,
                onReload = onReloadApps,
            )
            RulesSubTab.RULES_AND_NETWORK -> RulesAndNetworkPanel(
                state = state,
                onRefreshAllProviders = onRefreshAllRuleProviders,
                onUpdatePolicy = onUpdatePolicy,
                onUpdateAndSavePolicy = onUpdateAndSavePolicy,
                onNewSsidChange = onNewSsidChange,
                onAddSsid = onAddSsid,
                onRemoveSsid = onRemoveSsid,
                onSaveWifiAndHotspot = onSaveWifiAndHotspot,
                onReloadWifiAndHotspot = onReloadWifiAndHotspot,
                onOpenActiveRules = {
                    if (state.mihomoRules.isEmpty()) onReloadRules()
                    showActiveRulesSheet = true
                },
            )
        }
    }

    if (state.showAuditSheet) {
        ModalBottomSheet(onDismissRequest = onDismissAuditSheet) {
            DynamicAuditSheetContent(
                records = state.dynamicRecords,
                busy = state.busyAction != null,
                onUndo = onUndoDynamicRule,
                onPromote = onPromoteDynamicRule,
                onRequestResetAll = onRequestResetDynamicRules,
            )
        }
    }

    if (showActiveRulesSheet) {
        ModalBottomSheet(onDismissRequest = { showActiveRulesSheet = false }) {
            ActiveRulesSheetContent(
                state = state,
                onQueryChange = onRuleQueryChange,
                onReload = onReloadRules,
            )
        }
    }

    if (state.showResetAuditConfirm) {
        HyperConfirmDialog(
            title = "恢复默认分流？",
            message = "将清空 ${state.dynamicRecords.size} 条临时变更，永久与个人规则不受影响。",
            confirmText = "确认恢复",
            confirmTone = ConfirmTone.DANGER,
            onConfirm = onConfirmResetDynamicRules,
            onDismiss = onDismissResetDynamicRules,
        )
    }
}

private data class PendingRuleSwitch(
    val conn: ActiveConnectionUi,
    val action: DynamicRuleAction,
    val matchType: DynamicRuleMatchType,
    val target: String,
    val sourceTitle: String,
)

private data class EditingHotspotAlias(
    val mac: String,
    val currentAlias: String,
    val deviceIpv4: String?,
    val iface: String?,
)

@Composable
private fun ActiveConnectionsPanel(
    state: RulesUiState,
    onStartPolling: () -> Unit,
    onStopPolling: () -> Unit,
    onRefresh: () -> Unit,
    onQueryChange: (String) -> Unit,
    onSelectFilter: (ConnectionFilter) -> Unit,
    onSwitchRule: (ActiveConnectionUi, DynamicRuleAction, DynamicRuleMatchType, String) -> Unit,
    onCloseOne: (String) -> Unit,
    onSetDeviceAlias: (String, String) -> Unit,
    onOpenAudit: () -> Unit,
) {
    val lifecycleOwner = LocalLifecycleOwner.current
    DisposableEffect(lifecycleOwner) {
        val observer = LifecycleEventObserver { _, event ->
            when (event) {
                Lifecycle.Event.ON_RESUME -> onStartPolling()
                Lifecycle.Event.ON_PAUSE -> onStopPolling()
                else -> Unit
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
            onStopPolling()
        }
    }

    val filtered = state.filteredConnections
    val busy = state.busyAction != null
    var expandedConnId by remember { mutableStateOf<String?>(null) }
    var pendingSwitch by remember { mutableStateOf<PendingRuleSwitch?>(null) }
    var editingAlias by remember { mutableStateOf<EditingHotspotAlias?>(null) }
    val navBottom = WindowInsets.navigationBars.asPaddingValues().calculateBottomPadding()
    val reduced = LocalMotionReduced.current

    // 精简头部状态行（U3：改名为「临时变更」，去掉外部红色清空按钮）
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 4.dp, vertical = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(7.dp),
        ) {
            Box(
                modifier = Modifier
                    .size(7.dp)
                    .clip(CircleShape)
                    .background(if (state.connectionsConnected) HyperOsTokens.Success else HyperOsTokens.Danger),
            )
            Text(
                text = if (state.connectionsConnected) "活跃 ${state.activeConnections.size} 条" else "核心未运行",
                fontSize = 13.sp,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        HyperBadge(
            text = "临时变更 (${state.dynamicRecords.size})",
            tone = if (state.dynamicRecords.isNotEmpty()) BadgeTone.BLUE else BadgeTone.GRAY,
            onClick = onOpenAudit,
        )
    }

    // U5：圆角填充式搜索条（IP / 应用或设备 / 域名）
    HyperSearchBar(
        value = state.connectionQuery,
        onValueChange = onQueryChange,
        placeholder = "搜索域名 / IP / 应用或设备...",
    )

    // 精简筛选胶囊
    LazyRow(
        horizontalArrangement = Arrangement.spacedBy(7.dp),
    ) {
        items(ConnectionFilter.entries, key = { it.name }) { filter ->
            val selected = filter == state.connectionFilter
            val chipLabel = when (filter) {
                ConnectionFilter.ALL -> "全部"
                ConnectionFilter.PROXY -> "代理"
                ConnectionFilter.DIRECT -> "直连"
                ConnectionFilter.HOTSPOT -> if (state.hotspotConnectionsCount > 0) {
                    "热点 (${state.hotspotConnectionsCount})"
                } else {
                    "热点"
                }
                ConnectionFilter.UNKNOWN -> if (state.unknownConnectionsCount > 0) {
                    "未知 (${state.unknownConnectionsCount})"
                } else {
                    "未知"
                }
            }
            Surface(
                shape = HyperPillShape,
                color = if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.surface,
                border = BorderStroke(
                    1.dp,
                    if (selected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface.copy(alpha = 0.08f),
                ),
                modifier = Modifier.clickable { onSelectFilter(filter) },
            ) {
                Text(
                    text = chipLabel,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = if (selected) MaterialTheme.colorScheme.onPrimary else MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 5.dp),
                )
            }
        }
    }

    if (!state.connectionsConnected && state.connectionsError != null && state.activeConnections.isEmpty()) {
        HyperCard(onClick = onRefresh, contentPaddingDp = 15) {
            Text(
                text = "未接入核心（点击重试）",
                style = MaterialTheme.typography.titleSmall,
                color = HyperOsTokens.Danger,
                fontWeight = FontWeight.Bold,
            )
        }
        return
    }

    if (filtered.isEmpty()) {
        HyperCard(onClick = onRefresh, contentPaddingDp = 16) {
            Text(
                text = if (state.connectionsLoading) "正在加载..." else "暂无活跃连接",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        return
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(9.dp),
        contentPadding = PaddingValues(bottom = 104.dp + navBottom),
    ) {
        items(filtered, key = { it.id }) { conn ->
            val expanded = expandedConnId == conn.id
            CompactConnectionCard(
                modifier = Modifier.animateItem(
                    placementSpec = HyperMotionTokens.listItemPlacement(reduced),
                ),
                conn = conn,
                expanded = expanded,
                busy = busy,
                onToggleExpand = {
                    expandedConnId = if (expanded) null else conn.id
                },
                onRequestSwitchRule = { action, matchType, target ->
                    val sourceTitle = if (conn.source.kind != ConnectionSourceKind.SYSTEM_UNKNOWN && conn.source.label.isNotBlank()) {
                        conn.source.label
                    } else {
                        ""
                    }
                    pendingSwitch = PendingRuleSwitch(
                        conn = conn,
                        action = action,
                        matchType = matchType,
                        target = target,
                        sourceTitle = sourceTitle,
                    )
                },
                onClose = { onCloseOne(conn.id) },
                onEditDeviceAlias = {
                    val mac = conn.source.mac
                    if (!mac.isNullOrBlank()) {
                        editingAlias = EditingHotspotAlias(
                            mac = mac,
                            currentAlias = conn.source.customAlias.orEmpty(),
                            deviceIpv4 = conn.source.deviceIpv4,
                            iface = conn.source.iface,
                        )
                    }
                },
            )
        }
    }

    // 热点设备备注弹窗（按 MAC 绑定，留空保存可恢复默认名称）
    editingAlias?.let { target ->
        var draft by remember(target.mac) { mutableStateOf(target.currentAlias) }
        val metaLine = buildList {
            add("MAC ${target.mac}")
            target.iface?.takeIf { it.isNotBlank() }?.let { add("网卡 $it") }
            target.deviceIpv4?.takeIf { it.isNotBlank() }?.let { add("IPv4 $it") }
        }.joinToString(" · ")

        AlertDialog(
            onDismissRequest = { editingAlias = null },
            shape = RoundedCornerShape(22.dp),
            containerColor = MaterialTheme.colorScheme.surface,
            title = {
                Text(
                    text = "热点设备备注",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = metaLine,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        fontFamily = FontFamily.Monospace,
                    )
                    OutlinedTextField(
                        value = draft,
                        onValueChange = { if (it.length <= 32) draft = it },
                        singleLine = true,
                        placeholder = { Text("例如：MacBook / 客厅 iPad") },
                        supportingText = { Text("留空保存可恢复默认名称") },
                        modifier = Modifier.fillMaxWidth(),
                    )
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        editingAlias = null
                        onSetDeviceAlias(target.mac, draft)
                    },
                ) {
                    Text("保存", fontWeight = FontWeight.Bold)
                }
            },
            dismissButton = {
                Row(horizontalArrangement = Arrangement.spacedBy(4.dp)) {
                    if (target.currentAlias.isNotBlank()) {
                        TextButton(
                            onClick = {
                                editingAlias = null
                                onSetDeviceAlias(target.mac, "")
                            },
                        ) {
                            Text("清除", color = HyperOsTokens.Danger)
                        }
                    }
                    TextButton(onClick = { editingAlias = null }) {
                        Text("取消")
                    }
                }
            },
        )
    }

    // U2：切换代理 / 直连二次确认弹窗
    pendingSwitch?.let { req ->
        val actionText = if (req.action == DynamicRuleAction.DIRECT) "直连" else "代理"
        val matchLabel = when (req.matchType) {
            DynamicRuleMatchType.DOMAIN -> "仅此域名"
            DynamicRuleMatchType.DOMAIN_SUFFIX -> "整个主域名"
            DynamicRuleMatchType.IP_CIDR -> "目标 IP"
            DynamicRuleMatchType.PROCESS_NAME -> "应用进程"
        }
        val targetLine = if (req.sourceTitle.isNotBlank()) {
            "${req.sourceTitle} · ${req.target}"
        } else {
            req.target
        }
        HyperConfirmDialog(
            title = "切到$actionText？",
            message = "$targetLine（$matchLabel）\n写入临时变更并断开旧连接，可随时撤销。",
            confirmText = "切到$actionText",
            confirmTone = if (req.action == DynamicRuleAction.DIRECT) ConfirmTone.DIRECT else ConfirmTone.PRIMARY,
            onConfirm = {
                pendingSwitch = null
                onSwitchRule(req.conn, req.action, req.matchType, req.target)
            },
            onDismiss = { pendingSwitch = null },
        )
    }
}

@Composable
private fun CompactConnectionCard(
    conn: ActiveConnectionUi,
    expanded: Boolean,
    busy: Boolean,
    onToggleExpand: () -> Unit,
    onRequestSwitchRule: (DynamicRuleAction, DynamicRuleMatchType, String) -> Unit,
    onClose: () -> Unit,
    onEditDeviceAlias: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val reduced = LocalMotionReduced.current
    val targetAction = if (conn.isDirect) DynamicRuleAction.PROXY else DynamicRuleAction.DIRECT
    var showGranularityMenu by remember { mutableStateOf(false) }
    val chevronRotation by animateFloatAsState(
        targetValue = if (expanded) 180f else 0f,
        animationSpec = HyperMotionTokens.floatFast(reduced),
        label = "conn_chevron_${conn.id}",
    )

    val hostTitle = conn.host.ifBlank { conn.destinationIp }.ifBlank { conn.displayTarget }
    val compactRule = conn.rulePayload.ifBlank { conn.rule }.ifBlank { "默认" }
    val hasNamedSource = conn.source.kind != ConnectionSourceKind.SYSTEM_UNKNOWN && conn.source.label.isNotBlank()
    // U1：应用名/热点设备名为主标题，未匹配到名称时直接显示连接地址；副标题显示连接地址 · 命中规则
    val primaryTitle = if (hasNamedSource) conn.source.label else hostTitle
    val secondaryLine = if (hasNamedSource) {
        "$hostTitle · $compactRule"
    } else {
        val secondaryAddr = if (conn.host.isNotBlank() && conn.destinationIp.isNotBlank() && conn.destinationIp != conn.host) {
            conn.destinationIp
        } else {
            "未知来源"
        }
        "$secondaryAddr · $compactRule"
    }
    val canSwitchDefault = !busy && !conn.isDnsHijack && conn.defaultMatchTarget.isNotBlank()

    HyperCard(
        modifier = modifier.animateContentSize(HyperMotionTokens.expandSpringSize(reduced)),
        onClick = onToggleExpand,
        contentPaddingDp = 14,
    ) {
        // 第 1 行：主标题（应用/设备名，或无名时的连接地址）+ 右侧纯状态展示胶囊（不可直接点切）
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(
                text = primaryTitle,
                fontSize = 14.5.sp,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f).padding(end = 10.dp),
            )
            val (badgeText, badgeTone) = when {
                conn.isDnsHijack -> "DNS" to BadgeTone.AMBER
                conn.isReject -> "拦截" to BadgeTone.RED
                conn.isDirect -> "直连" to BadgeTone.GREEN
                else -> "代理" to BadgeTone.BLUE
            }
            HyperBadge(
                text = badgeText,
                tone = badgeTone,
                onClick = null,
            )
        }

        Spacer(modifier = Modifier.height(4.dp))

        // 第 2 行：副标题（连接地址 · 命中规则）+ 折叠箭头
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(
                text = secondaryLine,
                fontSize = 12.sp,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f).padding(end = 8.dp),
            )
            Text(
                text = "▾",
                fontSize = 12.sp,
                color = if (expanded) {
                    MaterialTheme.colorScheme.primary
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant
                },
                modifier = Modifier.graphicsLayer { rotationZ = chevronRotation },
            )
        }

        // U2：展开操作面板（链路/地址/流量 + 独立「切到代理」「切到直连」按钮 + 粒度 + 断开）
        AnimatedVisibility(
            visible = expanded,
            enter = fadeIn(HyperMotionTokens.floatFast(reduced)) +
                expandVertically(HyperMotionTokens.expandSpringSize(reduced)),
            exit = fadeOut(HyperMotionTokens.tabFadeOut(reduced)) +
                shrinkVertically(HyperMotionTokens.expandSpringSize(reduced)),
        ) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(top = 10.dp),
                verticalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                HorizontalDivider(color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f))
                Spacer(modifier = Modifier.height(1.dp))
                if (conn.source.kind == ConnectionSourceKind.EXTERNAL_DEVICE) {
                    val deviceDetail = buildList {
                        conn.source.mac?.takeIf { it.isNotBlank() }?.let { add("MAC $it") }
                        conn.source.iface?.takeIf { it.isNotBlank() }?.let { add("网卡 $it") }
                        conn.source.deviceIpv4?.takeIf { it.isNotBlank() }?.let { add("IPv4 $it") }
                    }.joinToString(" · ").ifBlank { "未匹配到邻居 MAC" }
                    Text(
                        text = "设备：$deviceDetail",
                        fontSize = 11.5.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                Text(
                    text = "链路：${conn.chainSummary}",
                    fontSize = 11.5.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                val srcAddr = buildString {
                    append(conn.sourceIp.ifBlank { "--" })
                    if (conn.sourcePort.isNotBlank()) append(":${conn.sourcePort}")
                }
                val dstAddr = buildString {
                    append(conn.destinationIp.ifBlank { conn.host.ifBlank { "--" } })
                    if (conn.destinationPort.isNotBlank()) append(":${conn.destinationPort}")
                }
                Text(
                    text = "地址：$srcAddr → $dstAddr",
                    fontSize = 11.5.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = "流量：↑${formatBytes(conn.upload)} ↓${formatBytes(conn.download)}",
                    fontSize = 11.5.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )

                // 独立的「切到代理」/「切到直连」操作按钮（DNS_Hijack 内部劫持连接禁止切换动态规则）
                val isProxyActive = !conn.isDirect && !conn.isDnsHijack && !conn.isReject
                if (!conn.isDnsHijack) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = if (isProxyActive) {
                                MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f)
                            } else {
                                MaterialTheme.colorScheme.primary.copy(alpha = 0.14f)
                            },
                            border = BorderStroke(
                                1.dp,
                                if (isProxyActive) {
                                    MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f)
                                } else {
                                    MaterialTheme.colorScheme.primary.copy(alpha = 0.35f)
                                },
                            ),
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(10.dp))
                                .clickable(enabled = !isProxyActive && canSwitchDefault) {
                                    onRequestSwitchRule(
                                        DynamicRuleAction.PROXY,
                                        conn.defaultMatchType,
                                        conn.defaultMatchTarget,
                                    )
                                },
                        ) {
                            Box(
                                modifier = Modifier.padding(vertical = 8.dp),
                                contentAlignment = Alignment.Center,
                            ) {
                                Text(
                                    text = if (isProxyActive) "当前代理" else "切到代理",
                                    fontSize = 12.5.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = if (isProxyActive) {
                                        MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f)
                                    } else {
                                        MaterialTheme.colorScheme.primary
                                    },
                                )
                            }
                        }

                        Surface(
                            shape = RoundedCornerShape(10.dp),
                            color = if (conn.isDirect) {
                                MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f)
                            } else {
                                HyperOsTokens.Success.copy(alpha = 0.14f)
                            },
                            border = BorderStroke(
                                1.dp,
                                if (conn.isDirect) {
                                    MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f)
                                } else {
                                    HyperOsTokens.Success.copy(alpha = 0.35f)
                                },
                            ),
                            modifier = Modifier
                                .weight(1f)
                                .clip(RoundedCornerShape(10.dp))
                                .clickable(enabled = !conn.isDirect && canSwitchDefault) {
                                    onRequestSwitchRule(
                                        DynamicRuleAction.DIRECT,
                                        conn.defaultMatchType,
                                        conn.defaultMatchTarget,
                                    )
                                },
                        ) {
                            Box(
                                modifier = Modifier.padding(vertical = 8.dp),
                                contentAlignment = Alignment.Center,
                            ) {
                                Text(
                                    text = if (conn.isDirect) "当前直连" else "切到直连",
                                    fontSize = 12.5.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = if (conn.isDirect) {
                                        MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.7f)
                                    } else {
                                        HyperOsTokens.Success
                                    },
                                )
                            }
                        }
                    }
                } else {
                    Text(
                        text = "内部 DNS 劫持连接，不支持切换直连/代理规则",
                        fontSize = 11.5.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        modifier = Modifier.padding(top = 4.dp),
                    )
                }

                // 辅助操作行：匹配粒度与断开连接
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 2.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.End,
                ) {
                    Row(
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        if (conn.source.kind == ConnectionSourceKind.EXTERNAL_DEVICE &&
                            !conn.source.mac.isNullOrBlank()
                        ) {
                            HyperBadge(
                                text = if (conn.source.customAlias.isNullOrBlank()) "备注" else "改备注",
                                tone = BadgeTone.BLUE,
                                onClick = if (!busy) onEditDeviceAlias else null,
                            )
                        }
                        if (!conn.isDnsHijack) {
                            Box {
                                HyperBadge(
                                    text = "粒度 ▾",
                                    tone = BadgeTone.GRAY,
                                    onClick = if (!busy) ({ showGranularityMenu = true }) else null,
                                )
                            DropdownMenu(
                                expanded = showGranularityMenu,
                                onDismissRequest = { showGranularityMenu = false },
                            ) {
                                if (conn.host.isNotBlank()) {
                                    DropdownMenuItem(
                                        text = { Text("仅此域名 (${conn.host})") },
                                        onClick = {
                                            showGranularityMenu = false
                                            onRequestSwitchRule(targetAction, DynamicRuleMatchType.DOMAIN, conn.host)
                                        },
                                    )
                                }
                                conn.rootDomainTarget?.let { root ->
                                    DropdownMenuItem(
                                        text = { Text("整个主域名 ($root)") },
                                        onClick = {
                                            showGranularityMenu = false
                                            onRequestSwitchRule(targetAction, DynamicRuleMatchType.DOMAIN_SUFFIX, root)
                                        },
                                    )
                                }
                                if (conn.destinationIp.isNotBlank()) {
                                    DropdownMenuItem(
                                        text = { Text("按目标 IP (${conn.destinationIp})") },
                                        onClick = {
                                            showGranularityMenu = false
                                            onRequestSwitchRule(targetAction, DynamicRuleMatchType.IP_CIDR, conn.destinationIp)
                                        },
                                    )
                                }
                            }
                        }
                        }
                        HyperBadge(
                            text = "断开",
                            tone = BadgeTone.RED,
                            onClick = onClose,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun DynamicAuditSheetContent(
    records: List<DynamicRuleRecord>,
    busy: Boolean,
    onUndo: (String) -> Unit,
    onPromote: (String) -> Unit,
    onRequestResetAll: () -> Unit,
) {
    val timeFormatter = remember { SimpleDateFormat("MM-dd HH:mm", Locale.getDefault()) }

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 18.dp)
            .padding(bottom = 24.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(
                text = "临时变更",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
            )
            if (records.isNotEmpty()) {
                TextButton(
                    onClick = onRequestResetAll,
                    enabled = !busy,
                ) {
                    Text("一键恢复", color = HyperOsTokens.Danger, fontWeight = FontWeight.Bold)
                }
            }
        }

        Spacer(modifier = Modifier.height(10.dp))

        if (records.isEmpty()) {
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(vertical = 28.dp),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = "暂无临时变更",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            return
        }

        LazyColumn(
            modifier = Modifier
                .fillMaxWidth()
                .height(360.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp),
        ) {
            items(records, key = { it.id }) { rec ->
                val transitionLabel = if (rec.newAction == DynamicRuleAction.DIRECT) {
                    "代理 → 直连"
                } else {
                    "直连 → 代理"
                }
                val transitionTone = if (rec.newAction == DynamicRuleAction.DIRECT) {
                    BadgeTone.GREEN
                } else {
                    BadgeTone.BLUE
                }
                val targetAddr = rec.target.ifBlank { rec.ruleLine }
                val hasNamedSource = rec.sourceLabel.isNotBlank() &&
                    rec.sourceLabel != "系统 / 未知" &&
                    rec.sourceLabel != "未知来源"
                val primaryTitle = if (hasNamedSource) rec.sourceLabel else targetAddr
                val secondaryText = if (hasNamedSource) {
                    "$targetAddr · ${timeFormatter.format(Date(rec.tsMs))}"
                } else {
                    "${rec.matchType.wireLabel} · ${timeFormatter.format(Date(rec.tsMs))}"
                }

                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 13.dp, vertical = 11.dp),
                        verticalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        // U4：应用/设备名在上（无名时显示连接地址）+ 变更方向标签
                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Text(
                                text = primaryTitle,
                                fontSize = 14.sp,
                                fontWeight = FontWeight.Bold,
                                color = MaterialTheme.colorScheme.onSurface,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                                modifier = Modifier.weight(1f).padding(end = 8.dp),
                            )
                            HyperBadge(text = transitionLabel, tone = transitionTone)
                        }

                        // 连接地址小字 + 时间
                        Text(
                            text = secondaryText,
                            fontSize = 12.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )

                        // 操作行：永久保存 + 撤销
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(top = 2.dp),
                            horizontalArrangement = Arrangement.End,
                            verticalAlignment = Alignment.CenterVertically,
                        ) {
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                HyperBadge(
                                    text = "永久保存",
                                    tone = BadgeTone.GREEN,
                                    onClick = if (busy) null else ({ onPromote(rec.id) }),
                                )
                                HyperBadge(
                                    text = "撤销",
                                    tone = BadgeTone.BLUE,
                                    onClick = if (busy) null else ({ onUndo(rec.id) }),
                                )
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun AppFilterContainerPanel(
    state: RulesUiState,
    onSelectMode: (AppFilterMode) -> Unit,
    onQueryChange: (String) -> Unit,
    onToggleHideSystem: () -> Unit,
    onToggleAppProxy: (String) -> Unit,
    onToggleAppBlock: (String) -> Unit,
    onSaveProxy: () -> Unit,
    onSaveBlock: () -> Unit,
    onReload: () -> Unit,
) {
    val context = LocalContext.current
    val busy = state.busyAction != null
    val isBlock = state.appFilterMode == AppFilterMode.BLOCK
    val hasUnsaved = if (isBlock) state.hasUnsavedBlockList else state.hasUnsavedProxyFilter

    // 单行紧凑权限提示条
    if (state.pmPermissionLimited) {
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
            color = HyperOsTokens.Warning.copy(alpha = 0.16f),
            border = BorderStroke(1.dp, HyperOsTokens.Warning.copy(alpha = 0.30f)),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 12.dp, vertical = 9.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = "未开读取应用列表",
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
                HyperBadge(
                    text = "去开启",
                    tone = BadgeTone.AMBER,
                    onClick = { openAppPermissionSettings(context) },
                )
            }
        }
    }

    // 合并后的轻量双模式切换：绕过代理 / 彻底断网
    HyperSegmentedControl(
        options = listOf(
            AppFilterMode.PROXY to if (state.proxyMode == "whitelist") "仅代理选中" else AppFilterMode.PROXY.label,
            AppFilterMode.BLOCK to AppFilterMode.BLOCK.label,
        ),
        selected = state.appFilterMode,
        onSelect = onSelectMode,
    )

    if (!isBlock && state.proxyMode == "core") {
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(12.dp),
            color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.7f),
        ) {
            Text(
                text = "当前为纯 Core 模式，可在「诊断 → 订阅与设置」切回黑/白名单",
                fontSize = 12.sp,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(horizontal = 12.dp, vertical = 8.dp),
            )
        }
    }

    HyperSearchBar(
        value = state.appQuery,
        onValueChange = onQueryChange,
        placeholder = "搜索应用或包名...",
    )

    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        HyperBadge(
            text = if (state.hideSystemApps) "已隐藏系统" else "全部应用",
            tone = if (state.hideSystemApps) BadgeTone.BLUE else BadgeTone.GRAY,
            onClick = onToggleHideSystem,
        )
        Button(
            onClick = if (isBlock) onSaveBlock else onSaveProxy,
            enabled = !busy,
            shape = RoundedCornerShape(12.dp),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 7.dp),
        ) {
            Text(
                text = if (hasUnsaved) "保存 •" else "保存",
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
            )
        }
    }

    AppListBody(
        apps = state.filteredApps,
        isLoading = state.isLoading,
        errorMessage = state.errorMessage,
        isBlockMode = isBlock,
        onToggle = if (isBlock) onToggleAppBlock else onToggleAppProxy,
        onReload = onReload,
    )
}

private fun openAppPermissionSettings(context: Context) {
    val miuiIntent = Intent("miui.intent.action.APP_PERM_EDITOR").apply {
        putExtra("extra_pkgname", context.packageName)
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }
    val launchedMiui = runCatching { context.startActivity(miuiIntent) }.isSuccess
    if (!launchedMiui) {
        val fallback = Intent(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.fromParts("package", context.packageName, null),
        ).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        runCatching { context.startActivity(fallback) }
    }
}

@Composable
private fun AppListBody(
    apps: List<AppFilterItem>,
    isLoading: Boolean,
    errorMessage: String?,
    isBlockMode: Boolean,
    onToggle: (String) -> Unit,
    onReload: () -> Unit,
) {
    val navBottom = WindowInsets.navigationBars.asPaddingValues().calculateBottomPadding()
    val reduced = LocalMotionReduced.current

    if (errorMessage != null) {
        HyperCard(onClick = onReload, contentPaddingDp = 15) {
            Text(
                text = "加载应用失败（点击重试）",
                style = MaterialTheme.typography.bodySmall,
                color = HyperOsTokens.Danger,
            )
        }
        return
    }
    if (isLoading && apps.isEmpty()) {
        HyperCard(contentPaddingDp = 15) {
            Text(
                text = "正在加载应用列表...",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        return
    }

    HyperCard(
        modifier = Modifier.fillMaxSize(),
        contentPaddingDp = 12,
    ) {
        if (apps.isEmpty()) {
            Text(
                text = "未找到匹配应用",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        } else {
            LazyColumn(
                modifier = Modifier.fillMaxSize(),
                contentPadding = PaddingValues(bottom = 104.dp + navBottom),
            ) {
                items(apps, key = { it.userPackageKey }) { app ->
                    Column(
                        modifier = Modifier.animateItem(
                            placementSpec = HyperMotionTokens.listItemPlacement(reduced),
                        ),
                    ) {
                        AppToggleRow(
                            app = app,
                            checked = if (isBlockMode) app.isBlocked else app.inProxyList,
                            isDanger = isBlockMode,
                            onToggle = { onToggle(app.userPackageKey) },
                        )
                        HorizontalDivider(color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.05f))
                    }
                }
            }
        }
    }
}

@Composable
private fun AppToggleRow(
    app: AppFilterItem,
    checked: Boolean,
    isDanger: Boolean,
    onToggle: () -> Unit,
) {
    val context = LocalContext.current
    val iconPx = with(LocalDensity.current) { 40.dp.roundToPx() }
    var iconBitmap by remember(app.packageName) {
        mutableStateOf<ImageBitmap?>(AppIconCache.getCached(app.packageName))
    }

    LaunchedEffect(app.packageName) {
        if (iconBitmap == null && !AppIconCache.isKnownMissing(app.packageName)) {
            iconBitmap = AppIconCache.loadIcon(context, app.packageName, iconPx)
        }
    }

    val avatarColor = AVATAR_COLORS[(app.packageName.hashCode() and 0x7FFFFFFF) % AVATAR_COLORS.size]
    val glyph = app.label.firstOrNull()?.uppercaseChar()?.toString() ?: "A"

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        val loaded = iconBitmap
        if (loaded != null) {
            Image(
                bitmap = loaded,
                contentDescription = app.label,
                contentScale = ContentScale.Crop,
                modifier = Modifier
                    .size(40.dp)
                    .clip(RoundedCornerShape(11.dp)),
            )
        } else {
            Box(
                modifier = Modifier
                    .size(40.dp)
                    .clip(RoundedCornerShape(11.dp))
                    .background(avatarColor),
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = if (app.isDualSpace) "双" else glyph,
                    color = Color.White,
                    fontWeight = FontWeight.Bold,
                    fontSize = 15.sp,
                )
            }
        }

        Spacer(modifier = Modifier.width(12.dp))

        Row(
            modifier = Modifier.weight(1f).padding(end = 8.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            Text(
                text = app.label,
                fontSize = 14.5.sp,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
                modifier = Modifier.weight(1f, fill = false),
            )
            if (app.isDualSpace) {
                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(6.dp))
                        .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.14f))
                        .padding(horizontal = 6.dp, vertical = 2.dp),
                ) {
                    Text(
                        text = "双开",
                        fontSize = 10.sp,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.primary,
                    )
                }
            }
        }

        Switch(
            checked = checked,
            onCheckedChange = { onToggle() },
            colors = SwitchDefaults.colors(
                checkedThumbColor = Color.White,
                checkedTrackColor = if (isDanger) HyperOsTokens.Danger else MaterialTheme.colorScheme.primary,
            ),
        )
    }
}

@Composable
private fun RulesAndNetworkPanel(
    state: RulesUiState,
    onRefreshAllProviders: () -> Unit,
    onUpdatePolicy: ((NetworkPolicySettings) -> NetworkPolicySettings) -> Unit,
    onUpdateAndSavePolicy: ((NetworkPolicySettings) -> NetworkPolicySettings) -> Unit,
    onNewSsidChange: (String) -> Unit,
    onAddSsid: (String) -> Unit,
    onRemoveSsid: (String) -> Unit,
    onSaveWifiAndHotspot: () -> Unit,
    onReloadWifiAndHotspot: () -> Unit,
    onOpenActiveRules: () -> Unit,
) {
    val policy = state.policy
    val busy = state.busyAction != null
    val policyLoaded = policy.sha256.isNotBlank()
    var wifiListExpanded by remember { mutableStateOf(false) }
    var advancedExpanded by remember { mutableStateOf(false) }
    val reduced = LocalMotionReduced.current
    val wifiChevron by animateFloatAsState(
        targetValue = if (wifiListExpanded) 180f else 0f,
        animationSpec = HyperMotionTokens.floatFast(reduced),
        label = "wifi_list_chevron",
    )

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // 1. 顶部极简规则库卡
        HyperCard(contentPaddingDp = 15) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
                    Text(
                        text = "规则库",
                        style = MaterialTheme.typography.titleMedium,
                        fontWeight = FontWeight.Bold,
                    )
                    Text(
                        text = "${state.ruleProviders.size} 项规则集",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                HyperBadge(
                    text = if (busy) "更新中..." else "一键更新",
                    tone = BadgeTone.BLUE,
                    onClick = if (busy) null else onRefreshAllProviders,
                )
            }
        }

        if (state.wifiErrorMessage != null && !policyLoaded) {
            HyperCard(onClick = onReloadWifiAndHotspot, contentPaddingDp = 14) {
                Text(
                    text = "网络策略加载失败（点击重试）",
                    style = MaterialTheme.typography.bodySmall,
                    color = HyperOsTokens.Danger,
                )
            }
        } else {
            // 2. 常用网络开关卡（3 个独立共享代理开关 + 指定 Wi-Fi 暂停）
            HyperCard(
                modifier = Modifier.animateContentSize(HyperMotionTokens.expandSpringSize(reduced)),
                contentPaddingDp = 15,
            ) {
                HyperSwitchRow(
                    title = "热点共享代理",
                    checked = policy.enableApProxy,
                    onCheckedChange = { enabled ->
                        onUpdateAndSavePolicy { it.withShareToggles(ap = enabled) }
                    },
                    enabled = !busy && policyLoaded,
                )

                HorizontalDivider(
                    modifier = Modifier.padding(vertical = 4.dp),
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f),
                )

                HyperSwitchRow(
                    title = "USB 网络共享代理",
                    checked = policy.enableUsbProxy,
                    onCheckedChange = { enabled ->
                        onUpdateAndSavePolicy { it.withShareToggles(usb = enabled) }
                    },
                    enabled = !busy && policyLoaded,
                )

                HorizontalDivider(
                    modifier = Modifier.padding(vertical = 4.dp),
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f),
                )

                HyperSwitchRow(
                    title = "蓝牙网络共享代理",
                    checked = policy.enableBtProxy,
                    onCheckedChange = { enabled ->
                        onUpdateAndSavePolicy { it.withShareToggles(bt = enabled) }
                    },
                    enabled = !busy && policyLoaded,
                )

                HorizontalDivider(
                    modifier = Modifier.padding(vertical = 4.dp),
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f),
                )

                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Row(
                        modifier = Modifier
                            .weight(1f)
                            .clip(RoundedCornerShape(8.dp))
                            .clickable { wifiListExpanded = !wifiListExpanded }
                            .padding(end = 10.dp, top = 4.dp, bottom = 4.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.spacedBy(6.dp),
                    ) {
                        Text(
                            text = "指定 Wi-Fi 暂停",
                            style = MaterialTheme.typography.titleSmall,
                            fontWeight = FontWeight.SemiBold,
                            color = MaterialTheme.colorScheme.onSurface,
                        )
                        Text(
                            text = "▾",
                            fontSize = 13.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            modifier = Modifier.graphicsLayer { rotationZ = wifiChevron },
                        )
                    }
                    Switch(
                        checked = policy.wifiControlEnable,
                        onCheckedChange = { enabled ->
                            onUpdateAndSavePolicy { it.copy(wifiControlEnable = enabled) }
                        },
                        enabled = !busy && policyLoaded,
                        colors = SwitchDefaults.colors(
                            checkedThumbColor = Color.White,
                            checkedTrackColor = MaterialTheme.colorScheme.primary,
                        ),
                    )
                }

                AnimatedVisibility(
                    visible = wifiListExpanded,
                    enter = fadeIn(HyperMotionTokens.floatFast(reduced)) +
                        expandVertically(HyperMotionTokens.expandSpringSize(reduced)),
                    exit = fadeOut(HyperMotionTokens.tabFadeOut(reduced)) +
                        shrinkVertically(HyperMotionTokens.expandSpringSize(reduced)),
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(top = 8.dp),
                        verticalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        HorizontalDivider(color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f))

                        val ssids = state.activeWifiSsidList
                        if (ssids.isEmpty()) {
                            Text(
                                text = "暂未添加 Wi-Fi 名称",
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        } else {
                            ssids.forEach { ssid ->
                                Row(
                                    modifier = Modifier
                                        .fillMaxWidth()
                                        .padding(vertical = 3.dp),
                                    verticalAlignment = Alignment.CenterVertically,
                                    horizontalArrangement = Arrangement.SpaceBetween,
                                ) {
                                    Text(
                                        text = ssid,
                                        fontSize = 13.5.sp,
                                        fontWeight = FontWeight.Medium,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                        modifier = Modifier.weight(1f).padding(end = 8.dp),
                                    )
                                    HyperBadge(
                                        text = "移除",
                                        tone = BadgeTone.RED,
                                        onClick = {
                                            onRemoveSsid(ssid)
                                            onSaveWifiAndHotspot()
                                        },
                                    )
                                }
                            }
                        }

                        Row(
                            modifier = Modifier.fillMaxWidth(),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            OutlinedTextField(
                                value = state.newSsidInput,
                                onValueChange = onNewSsidChange,
                                modifier = Modifier.weight(1f),
                                placeholder = { Text("输入 Wi-Fi 名称", fontSize = 13.sp) },
                                singleLine = true,
                                shape = RoundedCornerShape(12.dp),
                            )
                            OutlinedButton(
                                onClick = {
                                    if (state.newSsidInput.isNotBlank()) {
                                        onAddSsid(state.newSsidInput)
                                        onSaveWifiAndHotspot()
                                    }
                                },
                                enabled = !busy && policyLoaded && state.newSsidInput.isNotBlank(),
                                shape = RoundedCornerShape(12.dp),
                            ) {
                                Text("添加", fontSize = 12.sp)
                            }
                        }

                        val curSsid = state.currentWifi?.takeIf { it.connected }?.ssid?.takeIf { it.isNotBlank() }
                        if (curSsid != null && curSsid !in ssids) {
                            HyperBadge(
                                text = "+ 添加当前 Wi-Fi（$curSsid）",
                                tone = BadgeTone.BLUE,
                                onClick = {
                                    onAddSsid(curSsid)
                                    onSaveWifiAndHotspot()
                                },
                            )
                        }
                    }
                }
            }

            // 3. 高级网络（默认折叠）
            HyperCollapsibleSection(
                title = "高级网络",
                expanded = advancedExpanded,
                onToggle = { advancedExpanded = !advancedExpanded },
            ) {
                HorizontalDivider(color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f))
                HyperSwitchRow(
                    title = "放行 IKE",
                    checked = policy.bypassIkeNatt,
                    onCheckedChange = { enabled ->
                        onUpdateAndSavePolicy { it.copy(bypassIkeNatt = enabled) }
                    },
                    enabled = !busy && policyLoaded,
                )
                HorizontalDivider(
                    modifier = Modifier.padding(vertical = 4.dp),
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f),
                )
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 6.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    OutlinedTextField(
                        value = policy.apBypassDns,
                        onValueChange = { dns -> onUpdatePolicy { it.copy(apBypassDns = dns) } },
                        modifier = Modifier.weight(1f),
                        label = { Text("热点旁路 DNS", fontSize = 12.sp) },
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                    )
                    OutlinedButton(
                        onClick = onSaveWifiAndHotspot,
                        enabled = !busy && policyLoaded,
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Text("保存", fontSize = 12.sp)
                    }
                }
                HorizontalDivider(
                    modifier = Modifier.padding(vertical = 4.dp),
                    color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f),
                )
                HyperListEntryRow(
                    title = "查看生效规则",
                    valueText = "${state.mihomoRules.size} 条",
                    onClick = onOpenActiveRules,
                )
            }
        }

        Spacer(modifier = Modifier.navigationBarsPadding().height(104.dp))
    }
}

@Composable
private fun ActiveRulesSheetContent(
    state: RulesUiState,
    onQueryChange: (String) -> Unit,
    onReload: () -> Unit,
) {
    val filteredRules = state.filteredMihomoRules

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 18.dp)
            .padding(bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(10.dp),
    ) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(
                text = "生效规则 (${state.mihomoRules.size})",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
            )
            HyperBadge(
                text = "刷新",
                tone = BadgeTone.BLUE,
                onClick = onReload,
            )
        }

        HyperSearchBar(
            value = state.ruleQuery,
            onValueChange = onQueryChange,
            placeholder = "搜索域名 / 策略组...",
        )

        if (state.rulesErrorMessage != null) {
            Text(
                text = "读取规则失败，请确认核心运行中",
                style = MaterialTheme.typography.bodySmall,
                color = HyperOsTokens.Danger,
            )
            return
        }

        LazyColumn(
            modifier = Modifier
                .fillMaxWidth()
                .height(380.dp),
            verticalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            itemsIndexed(
                items = filteredRules,
                key = { idx, r -> "rule_${idx}_${r.type}_${r.payload}" },
            ) { _, rule ->
                Surface(
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(14.dp),
                    color = MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.45f),
                ) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(horizontal = 12.dp, vertical = 10.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                            Text(
                                text = rule.payload.ifBlank { rule.type },
                                fontSize = 13.sp,
                                fontWeight = FontWeight.SemiBold,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = rule.type,
                                fontSize = 11.sp,
                                fontFamily = FontFamily.Monospace,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        HyperBadge(text = rule.proxy, tone = BadgeTone.GRAY)
                    }
                }
            }
        }
    }
}

private fun formatBytes(bytes: Long): String {
    if (bytes < 1024) return "${bytes}B"
    val kb = bytes / 1024.0
    if (kb < 1024) return String.format(Locale.US, "%.1fKB", kb)
    val mb = kb / 1024.0
    if (mb < 1024) return String.format(Locale.US, "%.1fMB", mb)
    return String.format(Locale.US, "%.2fGB", mb / 1024.0)
}

private val AVATAR_COLORS = listOf(
    Color(0xFF0D84FF),
    Color(0xFF16B364),
    Color(0xFFF59E0B),
    Color(0xFF8B5CF6),
    Color(0xFFEC4899),
    Color(0xFF14B8A6),
    Color(0xFF64748B),
)
