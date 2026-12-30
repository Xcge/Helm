package com.surfing.app.feature.rules

import android.content.Context
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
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
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.surfing.app.core.designsystem.BadgeTone
import com.surfing.app.core.designsystem.HyperBadge
import com.surfing.app.core.designsystem.HyperCard
import com.surfing.app.core.designsystem.HyperConfirmDialog
import com.surfing.app.core.designsystem.HyperOsTokens
import com.surfing.app.core.designsystem.HyperPillShape
import com.surfing.app.core.designsystem.HyperSectionHeader
import com.surfing.app.core.designsystem.HyperSegmentedControl
import com.surfing.app.core.designsystem.HyperSwitchRow
import com.surfing.app.core.proto.DynamicRuleAction
import com.surfing.app.core.proto.DynamicRuleMatchType
import com.surfing.app.core.proto.DynamicRuleRecord
import com.surfing.app.data.ActiveConnectionUi
import com.surfing.app.data.AppFilterItem
import com.surfing.app.data.ConnectionSourceKind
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
    onSelectProxyMode: (String) -> Unit,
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
    onCloseAllConnections: () -> Unit,
    onOpenAuditSheet: () -> Unit,
    onDismissAuditSheet: () -> Unit,
    onUndoDynamicRule: (String) -> Unit,
    onRequestResetDynamicRules: () -> Unit,
    onDismissResetDynamicRules: () -> Unit,
    onConfirmResetDynamicRules: () -> Unit,
    onUpdatePolicy: ((com.surfing.app.data.NetworkPolicySettings) -> com.surfing.app.data.NetworkPolicySettings) -> Unit,
    onNewSsidChange: (String) -> Unit,
    onAddSsid: (String) -> Unit,
    onRemoveSsid: (String) -> Unit,
    onSaveWifiAndHotspot: () -> Unit,
    onReloadWifiAndHotspot: () -> Unit,
    onRuleQueryChange: (String) -> Unit,
    onRefreshRuleProvider: (String) -> Unit,
    onReloadRules: () -> Unit,
) {
    val lifecycleOwner = LocalLifecycleOwner.current

    // 首次进入加载应用映射（用于当前连接中文名反查与应用分流）
    LaunchedEffect(Unit) {
        if (state.apps.isEmpty() && !state.isLoading) {
            onReloadApps()
        }
    }

    // 授权返回前台后自动刷新应用列表（消除 MIUIOP(10022) 包名降级）
    DisposableEffect(lifecycleOwner, state.pmPermissionLimited) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME && state.pmPermissionLimited) {
                onReloadApps()
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .padding(horizontal = 18.dp, vertical = 6.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        // 顶部 4 格规则子导航
        HyperCard(contentPaddingDp = 10) {
            HyperSegmentedControl(
                options = RulesSubTab.entries.map { it to it.label },
                selected = state.activeSubTab,
                onSelect = onSelectSubTab,
            )
        }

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
                onCloseAll = onCloseAllConnections,
                onOpenAudit = onOpenAuditSheet,
            )
            RulesSubTab.APP_FILTER -> AppFilterContainerPanel(
                state = state,
                onSelectMode = onSelectAppFilterMode,
                onSelectProxyMode = onSelectProxyMode,
                onQueryChange = onAppQueryChange,
                onToggleHideSystem = onToggleHideSystem,
                onToggleAppProxy = onToggleAppProxy,
                onToggleAppBlock = onToggleAppBlock,
                onSaveProxy = onSaveProxyFilter,
                onSaveBlock = onSaveBlockList,
                onReload = onReloadApps,
            )
            RulesSubTab.WIFI_HOTSPOT -> WifiHotspotPanel(
                state = state,
                onUpdatePolicy = onUpdatePolicy,
                onNewSsidChange = onNewSsidChange,
                onAddSsid = onAddSsid,
                onRemoveSsid = onRemoveSsid,
                onSave = onSaveWifiAndHotspot,
                onReload = onReloadWifiAndHotspot,
            )
            RulesSubTab.MIHOMO_RULES -> MihomoRulesPanel(
                state = state,
                onQueryChange = onRuleQueryChange,
                onRefreshProvider = onRefreshRuleProvider,
                onReload = onReloadRules,
            )
        }
    }

    if (state.showAuditSheet) {
        ModalBottomSheet(onDismissRequest = onDismissAuditSheet) {
            DynamicAuditSheetContent(
                records = state.dynamicRecords,
                directCount = state.dynamicDirectCount,
                proxyCount = state.dynamicProxyCount,
                busy = state.busyAction != null,
                onUndo = onUndoDynamicRule,
                onRequestResetAll = onRequestResetDynamicRules,
            )
        }
    }

    if (state.showResetAuditConfirm) {
        HyperConfirmDialog(
            title = "一键恢复全部动态规则？",
            message = "将清空全部 ${state.dynamicRecords.size} 条动态直连/代理规则并恢复默认分流；您手工维护的「自定义规则.list」不受任何影响。",
            confirmText = "确认恢复",
            isDanger = true,
            onConfirm = onConfirmResetDynamicRules,
            onDismiss = onDismissResetDynamicRules,
        )
    }
}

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
    onCloseAll: () -> Unit,
    onOpenAudit: () -> Unit,
) {
    DisposableEffect(Unit) {
        onStartPolling()
        onDispose { onStopPolling() }
    }

    val filtered = state.filteredConnections
    val busy = state.busyAction != null

    // 接入状态头部卡片
    HyperCard(contentPaddingDp = 14) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
                modifier = Modifier.weight(1f),
            ) {
                Box(
                    modifier = Modifier
                        .size(8.dp)
                        .clip(CircleShape)
                        .background(if (state.connectionsConnected) HyperOsTokens.Success else HyperOsTokens.Danger),
                )
                Column {
                    val statusHeadline = if (state.connectionsConnected) {
                        if (state.hotspotConnectionsCount > 0) {
                            "已接入 · 活跃 ${state.activeConnections.size} · 热点 ${state.hotspotConnectionsCount} · 未知 ${state.unknownConnectionsCount}"
                        } else {
                            "已接入 · 活跃 ${state.activeConnections.size} 条 · 未知 ${state.unknownConnectionsCount}"
                        }
                    } else {
                        "未接入 · 核心未运行"
                    }
                    Text(
                        text = statusHeadline,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.Bold,
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                    Text(
                        text = "累计 ↑ ${formatBytes(state.uploadTotal)} · ↓ ${formatBytes(state.downloadTotal)}",
                        fontSize = 11.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                HyperBadge(
                    text = "修改记录 (${state.dynamicRecords.size})",
                    tone = if (state.dynamicRecords.isNotEmpty()) BadgeTone.BLUE else BadgeTone.GRAY,
                    onClick = onOpenAudit,
                )
                HyperBadge(
                    text = "清空",
                    tone = BadgeTone.RED,
                    onClick = onCloseAll,
                )
            }
        }
    }

    // 搜索框 + 5 格筛选胶囊（未知来源单独统计）
    OutlinedTextField(
        value = state.connectionQuery,
        onValueChange = onQueryChange,
        modifier = Modifier.fillMaxWidth(),
        placeholder = { Text("搜索域名 / IP / 热点设备 / 命中规则 / 节点...") },
        singleLine = true,
        shape = RoundedCornerShape(14.dp),
    )

    LazyRow(
        horizontalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        items(ConnectionFilter.entries, key = { it.name }) { filter ->
            val selected = filter == state.connectionFilter
            val chipLabel = when (filter) {
                ConnectionFilter.UNKNOWN -> "未知 (${state.unknownConnectionsCount})"
                ConnectionFilter.HOTSPOT -> if (state.hotspotConnectionsCount > 0) {
                    "热点设备 (${state.hotspotConnectionsCount})"
                } else {
                    filter.label
                }
                else -> filter.label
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
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                )
            }
        }
    }

    if (!state.connectionsConnected && state.connectionsError != null && state.activeConnections.isEmpty()) {
        HyperCard(onClick = onRefresh) {
            Text(
                text = "当前连接未接入（点击刷新重试）",
                style = MaterialTheme.typography.titleSmall,
                color = HyperOsTokens.Danger,
                fontWeight = FontWeight.Bold,
            )
            Spacer(modifier = Modifier.height(4.dp))
            Text(
                text = state.connectionsError,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        return
    }

    if (filtered.isEmpty()) {
        HyperCard(onClick = onRefresh) {
            Text(
                text = if (state.connectionsLoading) "正在拉取活跃连接..." else "暂无匹配的活跃连接（点击刷新）",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        return
    }

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        contentPadding = PaddingValues(bottom = 18.dp),
    ) {
        items(filtered, key = { it.id }) { conn ->
            ActiveConnectionCard(
                conn = conn,
                busy = busy,
                onSwitchRule = { action, matchType, target ->
                    onSwitchRule(conn, action, matchType, target)
                },
                onClose = { onCloseOne(conn.id) },
            )
        }
    }
}

@Composable
private fun ActiveConnectionCard(
    conn: ActiveConnectionUi,
    busy: Boolean,
    onSwitchRule: (DynamicRuleAction, DynamicRuleMatchType, String) -> Unit,
    onClose: () -> Unit,
) {
    val targetAction = if (conn.isDirect) DynamicRuleAction.PROXY else DynamicRuleAction.DIRECT
    val primaryActionLabel = if (conn.isDirect) "改为代理" else "改为直连"
    var showGranularityMenu by remember { mutableStateOf(false) }

    val isUnknownSource = conn.source.kind == ConnectionSourceKind.SYSTEM_UNKNOWN
    val sourceTone = when (conn.source.kind) {
        ConnectionSourceKind.LOCAL_APP -> BadgeTone.BLUE
        ConnectionSourceKind.EXTERNAL_DEVICE -> BadgeTone.AMBER
        ConnectionSourceKind.SYSTEM_UNKNOWN -> BadgeTone.GRAY
    }

    HyperCard(contentPaddingDp = 14) {
        if (isUnknownSource) {
            // 方案 A：系统/未知来源不再展示碍眼的灰色「系统/未知」徽标，首行直接呈现目标地址与代理状态
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = conn.displayTarget,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f).padding(end = 8.dp),
                )
                HyperBadge(
                    text = if (conn.isDirect) "直连中" else "代理中",
                    tone = if (conn.isDirect) BadgeTone.GREEN else BadgeTone.BLUE,
                )
            }

            Spacer(modifier = Modifier.height(4.dp))

            Text(
                text = "流量：↑${formatBytes(conn.upload)} ↓${formatBytes(conn.download)} · 规则：${conn.ruleSummary}",
                fontSize = 11.sp,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = "链路：${conn.chainSummary}",
                fontSize = 11.sp,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        } else {
            // 第 1 行：已知外部设备/来源归属 + 动作徽标
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Row(
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(6.dp),
                    modifier = Modifier.weight(1f).padding(end = 8.dp),
                ) {
                    HyperBadge(text = conn.source.label, tone = sourceTone)
                    conn.source.subLabel?.let { sub ->
                        Text(
                            text = sub,
                            fontSize = 11.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                    }
                }
                HyperBadge(
                    text = if (conn.isDirect) "直连中" else "代理中",
                    tone = if (conn.isDirect) BadgeTone.GREEN else BadgeTone.BLUE,
                )
            }

            Spacer(modifier = Modifier.height(6.dp))

            // 第 2 行：目标域名/IP:端口 + 单连接流量
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Text(
                    text = conn.displayTarget,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                    modifier = Modifier.weight(1f).padding(end = 8.dp),
                )
                Text(
                    text = "↑${formatBytes(conn.upload)} ↓${formatBytes(conn.download)}",
                    fontSize = 11.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }

            Spacer(modifier = Modifier.height(4.dp))

            // 第 3 行：命中规则与实际出口链
            Text(
                text = "规则：${conn.ruleSummary}",
                fontSize = 11.sp,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
            Text(
                text = "链路：${conn.chainSummary}",
                fontSize = 11.sp,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
        }

        Spacer(modifier = Modifier.height(8.dp))

        // 操作行：默认一键切换 + 可选粒度菜单 + 断开
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Button(
                onClick = { onSwitchRule(targetAction, conn.defaultMatchType, conn.defaultMatchTarget) },
                enabled = !busy && conn.defaultMatchTarget.isNotBlank(),
                shape = RoundedCornerShape(12.dp),
                contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
            ) {
                Text(primaryActionLabel, fontSize = 12.sp, fontWeight = FontWeight.SemiBold)
            }

            Box {
                OutlinedButton(
                    onClick = { showGranularityMenu = true },
                    enabled = !busy,
                    shape = RoundedCornerShape(12.dp),
                    contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                ) {
                    Text("粒度 ▾", fontSize = 12.sp)
                }
                DropdownMenu(
                    expanded = showGranularityMenu,
                    onDismissRequest = { showGranularityMenu = false },
                ) {
                    if (conn.host.isNotBlank()) {
                        DropdownMenuItem(
                            text = { Text("仅此域名 (${conn.host})") },
                            onClick = {
                                showGranularityMenu = false
                                onSwitchRule(targetAction, DynamicRuleMatchType.DOMAIN, conn.host)
                            },
                        )
                    }
                    conn.rootDomainTarget?.let { root ->
                        DropdownMenuItem(
                            text = { Text("整个主域名 ($root)") },
                            onClick = {
                                showGranularityMenu = false
                                onSwitchRule(targetAction, DynamicRuleMatchType.DOMAIN_SUFFIX, root)
                            },
                        )
                    }
                    if (conn.destinationIp.isNotBlank()) {
                        DropdownMenuItem(
                            text = { Text("按目标 IP (${conn.destinationIp})") },
                            onClick = {
                                showGranularityMenu = false
                                onSwitchRule(targetAction, DynamicRuleMatchType.IP_CIDR, conn.destinationIp)
                            },
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.weight(1f))

            HyperBadge(
                text = "断开",
                tone = BadgeTone.RED,
                onClick = onClose,
            )
        }
    }
}

@Composable
private fun DynamicAuditSheetContent(
    records: List<DynamicRuleRecord>,
    directCount: Int,
    proxyCount: Int,
    busy: Boolean,
    onUndo: (String) -> Unit,
    onRequestResetAll: () -> Unit,
) {
    val timeFormatter = remember { SimpleDateFormat("MM-dd HH:mm:ss", Locale.getDefault()) }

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
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "动态规则修改记录 (${records.size})",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                )
                Text(
                    text = "动态直连 $directCount 条 · 动态代理 $proxyCount 条（与自定义规则.list 隔离）",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            if (records.isNotEmpty()) {
                TextButton(
                    onClick = onRequestResetAll,
                    enabled = !busy,
                ) {
                    Text("一键恢复全部", color = HyperOsTokens.Danger, fontWeight = FontWeight.Bold)
                }
            }
        }

        Spacer(modifier = Modifier.height(10.dp))

        if (records.isEmpty()) {
            Text(
                text = "当前没有任何动态修改记录；在「当前连接」中点击「改为直连 / 改为代理」后将自动记录在此并支持随时撤销。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                modifier = Modifier.padding(vertical = 18.dp),
            )
            return
        }

        LazyColumn(
            modifier = Modifier
                .fillMaxWidth()
                .height(340.dp),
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
                            Row(
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(6.dp),
                            ) {
                                HyperBadge(text = transitionLabel, tone = transitionTone)
                                if (rec.sourceLabel.isNotBlank()) {
                                    Text(
                                        text = rec.sourceLabel,
                                        fontSize = 12.sp,
                                        fontWeight = FontWeight.SemiBold,
                                        maxLines = 1,
                                        overflow = TextOverflow.Ellipsis,
                                    )
                                }
                            }
                            Spacer(modifier = Modifier.height(4.dp))
                            Text(
                                text = rec.ruleLine,
                                fontSize = 12.sp,
                                fontFamily = FontFamily.Monospace,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                            Text(
                                text = "${timeFormatter.format(Date(rec.tsMs))} · 原规则：${rec.prevRule.ifBlank { "--" }}",
                                fontSize = 11.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                                maxLines = 1,
                                overflow = TextOverflow.Ellipsis,
                            )
                        }
                        HyperBadge(
                            text = "撤销",
                            tone = BadgeTone.RED,
                            onClick = if (busy) null else ({ onUndo(rec.id) }),
                        )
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
    onSelectProxyMode: (String) -> Unit,
    onQueryChange: (String) -> Unit,
    onToggleHideSystem: () -> Unit,
    onToggleAppProxy: (String) -> Unit,
    onToggleAppBlock: (String) -> Unit,
    onSaveProxy: () -> Unit,
    onSaveBlock: () -> Unit,
    onReload: () -> Unit,
) {
    val context = LocalContext.current

    // 澎湃 OS MIUIOP(10022)「读取应用列表」权限受限时展示琥珀色友好引导条
    if (state.pmPermissionLimited) {
        Surface(
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            color = HyperOsTokens.Warning.copy(alpha = 0.16f),
            border = BorderStroke(1.dp, HyperOsTokens.Warning.copy(alpha = 0.35f)),
        ) {
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 14.dp, vertical = 10.dp),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
                    Text(
                        text = "读取应用列表权限未开启，当前显示包名",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurface,
                    )
                    Text(
                        text = "所有用户应用均已完整列出且可勾选；授权后自动显示中文应用名",
                        fontSize = 11.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                HyperBadge(
                    text = "去授权",
                    tone = BadgeTone.AMBER,
                    onClick = { openAppPermissionSettings(context) },
                )
            }
        }
    }

    // 代理分流 / UID 断网双模式切换胶囊
    HyperCard(contentPaddingDp = 8) {
        HyperSegmentedControl(
            options = AppFilterMode.entries.map { it to it.label },
            selected = state.appFilterMode,
            onSelect = onSelectMode,
        )
    }

    when (state.appFilterMode) {
        AppFilterMode.PROXY -> AppProxyPanel(
            state = state,
            onSelectProxyMode = onSelectProxyMode,
            onQueryChange = onQueryChange,
            onToggleHideSystem = onToggleHideSystem,
            onToggleApp = onToggleAppProxy,
            onSave = onSaveProxy,
            onReload = onReload,
        )
        AppFilterMode.BLOCK -> AppBlockPanel(
            state = state,
            onQueryChange = onQueryChange,
            onToggleHideSystem = onToggleHideSystem,
            onToggleBlock = onToggleAppBlock,
            onSave = onSaveBlock,
            onReload = onReload,
        )
    }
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
private fun AppProxyPanel(
    state: RulesUiState,
    onSelectProxyMode: (String) -> Unit,
    onQueryChange: (String) -> Unit,
    onToggleHideSystem: () -> Unit,
    onToggleApp: (String) -> Unit,
    onSave: () -> Unit,
    onReload: () -> Unit,
) {
    val busy = state.busyAction != null

    HyperCard(contentPaddingDp = 10) {
        HyperSegmentedControl(
            options = listOf(
                "blacklist" to "黑名单绕过",
                "whitelist" to "白名单代理",
                "core" to "纯 Core",
            ),
            selected = state.proxyMode,
            onSelect = onSelectProxyMode,
            enabled = !busy,
        )
    }

    AppSearchToolbar(
        query = state.appQuery,
        hideSystem = state.hideSystemApps,
        hasUnsaved = state.hasUnsavedProxyFilter,
        busy = busy,
        onQueryChange = onQueryChange,
        onToggleHideSystem = onToggleHideSystem,
        onSave = onSave,
    )

    if (state.proxyMode == "core") {
        HyperCard {
            Text(
                text = "当前处于「纯 Core / TUN」模式，分应用列表不会生效；切回黑名单或白名单即可启用 UID 级精准分流。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }

    AppListBody(
        apps = state.filteredApps,
        isLoading = state.isLoading,
        errorMessage = state.errorMessage,
        isBlockMode = false,
        onToggle = onToggleApp,
        onReload = onReload,
    )
}

@Composable
private fun AppBlockPanel(
    state: RulesUiState,
    onQueryChange: (String) -> Unit,
    onToggleHideSystem: () -> Unit,
    onToggleBlock: (String) -> Unit,
    onSave: () -> Unit,
    onReload: () -> Unit,
) {
    val busy = state.busyAction != null
    HyperCard(contentPaddingDp = 14) {
        Text(
            text = "开启后写入 block.list，通过 SURF_BLOCK 链彻底阻断该应用 TCP/UDP 联网（连直连均拒绝）。",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }

    AppSearchToolbar(
        query = state.appQuery,
        hideSystem = state.hideSystemApps,
        hasUnsaved = state.hasUnsavedBlockList,
        busy = busy,
        onQueryChange = onQueryChange,
        onToggleHideSystem = onToggleHideSystem,
        onSave = onSave,
    )

    AppListBody(
        apps = state.filteredApps,
        isLoading = state.isLoading,
        errorMessage = state.errorMessage,
        isBlockMode = true,
        onToggle = onToggleBlock,
        onReload = onReload,
    )
}

@Composable
private fun AppSearchToolbar(
    query: String,
    hideSystem: Boolean,
    hasUnsaved: Boolean,
    busy: Boolean,
    onQueryChange: (String) -> Unit,
    onToggleHideSystem: () -> Unit,
    onSave: () -> Unit,
) {
    OutlinedTextField(
        value = query,
        onValueChange = onQueryChange,
        modifier = Modifier.fillMaxWidth(),
        placeholder = { Text("搜索应用名 / 包名 / 999 双开...") },
        singleLine = true,
        shape = RoundedCornerShape(14.dp),
    )

    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        HyperBadge(
            text = if (hideSystem) "已隐藏系统应用" else "显示全部应用",
            tone = if (hideSystem) BadgeTone.BLUE else BadgeTone.GRAY,
            onClick = onToggleHideSystem,
        )
        Button(
            onClick = onSave,
            enabled = !busy,
            shape = RoundedCornerShape(12.dp),
            contentPadding = PaddingValues(horizontal = 16.dp, vertical = 8.dp),
        ) {
            Text(
                text = if (hasUnsaved) "应用生效 •" else "应用生效",
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
            )
        }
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
    if (errorMessage != null) {
        HyperCard(onClick = onReload) {
            Text(
                text = "加载应用失败（点击重试）：$errorMessage",
                style = MaterialTheme.typography.bodySmall,
                color = HyperOsTokens.Danger,
            )
        }
        return
    }
    if (isLoading && apps.isEmpty()) {
        HyperCard {
            Text(
                text = "正在扫描本机主空间与双开空间 UID...",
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
                contentPadding = PaddingValues(bottom = 12.dp),
            ) {
                items(apps, key = { it.userPackageKey }) { app ->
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

@Composable
private fun AppToggleRow(
    app: AppFilterItem,
    checked: Boolean,
    isDanger: Boolean,
    onToggle: () -> Unit,
) {
    val avatarColor = AVATAR_COLORS[(app.packageName.hashCode() and 0x7FFFFFFF) % AVATAR_COLORS.size]
    val glyph = app.label.firstOrNull()?.uppercaseChar()?.toString() ?: "A"

    Row(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 8.dp),
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Box(
            modifier = Modifier
                .size(38.dp)
                .clip(RoundedCornerShape(12.dp))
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
        Spacer(modifier = Modifier.width(12.dp))
        Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(6.dp),
            ) {
                Text(
                    text = app.label,
                    fontSize = 14.sp,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                if (app.isDualSpace) {
                    HyperBadge(text = "双开 ${app.userId}", tone = BadgeTone.BLUE)
                }
            }
            Text(
                text = "${app.userPackageKey} · UID ${app.effectiveUid}",
                fontSize = 11.sp,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                maxLines = 1,
                overflow = TextOverflow.Ellipsis,
            )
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
private fun WifiHotspotPanel(
    state: RulesUiState,
    onUpdatePolicy: ((com.surfing.app.data.NetworkPolicySettings) -> com.surfing.app.data.NetworkPolicySettings) -> Unit,
    onNewSsidChange: (String) -> Unit,
    onAddSsid: (String) -> Unit,
    onRemoveSsid: (String) -> Unit,
    onSave: () -> Unit,
    onReload: () -> Unit,
) {
    val policy = state.policy
    val busy = state.busyAction != null
    val policyLoaded = policy.sha256.isNotBlank()

    if (state.wifiErrorMessage != null && !policyLoaded) {
        HyperCard(onClick = onReload) {
            Text(
                text = "无法读取 Wi-Fi 与热点策略（点击重试）：${state.wifiErrorMessage}",
                style = MaterialTheme.typography.bodySmall,
                color = HyperOsTokens.Danger,
            )
        }
        return
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState()),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        HyperCard {
            val wifi = state.currentWifi
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                    Text(
                        text = if (wifi?.connected == true) {
                            "当前 Wi-Fi：${wifi.ssid ?: "(未知 SSID)"}"
                        } else {
                            "当前未连接 Wi-Fi"
                        },
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                    )
                    Text(
                        text = "BSSID：${wifi?.bssid ?: "--"}",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                if (wifi?.connected == true && !wifi.ssid.isNullOrBlank()) {
                    OutlinedButton(
                        onClick = { onAddSsid(wifi.ssid) },
                        shape = RoundedCornerShape(12.dp),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                    ) {
                        Text("加入名单", fontSize = 12.sp)
                    }
                }
            }
        }

        HyperSectionHeader(title = "Wi-Fi / 蜂窝自动旁路策略")
        HyperCard {
            HyperSwitchRow(
                title = "启用自动网络策略",
                subtitle = "由 surfd 原生监听网络变化自动切换旁路",
                checked = policy.wifiControlEnable,
                onCheckedChange = { v -> onUpdatePolicy { it.copy(wifiControlEnable = v) } },
            )
            HyperSwitchRow(
                title = "蜂窝数据走代理",
                subtitle = "关闭后使用 4G/5G 时自动旁路直连",
                checked = policy.enableCellularProxy,
                onCheckedChange = { v -> onUpdatePolicy { it.copy(enableCellularProxy = v) } },
            )
            HyperSwitchRow(
                title = "Wi-Fi 网络走代理",
                subtitle = "开启后按下方 SSID 名单细粒度控制",
                checked = policy.enableWifiProxy,
                onCheckedChange = { v -> onUpdatePolicy { it.copy(enableWifiProxy = v) } },
            )
            Spacer(modifier = Modifier.height(6.dp))
            HyperSegmentedControl(
                options = listOf("blacklist" to "黑名单（命中直连）", "whitelist" to "白名单（仅命中代理）"),
                selected = policy.wifiListMode,
                onSelect = { m -> onUpdatePolicy { it.copy(wifiListMode = m) } },
            )
            Spacer(modifier = Modifier.height(10.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedTextField(
                    value = state.newSsidInput,
                    onValueChange = onNewSsidChange,
                    modifier = Modifier.weight(1f),
                    placeholder = { Text("输入 Wi-Fi SSID 名称") },
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                )
                OutlinedButton(
                    onClick = { onAddSsid(state.newSsidInput) },
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Text("添加", fontSize = 12.sp)
                }
            }
            Spacer(modifier = Modifier.height(8.dp))
            val ssids = state.activeWifiSsidList
            if (ssids.isEmpty()) {
                Text(
                    text = "当前名单为空",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            } else {
                for (ssid in ssids) {
                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 6.dp),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Text(ssid, fontSize = 14.sp, fontWeight = FontWeight.Medium)
                        HyperBadge(
                            text = "移除",
                            tone = BadgeTone.RED,
                            onClick = { onRemoveSsid(ssid) },
                        )
                    }
                    HorizontalDivider(color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.05f))
                }
            }
        }

        HyperSectionHeader(title = "热点共享与高级穿透")
        HyperCard {
            HyperSwitchRow(
                title = "热点设备共享代理 (enable_ap_proxy)",
                subtitle = "关闭时自动为热点分配直连 DNS 防断网",
                checked = policy.enableApProxy,
                onCheckedChange = { v -> onUpdatePolicy { it.copy(enableApProxy = v) } },
            )
            HyperSwitchRow(
                title = "保持硬件 Tethering Offload",
                subtitle = "默认关闭 (false) 防止热点流量绕过 Netfilter",
                checked = policy.tetherOffload,
                onCheckedChange = { v -> onUpdatePolicy { it.copy(tetherOffload = v) } },
            )
            HyperSwitchRow(
                title = "放行 IKE/NAT-T (UDP 500/4500)",
                subtitle = "保证 VoWiFi / Wi-Fi Calling 与 IPSec VPN 正常穿透",
                checked = policy.bypassIkeNatt,
                onCheckedChange = { v -> onUpdatePolicy { it.copy(bypassIkeNatt = v) } },
            )
            Spacer(modifier = Modifier.height(6.dp))
            OutlinedTextField(
                value = policy.apBypassDns,
                onValueChange = { dns -> onUpdatePolicy { it.copy(apBypassDns = dns) } },
                modifier = Modifier.fillMaxWidth(),
                label = { Text("热点旁路直连 DNS (ap_bypass_dns)") },
                singleLine = true,
                shape = RoundedCornerShape(12.dp),
            )
        }

        Button(
            onClick = onSave,
            enabled = !busy && policyLoaded && !state.isLoading,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
            contentPadding = PaddingValues(vertical = 13.dp),
        ) {
            Text(
                text = state.busyAction ?: if (policyLoaded) "保存并原子应用策略" else "正在加载当前配置...",
                fontWeight = FontWeight.Bold,
            )
        }
        Spacer(modifier = Modifier.height(14.dp))
    }
}

@Composable
private fun MihomoRulesPanel(
    state: RulesUiState,
    onQueryChange: (String) -> Unit,
    onRefreshProvider: (String) -> Unit,
    onReload: () -> Unit,
) {
    if (state.rulesErrorMessage != null) {
        HyperCard(onClick = onReload) {
            Text(
                text = "无法读取 Mihomo 规则（点击重试）：${state.rulesErrorMessage}",
                style = MaterialTheme.typography.bodySmall,
                color = HyperOsTokens.Danger,
            )
        }
        return
    }

    val filteredRules = state.filteredMihomoRules

    OutlinedTextField(
        value = state.ruleQuery,
        onValueChange = onQueryChange,
        modifier = Modifier.fillMaxWidth(),
        placeholder = { Text("搜索域名 / IP / 策略组（共 ${state.mihomoRules.size} 条）...") },
        singleLine = true,
        shape = RoundedCornerShape(14.dp),
    )

    LazyColumn(
        modifier = Modifier.fillMaxSize(),
        verticalArrangement = Arrangement.spacedBy(10.dp),
        contentPadding = PaddingValues(bottom = 16.dp),
    ) {
        if (state.ruleProviders.isNotEmpty()) {
            item(key = "providers_header", contentType = "header") {
                HyperSectionHeader(title = "规则集提供者 (${state.ruleProviders.size})")
            }
            items(state.ruleProviders, key = { "rp_${it.name}" }, contentType = { "provider" }) { provider ->
                HyperCard(contentPaddingDp = 14) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        verticalAlignment = Alignment.CenterVertically,
                        horizontalArrangement = Arrangement.SpaceBetween,
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text(provider.name, fontWeight = FontWeight.SemiBold, fontSize = 14.sp)
                            Text(
                                text = "${provider.behavior} · ${provider.ruleCount} 条规则 · ${provider.vehicleType}",
                                fontSize = 11.sp,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        HyperBadge(
                            text = "刷新",
                            tone = BadgeTone.BLUE,
                            onClick = { onRefreshProvider(provider.name) },
                        )
                    }
                }
            }
        }

        item(key = "rules_header", contentType = "header") {
            HyperSectionHeader(title = "生效分流规则（显示前 ${filteredRules.size} 条）")
        }
        itemsIndexed(
            items = filteredRules,
            key = { idx, r -> "rule_${idx}_${r.type}_${r.payload}" },
            contentType = { _, _ -> "rule" },
        ) { _, rule ->
            HyperCard(contentPaddingDp = 12) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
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
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    HyperBadge(text = rule.proxy, tone = BadgeTone.GRAY)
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
