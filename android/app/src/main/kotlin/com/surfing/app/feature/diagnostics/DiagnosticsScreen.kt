package com.surfing.app.feature.diagnostics

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.surfing.app.core.designsystem.BadgeTone
import com.surfing.app.core.designsystem.HyperBadge
import com.surfing.app.core.designsystem.HyperCard
import com.surfing.app.core.designsystem.HyperConfirmDialog
import com.surfing.app.core.designsystem.HyperListEntryRow
import com.surfing.app.core.designsystem.HyperOsTokens
import com.surfing.app.core.designsystem.HyperSegmentedControl
import com.surfing.app.core.designsystem.OfflineFallbackBanner
import com.surfing.app.core.proto.ConfigTarget
import com.surfing.app.core.proto.formatCoreEngineLabel
import com.surfing.app.feature.config.ConfigUiState
import com.surfing.app.feature.config.EditorMode
import com.surfing.app.feature.config.SourceEditorSheet

/**
 * 诊断页（v8.2 瘦身版）：
 * 主面仅保留「3 块（状态卡、内核卡、快捷工具行）+ 3 入口（订阅与设置 / 安全与授权 / 编辑源文件）+ 1 底栏按钮（紧急恢复网络）」。
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DiagnosticsScreen(
    state: DiagnosticsUiState,
    configState: ConfigUiState,
    onFirewallRepair: () -> Unit,
    onSelectLogTab: (LogViewTab) -> Unit,
    onRefreshLogs: () -> Unit,
    onSyncLocalIps: () -> Unit,
    onFlushFakeIp: () -> Unit,
    onDnsDomainChange: (String) -> Unit,
    onDnsQuery: () -> Unit,
    onRequestEmergencyClean: () -> Unit,
    onDismissEmergencyDialog: () -> Unit,
    onConfirmEmergencyClean: () -> Unit,
    onOpenSubSettings: () -> Unit,
    onOpenSecurityAuth: () -> Unit,
    onOpenSourceEditor: (ConfigTarget) -> Unit,
    onImportConfigDraft: (ConfigTarget, String, String) -> Unit,
    onConfigDraftChange: (String) -> Unit,
    onConfigReasonChange: (String) -> Unit,
    onCloseConfigEditor: () -> Unit,
    onConfigDryRun: () -> Unit,
    onConfigCommit: () -> Unit,
    onDismissConfigAlert: () -> Unit,
    onNotifyConfigMessage: (String) -> Unit,
    onRefreshCoreEngines: () -> Unit = {},
    onRequestSwitchCore: (String) -> Unit = {},
    onDismissSwitchCoreDialog: () -> Unit = {},
    onConfirmSwitchCore: () -> Unit = {},
) {
    val busy = state.busyAction != null || state.isSwitchingCore
    var showLogSheet by remember { mutableStateOf(false) }
    var showProbeSheet by remember { mutableStateOf(false) }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 16.dp, vertical = 4.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (state.isOfflineFallback) {
            OfflineFallbackBanner()
        }

        // 主面块 1：状态卡（合并巡检与自愈）
        HyperCard(contentPaddingDp = 16) {
            val issueCount = state.fwCheck?.takeIf { !it.ok }?.issues?.size ?: 0
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
                    Text(
                        text = if (issueCount > 0) "异常 $issueCount 项" else "运行正常",
                        fontSize = 19.sp,
                        fontWeight = FontWeight.Bold,
                        color = if (issueCount > 0) HyperOsTokens.Warning else HyperOsTokens.Success,
                    )
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = "防火墙与路由",
                        fontSize = 12.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                HyperBadge(
                    text = if (busy) "处理中" else "一键修复",
                    tone = BadgeTone.BLUE,
                    onClick = if (busy) null else onFirewallRepair,
                )
            }
        }

        // 主面块 2：代理内核卡（Mihomo | Meow-RS）
        CoreEngineSwitchCard(
            state = state,
            busy = busy,
            onRefresh = onRefreshCoreEngines,
            onSelectEngine = onRequestSwitchCore,
        )

        // 主面块 3：3 按钮快捷工具行（清 DNS / 测连通 / 看日志）
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            QuickToolTile(
                glyph = "🧹",
                label = "清 DNS",
                enabled = !busy,
                onClick = onFlushFakeIp,
                modifier = Modifier.weight(1f),
            )
            QuickToolTile(
                glyph = "📡",
                label = "测连通",
                enabled = !busy,
                onClick = { showProbeSheet = true },
                modifier = Modifier.weight(1f),
            )
            QuickToolTile(
                glyph = "📄",
                label = "看日志",
                enabled = true,
                onClick = {
                    onRefreshLogs()
                    showLogSheet = true
                },
                modifier = Modifier.weight(1f),
            )
        }

        // 3 个二级入口卡片
        HyperCard(contentPaddingDp = 15) {
            HyperListEntryRow(
                title = "订阅与设置",
                valueText = "表单编辑",
                onClick = onOpenSubSettings,
            )
            HorizontalDivider(color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f))
            val authStatus = configState.ipcWhitelist
            val authText = when {
                authStatus == null -> "查看"
                authStatus.isFullyPinned -> "已绑定"
                else -> "待绑定"
            }
            val authColor = when {
                authStatus?.isFullyPinned == true -> HyperOsTokens.Success
                authStatus != null -> HyperOsTokens.Warning
                else -> null
            }
            HyperListEntryRow(
                title = "安全与授权",
                valueText = authText,
                valueColor = authColor,
                onClick = onOpenSecurityAuth,
            )
            HorizontalDivider(color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f))
            HyperListEntryRow(
                title = "编辑源文件",
                valueText = "高级",
                onClick = { onOpenSourceEditor(configState.selectedTarget) },
            )
        }

        // 底栏独立短按钮：紧急恢复网络
        Button(
            onClick = onRequestEmergencyClean,
            enabled = !busy,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = HyperOsTokens.Danger.copy(alpha = 0.14f),
                contentColor = HyperOsTokens.Danger,
            ),
            contentPadding = PaddingValues(vertical = 13.dp),
        ) {
            Text(
                text = "紧急恢复网络",
                fontWeight = FontWeight.Bold,
                fontSize = 14.sp,
            )
        }

        Spacer(modifier = Modifier.navigationBarsPadding().height(104.dp))
    }

    // 底部抽屉：看日志
    if (showLogSheet) {
        ModalBottomSheet(onDismissRequest = { showLogSheet = false }) {
            LogTerminalSheetContent(
                state = state,
                onSelectLogTab = onSelectLogTab,
                onRefreshLogs = onRefreshLogs,
            )
        }
    }

    // 底部抽屉：测连通（DNS 探测 + 防回环同步）
    if (showProbeSheet) {
        ModalBottomSheet(onDismissRequest = { showProbeSheet = false }) {
            NetworkProbeSheetContent(
                dnsDomain = state.dnsDomain,
                dnsResult = state.dnsResult,
                busy = busy,
                onDnsDomainChange = onDnsDomainChange,
                onDnsQuery = onDnsQuery,
                onSyncLocalIps = onSyncLocalIps,
            )
        }
    }

    // 底部抽屉：编辑源文件
    if (configState.editorMode != EditorMode.NONE) {
        SourceEditorSheet(
            state = configState,
            onSelectTargetAndOpen = onOpenSourceEditor,
            onImportDraft = onImportConfigDraft,
            onDraftChange = onConfigDraftChange,
            onReasonChange = onConfigReasonChange,
            onDismiss = onCloseConfigEditor,
            onDryRun = onConfigDryRun,
            onCommit = onConfigCommit,
            onDismissAlert = onDismissConfigAlert,
            onNotify = onNotifyConfigMessage,
        )
    }

    if (state.showEmergencyDialog) {
        HyperConfirmDialog(
            title = "紧急恢复网络？",
            message = "仅清除代理防火墙规则并恢复直连上网，不会删除任何订阅或配置。",
            confirmText = "立即恢复",
            isDanger = true,
            onConfirm = onConfirmEmergencyClean,
            onDismiss = onDismissEmergencyDialog,
        )
    }

    state.pendingSwitchTarget?.let { target ->
        val targetLabel = if (target.equals("meow", ignoreCase = true)) {
            "Meow-RS"
        } else {
            formatCoreEngineLabel(target).replaceFirstChar { it.uppercase() }
        }
        HyperConfirmDialog(
            title = "切换至 $targetLabel？",
            message = "先做配置预检，通过后热切换内核；异常将自动回滚，个人配置不受影响。",
            confirmText = "确认切换",
            isDanger = false,
            onConfirm = onConfirmSwitchCore,
            onDismiss = onDismissSwitchCoreDialog,
        )
    }
}

@Composable
private fun QuickToolTile(
    glyph: String,
    label: String,
    enabled: Boolean,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Surface(
        modifier = modifier
            .clip(RoundedCornerShape(16.dp))
            .clickable(enabled = enabled, onClick = onClick),
        shape = RoundedCornerShape(16.dp),
        color = MaterialTheme.colorScheme.surface,
        border = BorderStroke(1.dp, MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f)),
        shadowElevation = 1.dp,
    ) {
        Column(
            modifier = Modifier.padding(vertical = 13.dp, horizontal = 6.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(5.dp),
        ) {
            Text(text = glyph, fontSize = 18.sp)
            Text(
                text = label,
                fontSize = 12.5.sp,
                fontWeight = FontWeight.SemiBold,
                color = if (enabled) {
                    MaterialTheme.colorScheme.onSurface
                } else {
                    MaterialTheme.colorScheme.onSurfaceVariant
                },
            )
        }
    }
}

@Composable
private fun CoreEngineSwitchCard(
    state: DiagnosticsUiState,
    busy: Boolean,
    onRefresh: () -> Unit,
    onSelectEngine: (String) -> Unit,
) {
    val isMeow = state.activeEngine.equals("meow", ignoreCase = true)

    HyperCard(contentPaddingDp = 15) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(
                text = "代理内核",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
            )
            val (badgeText, badgeTone) = when {
                state.isSwitchingCore -> "切换中..." to BadgeTone.BLUE
                isMeow -> "Meow-RS" to BadgeTone.GREEN
                else -> "Mihomo" to BadgeTone.BLUE
            }
            HyperBadge(
                text = badgeText,
                tone = badgeTone,
                onClick = if (!busy && state.coreSwitchSupported) onRefresh else null,
            )
        }

        Spacer(modifier = Modifier.height(10.dp))

        HyperSegmentedControl(
            options = listOf(
                "mihomo" to "Mihomo",
                "meow" to if (state.coreSwitchSupported && state.isMeowAvailable) "Meow-RS" else "Meow-RS (未安装)",
            ),
            selected = state.activeEngine.lowercase(),
            onSelect = onSelectEngine,
            enabled = !busy && state.coreSwitchSupported && state.isMeowAvailable,
        )

        if (state.isSwitchingCore) {
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "切换中...",
                fontSize = 12.sp,
                color = MaterialTheme.colorScheme.primary,
                fontWeight = FontWeight.Medium,
            )
        }

        state.lastCoreRollbackReason?.let { reason ->
            Spacer(modifier = Modifier.height(8.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(10.dp))
                    .background(HyperOsTokens.Warning.copy(alpha = 0.14f))
                    .padding(horizontal = 10.dp, vertical = 7.dp),
            ) {
                Text(
                    text = "已自动回滚：$reason",
                    fontSize = 12.sp,
                    color = HyperOsTokens.Warning,
                )
            }
        }
    }
}

@Composable
private fun LogTerminalSheetContent(
    state: DiagnosticsUiState,
    onSelectLogTab: (LogViewTab) -> Unit,
    onRefreshLogs: () -> Unit,
) {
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
                text = "运行日志",
                style = MaterialTheme.typography.titleMedium,
                fontWeight = FontWeight.Bold,
            )
            HyperBadge(
                text = "刷新",
                tone = BadgeTone.BLUE,
                onClick = onRefreshLogs,
            )
        }

        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            for (tab in LogViewTab.entries) {
                val tabLabel = when (tab) {
                    LogViewTab.MIHOMO -> state.activeEngineLabel
                    else -> tab.label
                }
                HyperBadge(
                    text = tabLabel,
                    tone = if (tab == state.selectedLogTab) BadgeTone.BLUE else BadgeTone.GRAY,
                    onClick = { onSelectLogTab(tab) },
                )
            }
        }

        Box(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 240.dp, max = 380.dp)
                .clip(RoundedCornerShape(16.dp))
                .background(Color(0xFF10141B))
                .padding(12.dp),
        ) {
            val lines = state.displayedLogLines
            if (lines.isEmpty()) {
                Text(
                    text = "暂无日志记录",
                    color = Color(0xFF94A3B8),
                    fontSize = 11.5.sp,
                    fontFamily = FontFamily.Monospace,
                )
            } else {
                val visibleLines = lines.take(150)
                LazyColumn(
                    modifier = Modifier.fillMaxWidth(),
                    verticalArrangement = Arrangement.spacedBy(4.dp),
                ) {
                    itemsIndexed(
                        items = visibleLines,
                        key = { idx, line -> "${idx}_${line.hashCode()}" },
                        contentType = { _, _ -> "log_line" },
                    ) { _, line ->
                        val color = when {
                            line.contains("ERROR", ignoreCase = true) -> Color(0xFFF87171)
                            line.contains("WARN", ignoreCase = true) -> Color(0xFFFBBF24)
                            else -> Color(0xFFD8E1EE)
                        }
                        Text(
                            text = line,
                            color = color,
                            fontSize = 11.sp,
                            lineHeight = 16.sp,
                            fontFamily = FontFamily.Monospace,
                        )
                    }
                }
            }
        }
    }
}

@Composable
private fun NetworkProbeSheetContent(
    dnsDomain: String,
    dnsResult: String?,
    busy: Boolean,
    onDnsDomainChange: (String) -> Unit,
    onDnsQuery: () -> Unit,
    onSyncLocalIps: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 18.dp)
            .padding(bottom = 24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        Text(
            text = "测连通",
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
        )
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            OutlinedTextField(
                value = dnsDomain,
                onValueChange = onDnsDomainChange,
                modifier = Modifier.weight(1f),
                singleLine = true,
                placeholder = { Text("输入域名测 DNS", fontSize = 13.sp) },
                shape = RoundedCornerShape(12.dp),
            )
            Button(
                onClick = onDnsQuery,
                enabled = !busy,
                shape = RoundedCornerShape(12.dp),
            ) {
                Text("查询", fontSize = 13.sp)
            }
        }

        dnsResult?.let { res ->
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(12.dp))
                    .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f))
                    .padding(10.dp),
            ) {
                Text(
                    text = res,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onSurface,
                    maxLines = 6,
                )
            }
        }

        OutlinedButton(
            onClick = onSyncLocalIps,
            enabled = !busy,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(12.dp),
        ) {
            Text("同步本机防回环地址", fontSize = 13.sp)
        }
    }
}
