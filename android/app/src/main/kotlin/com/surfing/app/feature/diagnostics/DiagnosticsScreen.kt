package com.surfing.app.feature.diagnostics

import androidx.compose.foundation.background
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
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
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
import com.surfing.app.core.designsystem.HyperOsTokens
import com.surfing.app.core.designsystem.HyperSectionHeader
import com.surfing.app.core.designsystem.OfflineFallbackBanner
import com.surfing.app.core.proto.ConfigSnapshotInfo
import com.surfing.app.core.proto.ConfigTarget
import com.surfing.app.feature.config.ConfigManagementSection
import com.surfing.app.feature.config.ConfigUiState
import com.surfing.app.feature.config.IpcWhitelistCard

@Composable
fun DiagnosticsScreen(
    state: DiagnosticsUiState,
    configState: ConfigUiState,
    onFirewallCheck: () -> Unit,
    onFirewallRepair: () -> Unit,
    onConfigAudit: () -> Unit,
    onSelectLogTab: (LogViewTab) -> Unit,
    onRefreshLogs: () -> Unit,
    onSyncLocalIps: () -> Unit,
    onFlushFakeIp: () -> Unit,
    onDnsDomainChange: (String) -> Unit,
    onDnsQuery: () -> Unit,
    onRequestEmergencyClean: () -> Unit,
    onDismissEmergencyDialog: () -> Unit,
    onConfirmEmergencyClean: () -> Unit,
    onSelectConfigTarget: (ConfigTarget) -> Unit,
    onOpenConfigEditor: (ConfigTarget) -> Unit,
    onImportConfigDraft: (ConfigTarget, String, String) -> Unit,
    onOpenSubBlockEditor: () -> Unit,
    onConfigDraftChange: (String) -> Unit,
    onConfigReasonChange: (String) -> Unit,
    onCloseConfigEditor: () -> Unit,
    onConfigDryRun: () -> Unit,
    onConfigCommit: () -> Unit,
    onRequestRollback: (ConfigSnapshotInfo) -> Unit,
    onDismissRollback: () -> Unit,
    onConfirmRollback: () -> Unit,
    onDismissConfigAlert: () -> Unit,
    onRefreshIpcWhitelist: () -> Unit,
    onEnrollIpcWhitelist: () -> Unit,
    onNotifyConfigMessage: (String) -> Unit,
) {
    val busy = state.busyAction != null

    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 18.dp, vertical = 6.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp),
    ) {
        if (state.isOfflineFallback) {
            OfflineFallbackBanner()
        }

        // 1. 防火墙与配置安全健康卡
        HyperCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
                    Text(
                        text = "防火墙规则巡检与自愈",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                    )
                    val desc = state.fwCheck?.let { c ->
                        if (c.ok) {
                            "巡检通过（耗时 ${c.elapsedMs}ms · Gate ${c.gate.name}）"
                        } else {
                            "缺失 ${c.issues.size} 项：${c.issues.take(2).joinToString(", ")}"
                        }
                    } ?: "10ms 级内存扫描 iptables / ip6tables / table 2024"
                    Text(
                        text = desc,
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    OutlinedButton(
                        onClick = onFirewallCheck,
                        enabled = !busy,
                        shape = RoundedCornerShape(12.dp),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                    ) {
                        Text("巡检", fontSize = 12.sp)
                    }
                    Button(
                        onClick = onFirewallRepair,
                        enabled = !busy,
                        shape = RoundedCornerShape(12.dp),
                        contentPadding = PaddingValues(horizontal = 10.dp, vertical = 6.dp),
                    ) {
                        Text("修复", fontSize = 12.sp)
                    }
                }
            }

            HorizontalDivider(
                modifier = Modifier.padding(vertical = 10.dp),
                color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f),
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
                    Text(
                        text = "配置安全基线与端口审计",
                        style = MaterialTheme.typography.titleSmall,
                        fontWeight = FontWeight.SemiBold,
                    )
                    val auditText = state.audit?.let { a ->
                        if (a.ok) {
                            "审计通过 · 端口一致且无暴露风险"
                        } else {
                            (a.portMismatches + a.clashFindings).take(2).joinToString("；")
                        }
                    } ?: "核对 tproxy/redir/dns 端口及控制面收敛基线"
                    Text(
                        text = auditText,
                        style = MaterialTheme.typography.bodySmall,
                        color = if (state.audit?.ok == false) {
                            HyperOsTokens.Warning
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        },
                    )
                }
                OutlinedButton(
                    onClick = onConfigAudit,
                    enabled = !busy,
                    shape = RoundedCornerShape(12.dp),
                    contentPadding = PaddingValues(horizontal = 12.dp, vertical = 6.dp),
                ) {
                    Text("审计", fontSize = 12.sp)
                }
            }
        }

        // 2. IPC 安全白名单（免 Root UDS 鉴权闭环）
        IpcWhitelistCard(
            status = configState.ipcWhitelist,
            isBusy = configState.isWhitelistBusy || configState.isBusy,
            onRefresh = onRefreshIpcWhitelist,
            onEnroll = onEnrollIpcWhitelist,
            onNotify = onNotifyConfigMessage,
        )

        // 3. 配置事务编辑、订阅区块与最近 5 份历史快照
        ConfigManagementSection(
            state = configState,
            onSelectTarget = onSelectConfigTarget,
            onOpenFullEditor = onOpenConfigEditor,
            onImportDraft = onImportConfigDraft,
            onOpenSubBlockEditor = onOpenSubBlockEditor,
            onDraftChange = onConfigDraftChange,
            onReasonChange = onConfigReasonChange,
            onCloseEditor = onCloseConfigEditor,
            onDryRun = onConfigDryRun,
            onCommit = onConfigCommit,
            onRequestRollback = onRequestRollback,
            onDismissRollback = onDismissRollback,
            onConfirmRollback = onConfirmRollback,
            onDismissAlert = onDismissConfigAlert,
            onNotify = onNotifyConfigMessage,
        )

        // 3. 快捷网络排障工具
        HyperSectionHeader(title = "网络排障工具")
        HyperCard {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedButton(
                    onClick = onSyncLocalIps,
                    enabled = !busy,
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Text("同步防回环 IP", fontSize = 12.sp, maxLines = 1)
                }
                OutlinedButton(
                    onClick = onFlushFakeIp,
                    enabled = !busy,
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Text("清 Fake-IP 缓存", fontSize = 12.sp, maxLines = 1)
                }
            }

            Spacer(modifier = Modifier.height(10.dp))
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedTextField(
                    value = state.dnsDomain,
                    onValueChange = onDnsDomainChange,
                    modifier = Modifier.weight(1f),
                    singleLine = true,
                    placeholder = { Text("输入域名测 DNS") },
                    shape = RoundedCornerShape(12.dp),
                )
                Button(
                    onClick = onDnsQuery,
                    enabled = !busy,
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Text("查 DNS", fontSize = 12.sp)
                }
            }
            state.dnsResult?.let { res ->
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = res,
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 4,
                )
            }
        }

        // 3. 分频道运行与错误日志终端
        HyperSectionHeader(
            title = "运行日志",
            actionLabel = "刷新",
            onActionClick = onRefreshLogs,
        )
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .horizontalScroll(rememberScrollState()),
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            for (tab in LogViewTab.entries) {
                HyperBadge(
                    text = tab.label,
                    tone = if (tab == state.selectedLogTab) BadgeTone.BLUE else BadgeTone.GRAY,
                    onClick = { onSelectLogTab(tab) },
                )
            }
        }

        Box(
            modifier = Modifier
                .fillMaxWidth()
                .heightIn(min = 160.dp, max = 230.dp)
                .clip(RoundedCornerShape(16.dp))
                .background(Color(0xFF10141B))
                .padding(12.dp),
        ) {
            val lines = state.displayedLogLines
            if (lines.isEmpty()) {
                Text(
                    text = "暂无日志记录（可切换「surfd / mihomo / 报错日志」读取磁盘历史日志）",
                    color = Color(0xFF94A3B8),
                    fontSize = 11.sp,
                    fontFamily = FontFamily.Monospace,
                )
            } else {
                val visibleLines = lines.take(120)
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

        // 4. 紧急逃生清理按钮
        Button(
            onClick = onRequestEmergencyClean,
            enabled = !busy,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(14.dp),
            colors = ButtonDefaults.buttonColors(
                containerColor = HyperOsTokens.Danger.copy(alpha = 0.14f),
                contentColor = HyperOsTokens.Danger,
            ),
            contentPadding = PaddingValues(vertical = 13.dp),
        ) {
            Text(
                text = "🚨 紧急逃生清理（清除全部规则并恢复网络）",
                fontWeight = FontWeight.Bold,
                fontSize = 13.sp,
            )
        }

        Spacer(modifier = Modifier.height(12.dp))
    }

    if (state.showEmergencyDialog) {
        HyperConfirmDialog(
            title = "确认执行紧急逃生清理？",
            message = "将立即卸载全部 Surfing 防火墙链与策略路由、恢复 tether_offload=1 与 IPv6 RA，手机立即恢复全直连上网。",
            confirmText = "立即清理",
            isDanger = true,
            onConfirm = onConfirmEmergencyClean,
            onDismiss = onDismissEmergencyDialog,
        )
    }
}
