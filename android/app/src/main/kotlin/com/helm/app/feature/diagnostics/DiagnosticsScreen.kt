package com.helm.app.feature.diagnostics

import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.heightIn
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.itemsIndexed
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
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
import com.helm.app.BuildConfig
import com.helm.app.core.designsystem.BadgeTone
import com.helm.app.core.designsystem.ConfirmTone
import com.helm.app.core.designsystem.HyperBadge
import com.helm.app.core.designsystem.HyperCard
import com.helm.app.core.designsystem.HyperConfirmDialog
import com.helm.app.core.designsystem.HyperListEntryRow
import com.helm.app.core.designsystem.HyperOsTokens
import com.helm.app.core.designsystem.HyperPillShape
import com.helm.app.core.designsystem.HyperSegmentedControl
import com.helm.app.core.designsystem.LocalHelmDarkTheme
import com.helm.app.core.designsystem.OfflineFallbackBanner
import com.helm.app.core.proto.ConfigTarget
import com.helm.app.core.proto.CoreState
import com.helm.app.core.proto.FirewallCheckResult
import com.helm.app.core.proto.FirewallPhase
import com.helm.app.core.proto.StatusSnapshot
import com.helm.app.core.proto.formatCoreEngineLabel
import com.helm.app.core.proto.formatUptime
import com.helm.app.data.StatusRepository
import com.helm.app.feature.config.ConfigUiState
import com.helm.app.feature.config.EditorMode
import com.helm.app.feature.config.SourceEditorSheet
import java.util.Locale

/**
 * 诊断页（方案 A）：
 * 主面保留「状态卡（一键修复）+ 代理内核卡 + 三宫格快捷工具 + 运行概况 2×2 数据卡 + 3 入口设置卡 + 底部双行极简致谢页脚」。
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun DiagnosticsScreen(
    state: DiagnosticsUiState,
    configState: ConfigUiState,
    runtimeStatus: StatusSnapshot? = state.runtimeStatus,
    ruleProviderCount: Int? = null,
    onFirewallRepair: () -> Unit,
    onSelectLogTab: (LogViewTab) -> Unit,
    onRefreshLogs: () -> Unit,
    onSyncLocalIps: () -> Unit,
    onFlushFakeIp: () -> Unit,
    onDnsDomainChange: (String) -> Unit,
    onDnsQuery: () -> Unit,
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
    onEnsureFirewallChecked: () -> Unit = {},
    onRequestSwitchCore: (String) -> Unit = {},
    onDismissSwitchCoreDialog: () -> Unit = {},
    onConfirmSwitchCore: () -> Unit = {},
) {
    val busy = state.busyAction != null || state.isSwitchingCore
    val context = LocalContext.current
    val isDark = LocalHelmDarkTheme.current
    var showLogSheet by remember { mutableStateOf(false) }
    var showProbeSheet by remember { mutableStateOf(false) }

    LaunchedEffect(state.isOfflineFallback) {
        if (!state.isOfflineFallback) {
            onEnsureFirewallChecked()
        }
    }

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

        // 主面块 1：状态卡（综合离线态、防火墙阶段、核心状态与巡检结果真实展示）
        HyperCard(contentPaddingDp = 16) {
            val statusSummary = resolveDiagnosticsStatusSummary(
                isOfflineFallback = state.isOfflineFallback,
                runtimeStatus = runtimeStatus,
                fwCheck = state.fwCheck,
            )
            val statusColor = when (statusSummary.tone) {
                DiagnosticsStatusTone.SUCCESS -> HyperOsTokens.Success
                DiagnosticsStatusTone.WARNING -> HyperOsTokens.Warning
                DiagnosticsStatusTone.NEUTRAL -> MaterialTheme.colorScheme.onSurfaceVariant
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                    Text(
                        text = statusSummary.title,
                        fontSize = 19.sp,
                        fontWeight = FontWeight.Bold,
                        color = statusColor,
                    )
                    Spacer(modifier = Modifier.height(2.dp))
                    Text(
                        text = statusSummary.subtitle,
                        fontSize = 12.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Surface(
                    modifier = Modifier
                        .clip(HyperPillShape)
                        .clickable(enabled = !busy, onClick = onFirewallRepair),
                    shape = HyperPillShape,
                    color = if (busy) {
                        MaterialTheme.colorScheme.primary.copy(alpha = 0.55f)
                    } else {
                        MaterialTheme.colorScheme.primary
                    },
                ) {
                    Text(
                        text = if (busy) "处理中" else "一键修复",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = Color.White,
                        modifier = Modifier.padding(horizontal = 12.dp, vertical = 5.5.dp),
                        maxLines = 1,
                    )
                }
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

        // 主面块 4：运行概况紧凑 2×2 数据卡（方案 A）
        RuntimeOverviewCard(
            state = state,
            runtimeStatus = runtimeStatus,
            ruleProviderCount = ruleProviderCount,
            isDark = isDark,
        )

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

        // 底部双行极简页脚（方案 2：直显项目主页与双核开源致谢）
        DiagnosticsFooterCredits(
            versionName = BuildConfig.VERSION_NAME,
            onOpenUrl = { url -> openExternalUrl(context, url, onNotifyConfigMessage) },
        )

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

    state.pendingSwitchTarget?.let { target ->
        val targetLabel = if (target.equals("meow", ignoreCase = true)) {
            "Meow-RS"
        } else {
            formatCoreEngineLabel(target).replaceFirstChar { it.uppercase() }
        }
        HyperConfirmDialog(
            title = "切换至 $targetLabel？",
            message = "先做预检再热切换内核，异常将自动回滚且不影响配置。",
            confirmText = "确认切换",
            confirmTone = ConfirmTone.PRIMARY,
            onConfirm = onConfirmSwitchCore,
            onDismiss = onDismissSwitchCoreDialog,
        )
    }
}

@Composable
private fun RuntimeOverviewCard(
    state: DiagnosticsUiState,
    runtimeStatus: StatusSnapshot?,
    ruleProviderCount: Int?,
    isDark: Boolean,
) {
    val isCoreRunning = runtimeStatus?.coreState == CoreState.RUNNING
    val statusDotColor = if (isCoreRunning) HyperOsTokens.Success else MaterialTheme.colorScheme.onSurfaceVariant
    val statusText = when {
        runtimeStatus == null -> "状态未加载"
        isCoreRunning -> "${StatusRepository.resolveMethodOption(runtimeStatus).label} 运行中"
        else -> "核心未运行"
    }

    val memText = formatMemoryKb(runtimeStatus?.coreRssKb)
    val verText = runtimeStatus
        ?.takeIf { it.coreEngine.equals(state.activeEngine, ignoreCase = true) }
        ?.coreVersion
        ?.takeIf { it.isNotBlank() }
        ?: state.activeEngineInfo?.version?.takeIf { it.isNotBlank() }
        ?: runtimeStatus?.coreVersion?.takeIf { it.isNotBlank() }
        ?: "--"
    val uptimeText = runtimeStatus
        ?.takeIf { it.coreState == CoreState.RUNNING || it.uptimeSecs > 0L }
        ?.let { formatUptime(it.uptimeSecs) }
        ?: "--"
    val rulesText = ruleProviderCount?.let { "$it 项" } ?: "--"

    val cellBg = if (isDark) {
        MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.60f)
    } else {
        MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.72f)
    }

    HyperCard(contentPaddingDp = 14) {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(
                text = "运行概况",
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
            )
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(5.dp),
            ) {
                Box(
                    modifier = Modifier
                        .size(6.dp)
                        .clip(CircleShape)
                        .background(statusDotColor),
                )
                Text(
                    text = statusText,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = statusDotColor,
                )
            }
        }

        Spacer(modifier = Modifier.height(10.dp))

        Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                RuntimeMetricCell(
                    label = "运行内存",
                    value = memText,
                    containerColor = cellBg,
                    modifier = Modifier.weight(1f),
                )
                RuntimeMetricCell(
                    label = "核心版本",
                    value = verText,
                    containerColor = cellBg,
                    modifier = Modifier.weight(1f),
                )
            }
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                RuntimeMetricCell(
                    label = "运行时长",
                    value = uptimeText,
                    containerColor = cellBg,
                    modifier = Modifier.weight(1f),
                )
                RuntimeMetricCell(
                    label = "规则集",
                    value = rulesText,
                    containerColor = cellBg,
                    modifier = Modifier.weight(1f),
                )
            }
        }
    }
}

@Composable
private fun RuntimeMetricCell(
    label: String,
    value: String,
    containerColor: Color,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier
            .clip(RoundedCornerShape(12.dp))
            .background(containerColor)
            .padding(horizontal = 11.dp, vertical = 9.dp),
        verticalArrangement = Arrangement.spacedBy(2.dp),
    ) {
        Text(
            text = label,
            fontSize = 10.5.sp,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            maxLines = 1,
        )
        Text(
            text = value,
            fontSize = 13.5.sp,
            fontWeight = FontWeight.Bold,
            color = MaterialTheme.colorScheme.onSurface,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
        )
    }
}

private fun formatMemoryKb(rssKb: Long?): String {
    val kb = rssKb?.takeIf { it > 0L } ?: return "--"
    return if (kb >= 1024L) {
        String.format(Locale.US, "%.1f MB", kb / 1024.0)
    } else {
        "${kb} KB"
    }
}

private const val HELM_REPO_URL = "https://github.com/Xcge/Helm"
private const val MIHOMO_REPO_URL = "https://github.com/MetaCubeX/mihomo"
private const val MEOW_RS_REPO_URL = "https://github.com/meow-rs/meow-rs"

private fun openExternalUrl(
    context: Context,
    url: String,
    onError: (String) -> Unit,
) {
    try {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url)).apply {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
        context.startActivity(intent)
    } catch (_: Throwable) {
        onError("未找到可用的浏览器应用")
    }
}

@Composable
private fun DiagnosticsFooterCredits(
    versionName: String,
    onOpenUrl: (String) -> Unit,
) {
    val line1Color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.78f)
    val line2Color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.56f)
    val sepColor = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.40f)

    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(top = 6.dp, bottom = 2.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(3.dp),
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Text(
                text = "Helm v$versionName",
                fontSize = 11.5.sp,
                color = line1Color,
            )
            Text(
                text = "·",
                fontSize = 11.5.sp,
                color = sepColor,
            )
            Text(
                text = "GitHub ↗",
                fontSize = 11.5.sp,
                color = line1Color,
                modifier = Modifier
                    .clip(RoundedCornerShape(6.dp))
                    .clickable { onOpenUrl(HELM_REPO_URL) }
                    .padding(horizontal = 3.dp, vertical = 2.dp),
            )
        }

        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(3.dp),
        ) {
            Text(
                text = "核心致谢：",
                fontSize = 10.5.sp,
                color = line2Color,
            )
            Text(
                text = "Mihomo",
                fontSize = 10.5.sp,
                color = line2Color,
                modifier = Modifier
                    .clip(RoundedCornerShape(6.dp))
                    .clickable { onOpenUrl(MIHOMO_REPO_URL) }
                    .padding(horizontal = 3.dp, vertical = 2.dp),
            )
            Text(
                text = "·",
                fontSize = 10.5.sp,
                color = sepColor,
            )
            Text(
                text = "Meow-RS",
                fontSize = 10.5.sp,
                color = line2Color,
                modifier = Modifier
                    .clip(RoundedCornerShape(6.dp))
                    .clickable { onOpenUrl(MEOW_RS_REPO_URL) }
                    .padding(horizontal = 3.dp, vertical = 2.dp),
            )
        }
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
                val bannerText = if (reason.contains("已自动回滚")) reason else "已自动回滚：$reason"
                Text(
                    text = bannerText,
                    fontSize = 12.sp,
                    color = HyperOsTokens.Warning,
                )
            }
        }

        state.lastCoreSwitchError?.let { errorMsg ->
            Spacer(modifier = Modifier.height(8.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(10.dp))
                    .background(HyperOsTokens.Danger.copy(alpha = 0.12f))
                    .padding(horizontal = 10.dp, vertical = 7.dp),
            ) {
                val bannerText = if (errorMsg.startsWith("切换失败")) errorMsg else "切换失败：$errorMsg"
                Text(
                    text = bannerText,
                    fontSize = 12.sp,
                    color = HyperOsTokens.Danger,
                )
            }
        }
    }
}

internal enum class DiagnosticsStatusTone {
    SUCCESS,
    WARNING,
    NEUTRAL,
}

internal data class DiagnosticsStatusSummary(
    val title: String,
    val subtitle: String,
    val tone: DiagnosticsStatusTone,
)

internal fun resolveDiagnosticsStatusSummary(
    isOfflineFallback: Boolean,
    runtimeStatus: StatusSnapshot?,
    fwCheck: FirewallCheckResult?,
): DiagnosticsStatusSummary {
    if (isOfflineFallback) {
        return DiagnosticsStatusSummary(
            title = "离线兜底",
            subtitle = "仅离线查看，无法实时巡检",
            tone = DiagnosticsStatusTone.WARNING,
        )
    }
    if (runtimeStatus == null && fwCheck == null) {
        return DiagnosticsStatusSummary(
            title = "待检查",
            subtitle = "防火墙与路由",
            tone = DiagnosticsStatusTone.NEUTRAL,
        )
    }
    if (fwCheck != null && !fwCheck.ok) {
        return DiagnosticsStatusSummary(
            title = "异常 ${fwCheck.issues.size} 项",
            subtitle = "防火墙与路由规则存在缺失",
            tone = DiagnosticsStatusTone.WARNING,
        )
    }
    if (runtimeStatus?.firewallPhase == FirewallPhase.FAILED) {
        return DiagnosticsStatusSummary(
            title = "防火墙异常",
            subtitle = "规则加载异常，建议执行一键修复",
            tone = DiagnosticsStatusTone.WARNING,
        )
    }
    if (runtimeStatus?.firewallPhase == FirewallPhase.BUILDING ||
        runtimeStatus?.firewallPhase == FirewallPhase.STOPPING
    ) {
        return DiagnosticsStatusSummary(
            title = "处理中",
            subtitle = "防火墙规则切换中",
            tone = DiagnosticsStatusTone.NEUTRAL,
        )
    }
    if (runtimeStatus != null &&
        runtimeStatus.coreState == CoreState.STOPPED &&
        runtimeStatus.firewallPhase == FirewallPhase.STOPPED
    ) {
        return DiagnosticsStatusSummary(
            title = "已停止",
            subtitle = "代理与防火墙规则均未启用",
            tone = DiagnosticsStatusTone.NEUTRAL,
        )
    }
    if (runtimeStatus != null && runtimeStatus.coreState != CoreState.RUNNING) {
        return DiagnosticsStatusSummary(
            title = "核心未运行",
            subtitle = "代理核心未就绪，请检查状态",
            tone = DiagnosticsStatusTone.WARNING,
        )
    }
    if (fwCheck?.ok == true) {
        return DiagnosticsStatusSummary(
            title = "运行正常",
            subtitle = "防火墙与路由巡检通过（${fwCheck.elapsedMs}ms）",
            tone = DiagnosticsStatusTone.SUCCESS,
        )
    }
    return DiagnosticsStatusSummary(
        title = "运行正常",
        subtitle = "防火墙与路由",
        tone = DiagnosticsStatusTone.SUCCESS,
    )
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
