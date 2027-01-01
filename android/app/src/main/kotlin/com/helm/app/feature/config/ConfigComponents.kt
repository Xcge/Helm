package com.helm.app.feature.config

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.PredictiveBackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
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
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.statusBarsPadding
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
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.helm.app.core.designsystem.BadgeTone
import com.helm.app.core.designsystem.HyperBadge
import com.helm.app.core.designsystem.HyperCard
import com.helm.app.core.designsystem.HyperCollapsibleSection
import com.helm.app.core.designsystem.HyperConfirmDialog
import com.helm.app.core.designsystem.HyperDialog
import com.helm.app.core.designsystem.HyperOsTokens
import com.helm.app.core.designsystem.HyperPillShape
import com.helm.app.core.designsystem.HyperSegmentedControl
import com.helm.app.core.proto.ConfigAuditResult
import com.helm.app.core.proto.ConfigTarget
import com.helm.app.data.IpcWhitelistStatus
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import java.util.Locale
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * 二级页：「安全与授权」
 * 主视图仅展示「Helm · 已绑定（免 Root）」紧凑状态卡，指纹详情与安全审计默认折叠，不平铺长 SHA-256。
 */
@Composable
fun SecurityAuthScreen(
    status: IpcWhitelistStatus?,
    audit: ConfigAuditResult?,
    isBusy: Boolean,
    onBack: () -> Unit,
    onRefreshWhitelist: () -> Unit,
    onEnrollWhitelist: () -> Unit,
    onRunAudit: () -> Unit,
    onNotify: (String) -> Unit,
) {
    val context = LocalContext.current
    var fingerprintExpanded by remember { mutableStateOf(false) }
    var auditExpanded by remember { mutableStateOf(false) }

    PredictiveBackHandler { progress ->
        try {
            progress.collect { }
            onBack()
        } catch (_: CancellationException) {
        }
    }

    LaunchedEffect(Unit) {
        if (status == null) onRefreshWhitelist()
    }

    val (headline, badgeText, badgeTone) = when {
        status == null -> Triple("Helm · 检测中", "待检测", BadgeTone.GRAY)
        status.isFullyPinned -> Triple("Helm · 已绑定（免 Root）", "安全", BadgeTone.GREEN)
        status.packageAllowed && !status.certPinningEnabled -> Triple("Helm · 仅包名放行", "待加固", BadgeTone.AMBER)
        status.packageAllowed && !status.certAllowed -> Triple("Helm · 证书未命中", "需重新绑定", BadgeTone.RED)
        else -> Triple("Helm · 未绑定", "未授权", BadgeTone.RED)
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .statusBarsPadding()
            .navigationBarsPadding(),
    ) {
        // 顶部返回栏
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 16.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Surface(
                shape = HyperPillShape,
                color = MaterialTheme.colorScheme.surface,
                border = BorderStroke(1.dp, MaterialTheme.colorScheme.onSurface.copy(alpha = 0.08f)),
                modifier = Modifier.clickable(onClick = onBack),
            ) {
                Text(
                    text = "‹ 返回",
                    fontSize = 13.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier.padding(horizontal = 12.dp, vertical = 6.dp),
                )
            }
            Text(
                text = "安全与授权",
                fontSize = 16.sp,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onBackground,
            )
            HyperBadge(
                text = if (isBusy) "处理中" else "刷新",
                tone = BadgeTone.GRAY,
                onClick = if (isBusy) null else onRefreshWhitelist,
            )
        }

        Column(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 6.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            // 1. 核心授权状态卡
            HyperCard(contentPaddingDp = 16) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 10.dp)) {
                        Text(
                            text = headline,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Bold,
                            maxLines = 1,
                            overflow = TextOverflow.Ellipsis,
                        )
                        Spacer(modifier = Modifier.height(3.dp))
                        Text(
                            text = if (status?.isFullyPinned == true) {
                                "应用签名双因子鉴权已生效"
                            } else {
                                "点击下方按钮绑定当前应用签名"
                            },
                            fontSize = 12.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    HyperBadge(text = badgeText, tone = badgeTone)
                }

                Spacer(modifier = Modifier.height(12.dp))
                Button(
                    onClick = onEnrollWhitelist,
                    enabled = !isBusy,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Text(
                        text = when {
                            isBusy -> "绑定中..."
                            status?.isFullyPinned == true -> "重新核验绑定"
                            else -> "一键绑定免 Root"
                        },
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }

            // 2. 折叠：证书指纹详情（不平铺长 SHA-256）
            HyperCollapsibleSection(
                title = "证书指纹",
                expanded = fingerprintExpanded,
                onToggle = { fingerprintExpanded = !fingerprintExpanded },
            ) {
                HorizontalDivider(color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f))
                Spacer(modifier = Modifier.height(10.dp))
                val fp = status?.appCertSha256Colon ?: status?.signingError ?: "尚未读取"
                Text(
                    text = fp,
                    fontSize = 11.sp,
                    lineHeight = 16.sp,
                    fontFamily = FontFamily.Monospace,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(modifier = Modifier.height(10.dp))
                OutlinedButton(
                    onClick = {
                        val raw = status?.appCertSha256Colon
                        if (raw.isNullOrBlank()) {
                            onNotify("尚未读取到指纹，请先刷新")
                        } else {
                            val cm = context.getSystemService(ClipboardManager::class.java)
                            cm?.setPrimaryClip(ClipData.newPlainText("Helm APK SHA-256", raw))
                            onNotify("已复制证书指纹")
                        }
                    },
                    enabled = !status?.appCertSha256Colon.isNullOrBlank(),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Text("复制指纹", fontSize = 12.sp)
                }
            }

            // 3. 折叠：安全审计报告
            val auditFindings = audit?.let { formatAuditFindings(it) }.orEmpty()
            val auditHasWarnings = audit != null && (!audit.ok || auditFindings.isNotEmpty())
            HyperCollapsibleSection(
                title = "安全审计报告",
                expanded = auditExpanded,
                onToggle = {
                    auditExpanded = !auditExpanded
                    if (auditExpanded && audit == null) onRunAudit()
                },
                trailingText = audit?.let { if (auditHasWarnings) "有提醒" else "通过" },
            ) {
                HorizontalDivider(color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f))
                Spacer(modifier = Modifier.height(10.dp))
                if (audit == null) {
                    Text(
                        text = "点击下方按钮核验端口一致性与控制面收敛基线。",
                        fontSize = 12.5.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else if (!auditHasWarnings) {
                    Text(
                        text = "• 控制面收敛：仅本地私有通道监听\n• 端口一致性：核验通过\n• 防火墙基线：无暴露风险",
                        fontSize = 12.5.sp,
                        lineHeight = 20.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    val issues = auditFindings.ifEmpty { listOf("发现潜在配置项风险") }
                    Text(
                        text = issues.joinToString("\n") { "• $it" },
                        fontSize = 12.5.sp,
                        lineHeight = 20.sp,
                        color = HyperOsTokens.Warning,
                    )
                }
                Spacer(modifier = Modifier.height(10.dp))
                OutlinedButton(
                    onClick = onRunAudit,
                    enabled = !isBusy,
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Text("重新审计", fontSize = 12.sp)
                }
            }

            Spacer(modifier = Modifier.height(24.dp))
        }
    }
}

/**
 * 高级入口底部抽屉：「编辑源文件」
 * 收起 `config.yaml` / `helmd.toml` / `hosts` / `block.list` 纯文本事务编辑器与本地导入。
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SourceEditorSheet(
    state: ConfigUiState,
    onSelectTargetAndOpen: (ConfigTarget) -> Unit,
    onImportDraft: (ConfigTarget, String, String) -> Unit,
    onDraftChange: (String) -> Unit,
    onReasonChange: (String) -> Unit,
    onDismiss: () -> Unit,
    onDryRun: () -> Unit,
    onCommit: () -> Unit,
    @Suppress("UNUSED_PARAMETER")
    onDismissAlert: () -> Unit = {},
    onNotify: (String) -> Unit,
) {
    val context = LocalContext.current
    val ioScope = rememberCoroutineScope()
    val importLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            ioScope.launch {
                val res = withContext(Dispatchers.IO) { readImportedConfigFile(context, uri) }
                when (res) {
                    is ImportReadResult.Success -> onImportDraft(state.selectedTarget, res.fileName, res.content)
                    is ImportReadResult.Failure -> onNotify(res.message)
                }
            }
        }
    }

    ModalBottomSheet(onDismissRequest = onDismiss) {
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
                    text = "编辑源文件",
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                )
                HyperBadge(
                    text = "导入文件",
                    tone = BadgeTone.GRAY,
                    onClick = if (state.isBusy) null else ({ importLauncher.launch(arrayOf("*/*")) }),
                )
            }

            HyperSegmentedControl(
                options = listOf(
                    ConfigTarget.CLASH to "config",
                    ConfigTarget.HELMD to "helmd",
                    ConfigTarget.HOSTS to "hosts",
                    ConfigTarget.BLOCK_LIST to "block",
                ),
                selected = state.selectedTarget,
                onSelect = onSelectTargetAndOpen,
                enabled = !state.isBusy,
            )

            OutlinedTextField(
                value = state.draftReason,
                onValueChange = onReasonChange,
                modifier = Modifier.fillMaxWidth(),
                placeholder = { Text("变更备注（选填）", fontSize = 13.sp) },
                singleLine = true,
                shape = RoundedCornerShape(12.dp),
            )

            OutlinedTextField(
                value = state.draftContent,
                onValueChange = onDraftChange,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(290.dp),
                textStyle = TextStyle(
                    fontFamily = FontFamily.Monospace,
                    fontSize = 12.sp,
                    lineHeight = 18.sp,
                ),
                shape = RoundedCornerShape(14.dp),
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                OutlinedButton(
                    onClick = onDryRun,
                    enabled = !state.isBusy,
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Text("仅预检")
                }
                Button(
                    onClick = onCommit,
                    enabled = !state.isBusy,
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(12.dp),
                ) {
                    Text(if (state.isBusy) "保存中..." else "保存生效")
                }
            }
        }
    }
}

/**
 * 全局配置校验 / 授权白名单失败弹窗（在顶层渲染，避免二级页失败静默吞错或残留至编辑页形成幽灵弹窗）。
 */
@Composable
fun ConfigValidationAlertDialog(
    alert: ConfigValidationAlert?,
    hasDraft: Boolean,
    onDismiss: () -> Unit,
) {
    alert ?: return
    HyperDialog(
        title = alert.title,
        titleColor = HyperOsTokens.Danger,
        onDismiss = onDismiss,
    ) {
        Text(
            text = validationAlertSubtitle(hasDraft),
            fontSize = 13.sp,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            textAlign = TextAlign.Center,
        )
        Spacer(modifier = Modifier.height(12.dp))
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(14.dp))
                .background(HyperOsTokens.Danger.copy(alpha = 0.12f))
                .padding(12.dp),
        ) {
            Text(
                text = alert.detail,
                fontFamily = FontFamily.Monospace,
                fontSize = 11.5.sp,
                color = HyperOsTokens.Danger,
            )
        }
        Spacer(modifier = Modifier.height(20.dp))
        Box(
            modifier = Modifier
                .fillMaxWidth()
                .height(48.dp)
                .clip(CircleShape)
                .background(MaterialTheme.colorScheme.primary)
                .clickable(onClick = onDismiss),
            contentAlignment = Alignment.Center,
        ) {
            Text(
                text = "知道了",
                fontSize = 15.sp,
                fontWeight = FontWeight.Bold,
                color = Color.White,
            )
        }
    }
}

/** 回滚二次确认弹窗（复用于订阅与设置快照回滚）。 */
@Composable
fun ConfigRollbackConfirmDialog(
    state: ConfigUiState,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
) {
    state.pendingRollbackSnapshot?.let { snap ->
        HyperConfirmDialog(
            title = "回滚历史快照？",
            message = "将把 ${configTargetShortLabel(snap.target)} 恢复至「${snap.reason ?: "自动快照"}」（${formatSnapshotTime(snap.createdTsMs)}）。",
            confirmText = "确认回滚",
            onConfirm = onConfirm,
            onDismiss = onDismiss,
        )
    }
}

internal fun validationAlertSubtitle(hasDraft: Boolean): String = if (hasDraft) {
    "原配置未受损，已保留当前草稿供修改"
} else {
    "原配置未受损，请检查原因后重试"
}

internal fun configTargetShortLabel(target: ConfigTarget): String = when (target) {
    ConfigTarget.HELMD -> "helmd.toml"
    ConfigTarget.CLASH -> "config.yaml"
    ConfigTarget.BLOCK_LIST -> "block.list"
    ConfigTarget.HOSTS -> "hosts"
}

private val SNAPSHOT_TIME_FORMATTER: DateTimeFormatter =
    DateTimeFormatter.ofPattern("MM-dd HH:mm", Locale.getDefault())

internal fun formatSnapshotTime(tsMs: Long): String {
    if (tsMs <= 0L) return "--"
    return SNAPSHOT_TIME_FORMATTER.format(Instant.ofEpochMilli(tsMs).atZone(ZoneId.systemDefault()))
}

private const val MAX_IMPORT_CONFIG_BYTES = 2 * 1024 * 1024

internal sealed interface ImportReadResult {
    data class Success(val fileName: String, val content: String) : ImportReadResult
    data class Failure(val message: String) : ImportReadResult
}

internal fun readImportedConfigFile(context: Context, uri: Uri): ImportReadResult {
    return runCatching {
        val resolver = context.contentResolver
        var displayName = "imported_config"
        resolver.query(uri, arrayOf(OpenableColumns.DISPLAY_NAME), null, null, null)?.use { cursor ->
            if (cursor.moveToFirst()) {
                val idx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                if (idx >= 0) {
                    cursor.getString(idx)?.takeIf { it.isNotBlank() }?.let { displayName = it }
                }
            }
        }
        val stream = resolver.openInputStream(uri)
            ?: return ImportReadResult.Failure("无法打开所选文件")
        stream.use { input ->
            val out = ByteArrayOutputStream()
            val buf = ByteArray(8192)
            var total = 0
            while (true) {
                val n = input.read(buf)
                if (n <= 0) break
                total += n
                if (total > MAX_IMPORT_CONFIG_BYTES) {
                    return ImportReadResult.Failure("文件超过 2 MB 上限")
                }
                out.write(buf, 0, n)
            }
            val bytes = out.toByteArray()
            val probeLen = bytes.size.coerceAtMost(8192)
            for (i in 0 until probeLen) {
                if (bytes[i].toInt() == 0) {
                    return ImportReadResult.Failure("检测到二进制文件，请选择文本配置文件")
                }
            }
            val text = String(bytes, StandardCharsets.UTF_8)
            ImportReadResult.Success(displayName, text)
        }
    }.getOrElse { err ->
        ImportReadResult.Failure("读取文件失败：${err.message ?: "未知错误"}")
    }
}

internal fun formatAuditFindings(audit: ConfigAuditResult): List<String> =
    audit.portMismatches + audit.clashFindings + audit.helmdWarnings.map { it.message }

internal fun writeExportedConfigFile(context: Context, uri: Uri, content: String): Result<Unit> {
    return runCatching {
        val stream = context.contentResolver.openOutputStream(uri)
            ?: error("无法写入目标文件")
        stream.use { out ->
            out.write(content.toByteArray(StandardCharsets.UTF_8))
            out.flush()
        }
    }
}
