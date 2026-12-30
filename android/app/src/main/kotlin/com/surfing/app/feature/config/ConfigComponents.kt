package com.surfing.app.feature.config

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import android.provider.OpenableColumns
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.ModalBottomSheet
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.time.Instant
import java.time.ZoneId
import java.time.format.DateTimeFormatter
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.surfing.app.core.designsystem.BadgeTone
import com.surfing.app.core.designsystem.HyperBadge
import com.surfing.app.core.designsystem.HyperCard
import com.surfing.app.core.designsystem.HyperCardShape
import com.surfing.app.core.designsystem.HyperConfirmDialog
import com.surfing.app.core.designsystem.HyperOsTokens
import com.surfing.app.core.designsystem.HyperSectionHeader
import com.surfing.app.core.designsystem.HyperSegmentedControl
import com.surfing.app.core.proto.ConfigSnapshotInfo
import com.surfing.app.core.proto.ConfigTarget
import com.surfing.app.data.CertFingerprintUtils
import com.surfing.app.data.IpcWhitelistStatus
import java.io.ByteArrayOutputStream
import java.nio.charset.StandardCharsets
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/** 嵌入「诊断与配置」Tab 的配置管理、订阅区块与 5 份历史快照卡片。 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ConfigManagementSection(
    state: ConfigUiState,
    onSelectTarget: (ConfigTarget) -> Unit,
    onOpenFullEditor: (ConfigTarget) -> Unit,
    onImportDraft: (ConfigTarget, String, String) -> Unit,
    onOpenSubBlockEditor: () -> Unit,
    onDraftChange: (String) -> Unit,
    onReasonChange: (String) -> Unit,
    onCloseEditor: () -> Unit,
    onDryRun: () -> Unit,
    onCommit: () -> Unit,
    onRequestRollback: (ConfigSnapshotInfo) -> Unit,
    onDismissRollback: () -> Unit,
    onConfirmRollback: () -> Unit,
    onDismissAlert: () -> Unit,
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

    LaunchedEffect(Unit) {
        onSelectTarget(state.selectedTarget)
    }

    HyperSectionHeader(title = "配置事务编辑与历史快照")
    HyperCard {
        HyperSegmentedControl(
            options = listOf(
                ConfigTarget.CLASH to "Clash",
                ConfigTarget.SURFD to "surfd",
                ConfigTarget.BLOCK_LIST to "block",
                ConfigTarget.HOSTS to "hosts",
            ),
            selected = state.selectedTarget,
            onSelect = onSelectTarget,
            enabled = !state.isBusy,
        )

        Spacer(modifier = Modifier.height(12.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            Button(
                onClick = { onOpenFullEditor(state.selectedTarget) },
                enabled = !state.isBusy,
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(12.dp),
            ) {
                Text("编辑配置", fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            OutlinedButton(
                onClick = { importLauncher.launch(arrayOf("*/*")) },
                enabled = !state.isBusy,
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(12.dp),
            ) {
                Text("导入本地文件", fontSize = 13.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
        Spacer(modifier = Modifier.height(8.dp))
        OutlinedButton(
            onClick = onOpenSubBlockEditor,
            enabled = !state.isBusy,
            modifier = Modifier.fillMaxWidth(),
            shape = RoundedCornerShape(12.dp),
        ) {
            Text("仅编辑订阅区块（无损保留 config.yaml 规则）", fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
        }

        Spacer(modifier = Modifier.height(12.dp))
        HorizontalDivider(color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f))
        Spacer(modifier = Modifier.height(10.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(
                text = "历史快照（最多保留 5 份）",
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                fontWeight = FontWeight.SemiBold,
            )
            HyperBadge(text = state.selectedTarget.name.lowercase(), tone = BadgeTone.BLUE)
        }

        Spacer(modifier = Modifier.height(8.dp))
        if (state.snapshots.isEmpty()) {
            Text(
                text = "暂无历史快照（首次通过事务提交配置后自动留存备份）",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        } else {
            state.snapshots.forEachIndexed { idx, snap ->
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(vertical = 8.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                        Text(
                            text = snap.reason?.ifBlank { null } ?: "自动备份快照",
                            fontSize = 14.sp,
                            fontWeight = FontWeight.SemiBold,
                        )
                        Text(
                            text = "${snap.snapshotId} · ${formatSnapshotTime(snap.createdTsMs)} · ${formatSize(snap.sizeBytes)}",
                            fontSize = 11.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                    OutlinedButton(
                        onClick = { onRequestRollback(snap) },
                        enabled = !state.isBusy,
                        shape = RoundedCornerShape(10.dp),
                        contentPadding = PaddingValues(horizontal = 12.dp, vertical = 4.dp),
                    ) {
                        Text("回滚", fontSize = 12.sp)
                    }
                }
                if (idx < state.snapshots.lastIndex) {
                    HorizontalDivider(color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.05f))
                }
            }
        }
    }

    // 底部配置与订阅块编辑器抽屉
    if (state.editorMode != EditorMode.NONE) {
        ModalBottomSheet(onDismissRequest = onCloseEditor) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .padding(horizontal = 18.dp)
                    .padding(bottom = 24.dp),
                verticalArrangement = Arrangement.spacedBy(10.dp),
            ) {
                Text(
                    text = if (state.editorMode == EditorMode.SUBSCRIPTION_BLOCK) {
                        "订阅区块可视化编辑（无损保留其余 YAML 注释）"
                    } else {
                        "原子事务编辑 · ${targetLabel(state.selectedTarget)}"
                    },
                    style = MaterialTheme.typography.titleMedium,
                    fontWeight = FontWeight.Bold,
                )

                OutlinedTextField(
                    value = state.draftReason,
                    onValueChange = onReasonChange,
                    modifier = Modifier.fillMaxWidth(),
                    label = { Text("变更备注（写入历史快照）") },
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                )

                OutlinedTextField(
                    value = state.draftContent,
                    onValueChange = onDraftChange,
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(300.dp),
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
                        Text("仅预检 (Dry-Run)")
                    }
                    Button(
                        onClick = onCommit,
                        enabled = !state.isBusy,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(12.dp),
                    ) {
                        Text(if (state.isBusy) "提交中..." else "保存并生效")
                    }
                }
            }
        }
    }

    // 预检拦截 / 热重载自动回滚详情弹窗
    state.validationAlert?.let { alert ->
        AlertDialog(
            onDismissRequest = onDismissAlert,
            shape = HyperCardShape,
            title = {
                Text(
                    text = alert.title,
                    fontWeight = FontWeight.Bold,
                    color = HyperOsTokens.Danger,
                )
            },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = "原配置文件与当前网络连接未受损，已为您保留当前编辑草稿供继续修正：",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .clip(RoundedCornerShape(12.dp))
                            .background(HyperOsTokens.Danger.copy(alpha = 0.12f))
                            .padding(10.dp),
                    ) {
                        Text(
                            text = alert.code,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                            color = HyperOsTokens.Danger,
                        )
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = alert.detail,
                            fontFamily = FontFamily.Monospace,
                            fontSize = 11.sp,
                            color = HyperOsTokens.Danger,
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(onClick = onDismissAlert) {
                    Text("我知道了", fontWeight = FontWeight.Bold)
                }
            },
        )
    }

    // 回滚二次确认弹窗
    state.pendingRollbackSnapshot?.let { snap ->
        HyperConfirmDialog(
            title = "确认回滚至历史快照？",
            message = "将把 ${targetLabel(snap.target)} 原子恢复至快照 ${snap.snapshotId}（${snap.reason ?: "无备注"}）。",
            confirmText = "确认回滚",
            onConfirm = onConfirmRollback,
            onDismiss = onDismissRollback,
        )
    }
}

private fun targetLabel(target: ConfigTarget): String = when (target) {
    ConfigTarget.SURFD -> "surfd.toml"
    ConfigTarget.CLASH -> "clash/config.yaml"
    ConfigTarget.BLOCK_LIST -> "block.list"
    ConfigTarget.HOSTS -> "clash/etc/hosts"
}

private val SNAPSHOT_TIME_FORMATTER: DateTimeFormatter =
    DateTimeFormatter.ofPattern("MM-dd HH:mm", Locale.getDefault())

private fun formatSnapshotTime(tsMs: Long): String {
    if (tsMs <= 0L) return "--"
    return SNAPSHOT_TIME_FORMATTER.format(Instant.ofEpochMilli(tsMs).atZone(ZoneId.systemDefault()))
}

private const val MAX_IMPORT_CONFIG_BYTES = 2 * 1024 * 1024

private sealed interface ImportReadResult {
    data class Success(val fileName: String, val content: String) : ImportReadResult
    data class Failure(val message: String) : ImportReadResult
}

private fun readImportedConfigFile(context: Context, uri: Uri): ImportReadResult {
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
                    return ImportReadResult.Failure("文件超过 2 MB 上限，请确认选择了文本配置文件")
                }
                out.write(buf, 0, n)
            }
            val bytes = out.toByteArray()
            val probeLen = bytes.size.coerceAtMost(8192)
            for (i in 0 until probeLen) {
                if (bytes[i].toInt() == 0) {
                    return ImportReadResult.Failure("检测到二进制文件内容，请选择 UTF-8 文本配置文件")
                }
            }
            val text = String(bytes, StandardCharsets.UTF_8)
            ImportReadResult.Success(displayName, text)
        }
    }.getOrElse { err ->
        ImportReadResult.Failure("读取导入文件失败：${err.message ?: "未知错误"}")
    }
}

private fun formatSize(bytes: Long): String =
    if (bytes < 1024) "${bytes}B" else String.format(Locale.US, "%.1f KB", bytes / 1024.0)

/**
 * IPC 安全白名单（免 Root UDS 鉴权）卡片：
 * 展示当前 APK 包名、v2/v3 签名证书 SHA-256 与 `surfd.toml` `[ipc]` 绑定状态，
 * 支持一键复制指纹与一键经 `config.tx_apply` 原子写入双因子白名单。
 */
@Composable
fun IpcWhitelistCard(
    status: IpcWhitelistStatus?,
    isBusy: Boolean,
    onRefresh: () -> Unit,
    onEnroll: () -> Unit,
    onNotify: (String) -> Unit,
) {
    val context = LocalContext.current

    LaunchedEffect(Unit) {
        if (status == null) {
            onRefresh()
        }
    }

    val (badgeLabel, badgeTone) = when {
        status == null -> "待检测" to BadgeTone.GRAY
        status.isFullyPinned -> "双因子已绑定" to BadgeTone.GREEN
        status.packageAllowed && !status.certPinningEnabled -> "仅包名放行" to BadgeTone.AMBER
        status.packageAllowed && !status.certAllowed -> "证书未命中" to BadgeTone.RED
        else -> "未在白名单" to BadgeTone.RED
    }

    HyperSectionHeader(
        title = "IPC 安全白名单（免 Root UDS 鉴权）",
        actionLabel = if (isBusy) "检测中..." else "刷新",
        onActionClick = onRefresh,
    )
    HyperCard {
        Row(
            modifier = Modifier.fillMaxWidth(),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                Text(
                    text = status?.appPackage ?: context.packageName,
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.SemiBold,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis,
                )
                Text(
                    text = when {
                        status == null -> "点击刷新核验 surfd.toml [ipc] 鉴权白名单"
                        status.isFullyPinned -> "已登记包名与证书 SHA-256，UDS 直连将免 Root 放行"
                        status.packageAllowed && !status.certPinningEnabled ->
                            "当前仅放行包名 UID，建议补全证书 SHA-256 防伪造"
                        status.packageAllowed && !status.certAllowed ->
                            "已启用证书锁定，但当前 APK 签名未命中（可能重签或切换 Debug/Release）"
                        else -> "尚未加入 [ipc].allowed_apk_packages，当前需走 Root 兜底通道"
                    },
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            HyperBadge(text = badgeLabel, tone = badgeTone)
        }

        Spacer(modifier = Modifier.height(10.dp))
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(12.dp))
                .background(MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f))
                .padding(horizontal = 12.dp, vertical = 10.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Text(
                text = "当前 APK 签名证书 SHA-256",
                fontSize = 11.sp,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            val displayFp = status?.appCertSha256Colon
                ?: status?.signingError?.let { "读取失败：$it" }
                ?: "待读取..."
            Text(
                text = displayFp,
                fontSize = 11.sp,
                lineHeight = 15.sp,
                fontFamily = FontFamily.Monospace,
                color = MaterialTheme.colorScheme.onSurface,
                maxLines = 3,
                overflow = TextOverflow.Ellipsis,
            )
            if (status != null) {
                val summary = buildString {
                    append("已配置包名：${status.configuredPackages.size} 个")
                    append(" · 绑定证书：${status.configuredCertSha256s.size} 个")
                    status.appCertSha256?.let {
                        append(" · 摘要 ${CertFingerprintUtils.shortDisplay(it)}")
                    }
                }
                Text(
                    text = summary,
                    fontSize = 10.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 2,
                    overflow = TextOverflow.Ellipsis,
                )
            }
        }

        Spacer(modifier = Modifier.height(12.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            OutlinedButton(
                onClick = {
                    val fp = status?.appCertSha256Colon
                    if (fp.isNullOrBlank()) {
                        onNotify("尚未读取到证书 SHA-256，请先点右上角刷新")
                    } else {
                        val cm = context.getSystemService(ClipboardManager::class.java)
                        cm?.setPrimaryClip(ClipData.newPlainText("Surfing APK SHA-256", fp))
                        onNotify("已复制证书 SHA-256 指纹到剪贴板")
                    }
                },
                enabled = !isBusy && !status?.appCertSha256Colon.isNullOrBlank(),
                modifier = Modifier.weight(1f),
                shape = RoundedCornerShape(12.dp),
            ) {
                Text("复制指纹", fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            Button(
                onClick = onEnroll,
                enabled = !isBusy,
                modifier = Modifier.weight(1.3f),
                shape = RoundedCornerShape(12.dp),
            ) {
                val btnText = when {
                    isBusy -> "事务写入中..."
                    status?.isFullyPinned == true -> "重新核验写入"
                    else -> "一键写入白名单"
                }
                Text(btnText, fontSize = 12.sp, maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
        }
    }
}
