package com.helm.app.feature.config

import android.content.ClipboardManager
import androidx.activity.compose.PredictiveBackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedVisibility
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
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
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
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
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
import com.helm.app.core.designsystem.HyperSectionHeader
import com.helm.app.core.designsystem.HyperSegmentedControl
import com.helm.app.core.designsystem.HyperSwitchRow
import com.helm.app.core.designsystem.LocalHelmDarkTheme
import com.helm.app.core.proto.ConfigSnapshotInfo
import com.helm.app.core.proto.ConfigTarget
import com.helm.app.data.ProxyMethodOption
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

/**
 * 全屏二级页：「订阅与设置」
 * 将高频订阅链接与 `helmd.toml` 基础项可视化表单化，支持自动预检回显（有效 / 错误原因）、
 * SAF 导入预检、完整/脱敏导出及历史快照一键回滚。
 */
@Composable
fun SubscriptionSettingsScreen(
    configState: ConfigUiState,
    onBack: () -> Unit,
    onReload: () -> Unit,
    onUpdateForm: ((SubscriptionFormState) -> SubscriptionFormState) -> Unit,
    onSave: () -> Unit,
    onImportFile: (ConfigTarget, String, String) -> Unit,
    onConfirmImport: () -> Unit,
    onDismissImport: () -> Unit,
    onPrepareExport: suspend (Boolean) -> Result<Pair<String, String>>,
    onRequestRollback: (ConfigSnapshotInfo) -> Unit,
    onConfirmRollback: () -> Unit,
    onDismissRollback: () -> Unit,
    onNotify: (String) -> Unit,
) {
    val form = configState.subForm
    val context = LocalContext.current
    val ioScope = rememberCoroutineScope()
    var perfExpanded by remember { mutableStateOf(false) }
    var snapshotsExpanded by remember { mutableStateOf(false) }
    var showExportDialog by remember { mutableStateOf(false) }
    var pendingExportContent by remember { mutableStateOf<String?>(null) }

    PredictiveBackHandler { progress ->
        try {
            progress.collect { }
            onBack()
        } catch (_: CancellationException) {
        }
    }

    LaunchedEffect(Unit) {
        onReload()
    }

    val importLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument(),
    ) { uri ->
        if (uri != null) {
            ioScope.launch {
                val res = withContext(Dispatchers.IO) { readImportedConfigFile(context, uri) }
                when (res) {
                    is ImportReadResult.Success -> {
                        val target = if (res.fileName.endsWith(".toml", ignoreCase = true)) {
                            ConfigTarget.HELMD
                        } else {
                            ConfigTarget.CLASH
                        }
                        onImportFile(target, res.fileName, res.content)
                    }
                    is ImportReadResult.Failure -> onNotify(res.message)
                }
            }
        }
    }

    val exportLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.CreateDocument("text/yaml"),
    ) { uri ->
        val content = pendingExportContent
        pendingExportContent = null
        if (uri != null && content != null) {
            ioScope.launch {
                val writeRes = withContext(Dispatchers.IO) { writeExportedConfigFile(context, uri, content) }
                writeRes.onSuccess {
                    onNotify("配置已导出")
                }.onFailure { err ->
                    onNotify("导出失败：${err.message ?: "未知错误"}")
                }
            }
        }
    }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background)
            .statusBarsPadding()
            .navigationBarsPadding(),
    ) {
        // 顶部栏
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
                text = "订阅与设置",
                fontSize = 16.sp,
                fontWeight = FontWeight.Bold,
                color = MaterialTheme.colorScheme.onBackground,
            )
            HyperBadge(
                text = if (form.isSaving) "保存中" else "保存",
                tone = BadgeTone.BLUE,
                onClick = if (form.isSaving || form.isLoading) null else onSave,
            )
        }

        Column(
            modifier = Modifier
                .weight(1f)
                .fillMaxWidth()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 16.dp, vertical = 4.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            // 实时预检反馈条（无阴影实色浅底 + 细边框，杜绝半透明阴影透底破版）
            AnimatedVisibility(visible = form.checkStatus != FormCheckStatus.Idle) {
                val isDark = LocalHelmDarkTheme.current
                when (val chk = form.checkStatus) {
                    FormCheckStatus.Valid -> {
                        val bg = if (isDark) Color(0xFF132A1F) else Color(0xFFEAF7F0)
                        val border = if (isDark) Color(0xFF22543D) else Color(0xFFB7E4C7)
                        val fg = if (isDark) Color(0xFF4ADE80) else Color(0xFF15803D)
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(14.dp),
                            color = bg,
                            border = BorderStroke(1.dp, border),
                            shadowElevation = 0.dp,
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 14.dp, vertical = 11.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    text = "✓",
                                    fontSize = 14.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = fg,
                                )
                                Text(
                                    text = "配置有效，已生效",
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = fg,
                                )
                            }
                        }
                    }
                    is FormCheckStatus.Invalid -> {
                        val bg = if (isDark) Color(0xFF2D1619) else Color(0xFFFDEEEE)
                        val border = if (isDark) Color(0xFF63262C) else Color(0xFFF5C2C7)
                        val fg = if (isDark) Color(0xFFF87171) else Color(0xFFC81E1E)
                        Surface(
                            modifier = Modifier.fillMaxWidth(),
                            shape = RoundedCornerShape(14.dp),
                            color = bg,
                            border = BorderStroke(1.dp, border),
                            shadowElevation = 0.dp,
                        ) {
                            Row(
                                modifier = Modifier
                                    .fillMaxWidth()
                                    .padding(horizontal = 14.dp, vertical = 11.dp),
                                verticalAlignment = Alignment.CenterVertically,
                                horizontalArrangement = Arrangement.spacedBy(8.dp),
                            ) {
                                Text(
                                    text = "✕",
                                    fontSize = 14.sp,
                                    fontWeight = FontWeight.Bold,
                                    color = fg,
                                )
                                Text(
                                    text = "校验失败：${chk.reason}",
                                    fontSize = 13.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    color = fg,
                                    modifier = Modifier.weight(1f),
                                )
                            }
                        }
                    }
                    FormCheckStatus.Idle -> Unit
                }
            }

            if (form.isLoading && !form.loaded) {
                HyperCard(contentPaddingDp = 16) {
                    Text(
                        text = "正在读取当前配置...",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }

            // 1. 订阅链接区
            if (form.subBlockFound) {
                HyperSectionHeader(title = "订阅链接")
                HyperCard(contentPaddingDp = 15) {
                    SubscriptionUrlField(
                        label = "主订阅",
                        placeholder = "输入主订阅链接（https://...）",
                        value = form.mainSubUrl,
                        onValueChange = { v -> onUpdateForm { it.copy(mainSubUrl = v) } },
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    SubscriptionUrlField(
                        label = "备用订阅",
                        placeholder = "选填",
                        value = form.backupSubUrl,
                        onValueChange = { v -> onUpdateForm { it.copy(backupSubUrl = v) } },
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    SubscriptionUrlField(
                        label = "额外订阅",
                        placeholder = "选填",
                        value = form.extraSubUrl,
                        onValueChange = { v -> onUpdateForm { it.copy(extraSubUrl = v) } },
                    )
                    Spacer(modifier = Modifier.height(12.dp))
                    Text(
                        text = "更新方式",
                        fontSize = 12.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    HyperSegmentedControl(
                        options = listOf(false to "直连更新", true to "代理更新"),
                        selected = form.subUpdateViaProxy,
                        onSelect = { via -> onUpdateForm { it.copy(subUpdateViaProxy = via) } },
                        enabled = !form.isSaving,
                    )
                }
            }

            // 2. 基础网络区
            HyperSectionHeader(title = "基础网络")
            HyperCard(contentPaddingDp = 15) {
                Text(
                    text = "代理方式",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(modifier = Modifier.height(6.dp))
                HyperSegmentedControl(
                    options = ProxyMethodOption.entries.map { it to it.label },
                    selected = form.proxyMethodOption,
                    onSelect = { opt ->
                        onUpdateForm { st ->
                            when (opt) {
                                ProxyMethodOption.TUN -> st.copy(
                                    proxyMethodOption = ProxyMethodOption.TUN,
                                    proxyMode = "core",
                                )
                                ProxyMethodOption.TPROXY,
                                ProxyMethodOption.REDIRECT,
                                ProxyMethodOption.MIXED -> st.copy(
                                    proxyMethodOption = opt,
                                    lastNonTunMethod = opt.name,
                                    proxyMode = if (st.proxyMode == "core") "blacklist" else st.proxyMode,
                                )
                            }
                        }
                    },
                    enabled = !form.isSaving,
                    disabledValues = if (form.isMeowCore) {
                        setOf(ProxyMethodOption.MIXED, ProxyMethodOption.TUN)
                    } else {
                        emptySet()
                    },
                    onDisabledClick = {
                        onNotify("当前核心 meow 仅支持 TPROXY / REDIRECT；如需 MIXED / TUN 请切换至 mihomo 核心")
                    },
                )

                Spacer(modifier = Modifier.height(12.dp))
                Text(
                    text = "分应用模式",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(modifier = Modifier.height(6.dp))
                HyperSegmentedControl(
                    options = listOf("blacklist" to "黑名单", "whitelist" to "白名单", "core" to "纯 Core"),
                    selected = form.proxyMode,
                    onSelect = { m ->
                        onUpdateForm { st ->
                            val nextOpt = if (m == "core") {
                                ProxyMethodOption.TUN
                            } else if (st.proxyMethodOption == ProxyMethodOption.TUN) {
                                runCatching { ProxyMethodOption.valueOf(st.lastNonTunMethod) }
                                    .getOrDefault(ProxyMethodOption.TPROXY)
                            } else {
                                st.proxyMethodOption
                            }
                            st.copy(
                                proxyMode = m,
                                proxyMethodOption = nextOpt,
                            )
                        }
                    },
                    enabled = !form.isSaving,
                    disabledValues = if (form.isMeowCore) setOf("core") else emptySet(),
                    onDisabledClick = {
                        onNotify("当前核心 meow 仅支持黑名单 / 白名单；如需纯 Core (TUN) 请切换至 mihomo 核心")
                    },
                )

                Spacer(modifier = Modifier.height(8.dp))
                HorizontalDivider(color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f))
                HyperSwitchRow(
                    title = "开启 IPv6",
                    checked = form.ipv6Enabled,
                    onCheckedChange = { v -> onUpdateForm { it.copy(ipv6Enabled = v) } },
                    enabled = !form.isSaving,
                )
                HorizontalDivider(color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f))
                HyperSwitchRow(
                    title = "DNS 转发",
                    checked = form.dnsForwardEnabled,
                    onCheckedChange = { v -> onUpdateForm { it.copy(dnsForwardEnabled = v) } },
                    enabled = !form.isSaving,
                )
            }

            // 3. 性能限制（默认折叠）
            HyperCollapsibleSection(
                title = "性能限制",
                expanded = perfExpanded,
                onToggle = { perfExpanded = !perfExpanded },
                trailingText = if (form.memLimitMibText == "0") "不限" else "${form.memLimitMibText} MB",
            ) {
                HorizontalDivider(color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f))
                Spacer(modifier = Modifier.height(10.dp))
                Text(
                    text = "内存上限 (MB)",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(modifier = Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    for ((label, v) in listOf("64M" to "64", "96M" to "96", "128M" to "128", "不限" to "0")) {
                        HyperBadge(
                            text = label,
                            tone = if (form.memLimitMibText.trim() == v) BadgeTone.BLUE else BadgeTone.GRAY,
                            onClick = { onUpdateForm { it.copy(memLimitMibText = v) } },
                        )
                    }
                }
                Spacer(modifier = Modifier.height(8.dp))
                OutlinedTextField(
                    value = form.memLimitMibText,
                    onValueChange = { v -> onUpdateForm { it.copy(memLimitMibText = v) } },
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text("32~4096，0 为不限", fontSize = 13.sp) },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                )

                Spacer(modifier = Modifier.height(12.dp))
                Text(
                    text = "GC 频率",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Spacer(modifier = Modifier.height(6.dp))
                Row(horizontalArrangement = Arrangement.spacedBy(6.dp)) {
                    for ((label, v) in listOf("35" to "35", "50" to "50", "100" to "100", "不限" to "0")) {
                        HyperBadge(
                            text = label,
                            tone = if (form.gogcText.trim() == v) BadgeTone.BLUE else BadgeTone.GRAY,
                            onClick = { onUpdateForm { it.copy(gogcText = v) } },
                        )
                    }
                }
                Spacer(modifier = Modifier.height(8.dp))
                OutlinedTextField(
                    value = form.gogcText,
                    onValueChange = { v -> onUpdateForm { it.copy(gogcText = v) } },
                    modifier = Modifier.fillMaxWidth(),
                    placeholder = { Text("10~1000，0 为不限", fontSize = 13.sp) },
                    keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Number),
                    singleLine = true,
                    shape = RoundedCornerShape(12.dp),
                )
            }

            // 4. 导入与导出配置
            HyperSectionHeader(title = "导入与导出")
            HyperCard(contentPaddingDp = 14) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(10.dp),
                ) {
                    OutlinedButton(
                        onClick = { importLauncher.launch(arrayOf("*/*")) },
                        enabled = !form.isSaving,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(12.dp),
                        contentPadding = PaddingValues(vertical = 10.dp),
                    ) {
                        Text("导入配置", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                    }
                    OutlinedButton(
                        onClick = { showExportDialog = true },
                        enabled = !form.isSaving,
                        modifier = Modifier.weight(1f),
                        shape = RoundedCornerShape(12.dp),
                        contentPadding = PaddingValues(vertical = 10.dp),
                    ) {
                        Text("导出配置", fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                    }
                }
            }

            // 5. 历史快照（默认折叠）
            HyperCollapsibleSection(
                title = "历史快照 (${form.allSnapshots.size})",
                expanded = snapshotsExpanded,
                onToggle = { snapshotsExpanded = !snapshotsExpanded },
            ) {
                HorizontalDivider(color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f))
                Spacer(modifier = Modifier.height(8.dp))
                if (form.allSnapshots.isEmpty()) {
                    Text(
                        text = "暂无历史快照",
                        style = MaterialTheme.typography.bodySmall,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                } else {
                    form.allSnapshots.forEachIndexed { idx, snap ->
                        Row(
                            modifier = Modifier
                                .fillMaxWidth()
                                .padding(vertical = 7.dp),
                            verticalAlignment = Alignment.CenterVertically,
                            horizontalArrangement = Arrangement.SpaceBetween,
                        ) {
                            Column(modifier = Modifier.weight(1f).padding(end = 8.dp)) {
                                Text(
                                    text = snap.reason?.ifBlank { null } ?: "自动快照",
                                    fontSize = 13.5.sp,
                                    fontWeight = FontWeight.SemiBold,
                                    maxLines = 1,
                                    overflow = TextOverflow.Ellipsis,
                                )
                                Text(
                                    text = "${configTargetShortLabel(snap.target)} · ${formatSnapshotTime(snap.createdTsMs)}",
                                    fontSize = 11.sp,
                                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                                )
                            }
                            HyperBadge(
                                text = "回滚",
                                tone = BadgeTone.BLUE,
                                onClick = if (form.isSaving || configState.isBusy) null else ({ onRequestRollback(snap) }),
                            )
                        }
                        if (idx < form.allSnapshots.lastIndex) {
                            HorizontalDivider(color = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.05f))
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(24.dp))
        }
    }

    // 导出选项弹窗：包含订阅地址 vs 脱敏导出（澎湃 OS 4 底部悬浮胶囊样式）
    if (showExportDialog) {
        HyperDialog(
            title = "导出配置",
            onDismiss = { showExportDialog = false },
        ) {
            Text(
                text = "请选择导出方式",
                fontSize = 14.sp,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
                textAlign = TextAlign.Center,
            )
            Spacer(modifier = Modifier.height(18.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.primary)
                    .clickable {
                        showExportDialog = false
                        ioScope.launch {
                            onPrepareExport(true).onSuccess { (fileName, content) ->
                                pendingExportContent = content
                                exportLauncher.launch(fileName)
                            }.onFailure { err ->
                                onNotify("准备导出失败：${err.message ?: "未知错误"}")
                            }
                        }
                    },
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = "包含订阅地址",
                    fontSize = 15.sp,
                    fontWeight = FontWeight.Bold,
                    color = Color.White,
                )
            }
            Spacer(modifier = Modifier.height(10.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.primary.copy(alpha = 0.12f))
                    .clickable {
                        showExportDialog = false
                        ioScope.launch {
                            onPrepareExport(false).onSuccess { (fileName, content) ->
                                pendingExportContent = content
                                exportLauncher.launch(fileName)
                            }.onFailure { err ->
                                onNotify("准备导出失败：${err.message ?: "未知错误"}")
                            }
                        }
                    },
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = "不含订阅地址（脱敏导出）",
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.primary,
                )
            }
            Spacer(modifier = Modifier.height(10.dp))
            Box(
                modifier = Modifier
                    .fillMaxWidth()
                    .height(48.dp)
                    .clip(CircleShape)
                    .background(MaterialTheme.colorScheme.surfaceVariant)
                    .clickable { showExportDialog = false },
                contentAlignment = Alignment.Center,
            ) {
                Text(
                    text = "取消",
                    fontSize = 15.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = MaterialTheme.colorScheme.onSurface,
                )
            }
        }
    }

    // 导入预检通过后的应用确认弹窗
    form.pendingImport?.let { preview ->
        HyperConfirmDialog(
            title = "应用导入配置？",
            message = "「${preview.fileName}」已通过预检，将覆盖 ${configTargetShortLabel(preview.target)} 并留存快照。",
            confirmText = "立即应用",
            onConfirm = onConfirmImport,
            onDismiss = onDismissImport,
        )
    }

    ConfigRollbackConfirmDialog(
        state = configState,
        onConfirm = onConfirmRollback,
        onDismiss = onDismissRollback,
    )
}

@Composable
private fun SubscriptionUrlField(
    label: String,
    placeholder: String,
    value: String,
    onValueChange: (String) -> Unit,
) {
    val context = LocalContext.current
    Row(
        modifier = Modifier.fillMaxWidth(),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(
            text = label,
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            Text(
                text = "粘贴",
                fontSize = 11.5.sp,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.primary,
                modifier = Modifier.clickable {
                    val cm = context.getSystemService(ClipboardManager::class.java)
                    val clip = cm?.primaryClip?.getItemAt(0)?.coerceToText(context)?.toString()?.trim()
                    if (!clip.isNullOrBlank()) onValueChange(clip)
                },
            )
            if (value.isNotEmpty()) {
                Text(
                    text = "清空",
                    fontSize = 11.5.sp,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                    modifier = Modifier.clickable { onValueChange("") },
                )
            }
        }
    }
    Spacer(modifier = Modifier.height(5.dp))
    OutlinedTextField(
        value = value,
        onValueChange = onValueChange,
        modifier = Modifier.fillMaxWidth(),
        placeholder = { Text(placeholder, fontSize = 13.sp) },
        singleLine = true,
        shape = RoundedCornerShape(12.dp),
    )
}
