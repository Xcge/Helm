package com.surfing.app.core.designsystem

import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp

val HyperCardShape = RoundedCornerShape(22.dp)
val HyperInnerShape = RoundedCornerShape(14.dp)
val HyperPillShape = RoundedCornerShape(999.dp)

/** 澎湃 OS 4 原生极简圆角卡片。 */
@Composable
fun HyperCard(
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null,
    containerColor: Color = MaterialTheme.colorScheme.surface,
    contentPaddingDp: Int = 18,
    content: @Composable ColumnScope.() -> Unit,
) {
    val borderColor = MaterialTheme.colorScheme.onSurface.copy(alpha = 0.06f)
    Surface(
        modifier = modifier
            .fillMaxWidth()
            .then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier),
        shape = HyperCardShape,
        color = containerColor,
        border = BorderStroke(1.dp, borderColor),
        shadowElevation = 1.dp,
    ) {
        Column(
            modifier = Modifier.padding(contentPaddingDp.dp),
            content = content,
        )
    }
}

/** 分组小标题行（左侧弱化标题，右侧可选操作入口）。 */
@Composable
fun HyperSectionHeader(
    title: String,
    modifier: Modifier = Modifier,
    actionLabel: String? = null,
    onActionClick: (() -> Unit)? = null,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 6.dp, vertical = 4.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Text(
            text = title,
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            fontWeight = FontWeight.SemiBold,
        )
        if (actionLabel != null && onActionClick != null) {
            Text(
                text = actionLabel,
                style = MaterialTheme.typography.labelLarge,
                color = MaterialTheme.colorScheme.primary,
                fontWeight = FontWeight.SemiBold,
                modifier = Modifier
                    .clip(HyperPillShape)
                    .clickable(onClick = onActionClick)
                    .padding(horizontal = 6.dp, vertical = 2.dp),
            )
        }
    }
}

/** 澎湃风等宽分段控制器（3 格或 4 格模式切换）。 */
@Composable
fun <T> HyperSegmentedControl(
    options: List<Pair<T, String>>,
    selected: T,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(HyperInnerShape)
            .background(MaterialTheme.colorScheme.surfaceVariant)
            .padding(4.dp),
        horizontalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        for ((value, label) in options) {
            val isSelected = value == selected
            Surface(
                modifier = Modifier
                    .weight(1f)
                    .clip(RoundedCornerShape(10.dp))
                    .clickable(enabled = enabled) { onSelect(value) },
                shape = RoundedCornerShape(10.dp),
                color = if (isSelected) MaterialTheme.colorScheme.surface else Color.Transparent,
                shadowElevation = if (isSelected) 1.dp else 0.dp,
            ) {
                Box(
                    modifier = Modifier.padding(vertical = 9.dp, horizontal = 4.dp),
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = label,
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = FontWeight.SemiBold,
                        color = if (isSelected) {
                            MaterialTheme.colorScheme.primary
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        },
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
    }
}

enum class BadgeTone {
    GREEN,
    AMBER,
    RED,
    BLUE,
    GRAY,
}

/** 状态与延迟色阶胶囊徽章。 */
@Composable
fun HyperBadge(
    text: String,
    tone: BadgeTone,
    modifier: Modifier = Modifier,
    tabularNums: Boolean = false,
    onClick: (() -> Unit)? = null,
) {
    val (bg, fg) = when (tone) {
        BadgeTone.GREEN -> HyperOsTokens.Success.copy(alpha = 0.14f) to HyperOsTokens.Success
        BadgeTone.AMBER -> HyperOsTokens.Warning.copy(alpha = 0.16f) to HyperOsTokens.Warning
        BadgeTone.RED -> HyperOsTokens.Danger.copy(alpha = 0.14f) to HyperOsTokens.Danger
        BadgeTone.BLUE -> MaterialTheme.colorScheme.primary.copy(alpha = 0.14f) to MaterialTheme.colorScheme.primary
        BadgeTone.GRAY -> MaterialTheme.colorScheme.surfaceVariant to MaterialTheme.colorScheme.onSurfaceVariant
    }
    Box(
        modifier = modifier
            .clip(HyperPillShape)
            .background(bg)
            .then(if (onClick != null) Modifier.clickable(onClick = onClick) else Modifier)
            .padding(horizontal = 10.dp, vertical = 4.dp),
        contentAlignment = Alignment.Center,
    ) {
        Text(
            text = text,
            style = MaterialTheme.typography.labelMedium.copy(
                fontSize = 12.sp,
                fontWeight = FontWeight.SemiBold,
                fontFeatureSettings = if (tabularNums) "tnum" else null,
            ),
            color = fg,
            maxLines = 1,
        )
    }
}

/** 节点延迟徽章（对齐 Clash/Zashboard 标准色阶）：`testing` 蓝色、`<0` 红色超时、`<200ms` 绿色、`<500ms` 琥珀色、`>=500ms` 红色。 */
@Composable
fun DelayBadge(
    delayMs: Int?,
    testing: Boolean = false,
    onClick: (() -> Unit)? = null,
) {
    val (text, tone) = when {
        testing -> "测速中..." to BadgeTone.BLUE
        delayMs == null -> "未测" to BadgeTone.GRAY
        delayMs < 0 -> "超时" to BadgeTone.RED
        delayMs < 200 -> "$delayMs ms" to BadgeTone.GREEN
        delayMs < 500 -> "$delayMs ms" to BadgeTone.AMBER
        else -> "$delayMs ms" to BadgeTone.RED
    }
    HyperBadge(text = text, tone = tone, tabularNums = true, onClick = onClick)
}

/** 带标题、副标题和开关的设置行。 */
@Composable
fun HyperSwitchRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .padding(vertical = 6.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Column(modifier = Modifier.weight(1f).padding(end = 12.dp)) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Text(
                text = subtitle,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
            enabled = enabled,
            colors = SwitchDefaults.colors(
                checkedThumbColor = Color.White,
                checkedTrackColor = MaterialTheme.colorScheme.primary,
            ),
        )
    }
}

/** 离线排障兜底横幅（`surfd` 启动中或未运行时提示用户，支持点击重连并自动恢复 UDS 直连）。 */
@Composable
fun OfflineFallbackBanner(
    modifier: Modifier = Modifier,
    onClick: (() -> Unit)? = null,
) {
    val content: @Composable () -> Unit = {
        Row(
            modifier = Modifier.padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
        ) {
            Box(
                modifier = Modifier
                    .size(8.dp)
                    .clip(CircleShape)
                    .background(HyperOsTokens.Warning),
            )
            Spacer(modifier = Modifier.width(10.dp))
            Text(
                text = "当前处于离线排障兜底模式（surfd 启动中或未运行），就绪后将自动重连或点此重试。",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurface,
            )
        }
    }

    if (onClick != null) {
        Surface(
            onClick = onClick,
            modifier = modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            color = HyperOsTokens.Warning.copy(alpha = 0.16f),
            border = BorderStroke(1.dp, HyperOsTokens.Warning.copy(alpha = 0.35f)),
            content = content,
        )
    } else {
        Surface(
            modifier = modifier.fillMaxWidth(),
            shape = RoundedCornerShape(16.dp),
            color = HyperOsTokens.Warning.copy(alpha = 0.16f),
            border = BorderStroke(1.dp, HyperOsTokens.Warning.copy(alpha = 0.35f)),
            content = content,
        )
    }
}

/** 高危操作（如紧急逃生清理）二次确认弹窗。 */
@Composable
fun HyperConfirmDialog(
    title: String,
    message: String,
    confirmText: String,
    isDanger: Boolean = false,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        shape = HyperCardShape,
        title = {
            Text(
                text = title,
                fontWeight = FontWeight.Bold,
                color = if (isDanger) HyperOsTokens.Danger else MaterialTheme.colorScheme.onSurface,
            )
        },
        text = {
            Text(
                text = message,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        },
        confirmButton = {
            TextButton(
                onClick = onConfirm,
                colors = ButtonDefaults.textButtonColors(
                    contentColor = if (isDanger) HyperOsTokens.Danger else MaterialTheme.colorScheme.primary,
                ),
            ) {
                Text(confirmText, fontWeight = FontWeight.Bold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("取消")
            }
        },
    )
}

/** 澎湃风轻量悬浮胶囊提示条：柔和配色 + 语义圆点 + 居中紧凑形态，替代厚重原生黑条 Snackbar。 */
@Composable
fun HyperToastHost(
    hostState: SnackbarHostState,
    modifier: Modifier = Modifier,
) {
    val isDark = isSystemInDarkTheme()
    val containerColor = if (isDark) Color(0xF2262A34) else Color(0xF21E222B)
    val borderColor = if (isDark) Color.White.copy(alpha = 0.12f) else Color.White.copy(alpha = 0.08f)

    SnackbarHost(
        hostState = hostState,
        modifier = modifier
            .fillMaxWidth()
            .padding(horizontal = 24.dp, vertical = 12.dp),
    ) { data ->
        val msg = data.visuals.message
        val dotColor = when {
            msg.contains("失败") || msg.contains("错误") || msg.contains("无法") || msg.contains("未运行") ->
                HyperOsTokens.Danger
            msg.contains("已") || msg.contains("完成") || msg.contains("生效") || msg.contains("成功") ->
                HyperOsTokens.Success
            else -> MaterialTheme.colorScheme.primary
        }
        Box(
            modifier = Modifier.fillMaxWidth(),
            contentAlignment = Alignment.Center,
        ) {
            Surface(
                shape = HyperPillShape,
                color = containerColor,
                border = BorderStroke(1.dp, borderColor),
                shadowElevation = 6.dp,
            ) {
                Row(
                    modifier = Modifier.padding(horizontal = 16.dp, vertical = 10.dp),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    Box(
                        modifier = Modifier
                            .size(7.dp)
                            .clip(CircleShape)
                            .background(dotColor),
                    )
                    Text(
                        text = msg,
                        color = Color.White,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.Medium,
                        maxLines = 2,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
    }
}
