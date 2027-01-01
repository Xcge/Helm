package com.helm.app.core.designsystem

import androidx.compose.animation.AnimatedVisibility
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.Animatable
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.expandVertically
import androidx.compose.animation.fadeIn
import androidx.compose.animation.fadeOut
import androidx.compose.animation.shrinkVertically
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.text.BasicTextField
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ColumnScope
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.SwitchDefaults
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
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.focus.onFocusChanged
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.SolidColor
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.compose.ui.window.Dialog
import androidx.compose.ui.window.DialogProperties
import dev.chrisbanes.haze.HazeState
import dev.chrisbanes.haze.HazeStyle
import dev.chrisbanes.haze.HazeTint
import dev.chrisbanes.haze.hazeEffect

val HyperCardShape = RoundedCornerShape(22.dp)
val HyperInnerShape = RoundedCornerShape(14.dp)
val HyperPillShape = RoundedCornerShape(999.dp)

/** 澎湃风紧凑圆角填充式搜索框（浅底弱边、左侧矢量放大镜、聚焦轻蓝高亮、右侧清空按钮）。 */
@Composable
fun HyperSearchBar(
    value: String,
    onValueChange: (String) -> Unit,
    placeholder: String,
    modifier: Modifier = Modifier,
) {
    val reduced = LocalMotionReduced.current
    val isDark = LocalHelmDarkTheme.current
    var focused by remember { mutableStateOf(false) }

    val containerBg = if (isDark) {
        MaterialTheme.colorScheme.surfaceVariant.copy(alpha = 0.65f)
    } else {
        MaterialTheme.colorScheme.surface
    }
    val targetBorder = if (focused) {
        MaterialTheme.colorScheme.primary.copy(alpha = 0.65f)
    } else {
        MaterialTheme.colorScheme.onSurface.copy(alpha = 0.08f)
    }
    val borderColor by animateColorAsState(
        targetValue = targetBorder,
        animationSpec = HyperMotionTokens.colorFast(reduced),
        label = "search_bar_border",
    )
    val iconColor by animateColorAsState(
        targetValue = if (focused) {
            MaterialTheme.colorScheme.primary
        } else {
            MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.78f)
        },
        animationSpec = HyperMotionTokens.colorFast(reduced),
        label = "search_bar_icon",
    )

    Surface(
        modifier = modifier
            .fillMaxWidth()
            .height(42.dp),
        shape = RoundedCornerShape(16.dp),
        color = containerBg,
        border = BorderStroke(1.dp, borderColor),
        shadowElevation = 0.dp,
    ) {
        Row(
            modifier = Modifier
                .fillMaxSize()
                .padding(horizontal = 13.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(9.dp),
        ) {
            Canvas(modifier = Modifier.size(15.dp)) {
                val strokePx = 1.7.dp.toPx()
                val radius = size.minDimension * 0.34f
                val center = Offset(size.width * 0.42f, size.height * 0.42f)
                drawCircle(
                    color = iconColor,
                    radius = radius,
                    center = center,
                    style = Stroke(width = strokePx),
                )
                drawLine(
                    color = iconColor,
                    start = Offset(center.x + radius * 0.72f, center.y + radius * 0.72f),
                    end = Offset(size.width * 0.90f, size.height * 0.90f),
                    strokeWidth = strokePx,
                    cap = StrokeCap.Round,
                )
            }

            Box(
                modifier = Modifier.weight(1f),
                contentAlignment = Alignment.CenterStart,
            ) {
                if (value.isEmpty()) {
                    Text(
                        text = placeholder,
                        fontSize = 13.5.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.72f),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
                BasicTextField(
                    value = value,
                    onValueChange = onValueChange,
                    singleLine = true,
                    textStyle = MaterialTheme.typography.bodyMedium.copy(
                        fontSize = 13.5.sp,
                        color = MaterialTheme.colorScheme.onSurface,
                    ),
                    cursorBrush = SolidColor(MaterialTheme.colorScheme.primary),
                    modifier = Modifier
                        .fillMaxWidth()
                        .onFocusChanged { focused = it.isFocused },
                )
            }

            if (value.isNotEmpty()) {
                Box(
                    modifier = Modifier
                        .size(22.dp)
                        .clip(CircleShape)
                        .background(MaterialTheme.colorScheme.onSurface.copy(alpha = 0.08f))
                        .clickable { onValueChange("") },
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = "✕",
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
            }
        }
    }
}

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

/**
 * 澎湃风等宽滑动分段控制器（支持 2/3/4 格模式切换）：
 * 底层弹性白块在 Layout 阶段偏移，适配 120Hz 高刷与无障碍降级。
 */
@Composable
fun <T> HyperSegmentedControl(
    options: List<Pair<T, String>>,
    selected: T,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
    enabled: Boolean = true,
    disabledValues: Set<T> = emptySet(),
    onDisabledClick: ((T) -> Unit)? = null,
) {
    if (options.isEmpty()) return
    val reduced = LocalMotionReduced.current
    val selectedIndex = options.indexOfFirst { it.first == selected }.coerceAtLeast(0)

    BoxWithConstraints(
        modifier = modifier
            .fillMaxWidth()
            .height(42.dp)
            .clip(HyperInnerShape)
            .background(MaterialTheme.colorScheme.surfaceVariant)
            .padding(4.dp),
    ) {
        val slotWidth = maxWidth / options.size
        val indicatorOffset by animateDpAsState(
            targetValue = slotWidth * selectedIndex,
            animationSpec = HyperMotionTokens.navSpringDp(reduced),
            label = "seg_indicator_x",
        )

        Surface(
            modifier = Modifier
                .offset { IntOffset(indicatorOffset.roundToPx(), 0) }
                .width(slotWidth)
                .fillMaxHeight(),
            shape = RoundedCornerShape(10.dp),
            color = MaterialTheme.colorScheme.surface,
            shadowElevation = 1.dp,
        ) {}

        Row(modifier = Modifier.fillMaxSize()) {
            for ((value, label) in options) {
                val isSelected = value == selected
                val isOptionDisabled = value in disabledValues
                val textColor by animateColorAsState(
                    targetValue = when {
                        isOptionDisabled -> MaterialTheme.colorScheme.onSurfaceVariant.copy(alpha = 0.36f)
                        isSelected -> MaterialTheme.colorScheme.primary
                        else -> MaterialTheme.colorScheme.onSurfaceVariant
                    },
                    animationSpec = HyperMotionTokens.colorFast(reduced),
                    label = "seg_text_$label",
                )
                val interactionSource = remember { MutableInteractionSource() }
                val clickableEnabled = enabled && (!isOptionDisabled || onDisabledClick != null)
                Box(
                    modifier = Modifier
                        .weight(1f)
                        .fillMaxHeight()
                        .clip(RoundedCornerShape(10.dp))
                        .clickable(
                            enabled = clickableEnabled,
                            interactionSource = interactionSource,
                            indication = null,
                        ) {
                            if (isOptionDisabled) {
                                onDisabledClick?.invoke(value)
                            } else {
                                onSelect(value)
                            }
                        },
                    contentAlignment = Alignment.Center,
                ) {
                    Text(
                        text = label,
                        style = MaterialTheme.typography.labelMedium,
                        fontWeight = if (isSelected && !isOptionDisabled) FontWeight.Bold else FontWeight.SemiBold,
                        color = if (enabled || isOptionDisabled) textColor else textColor.copy(alpha = 0.55f),
                        maxLines = 1,
                        overflow = TextOverflow.Ellipsis,
                    )
                }
            }
        }
    }
}

/** 二级入口列表行（左短标题 + 右可选状态文本与尖括号）。 */
@Composable
fun HyperListEntryRow(
    title: String,
    onClick: () -> Unit,
    modifier: Modifier = Modifier,
    valueText: String? = null,
    valueColor: Color? = null,
) {
    Row(
        modifier = modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(10.dp))
            .clickable(onClick = onClick)
            .padding(vertical = 12.dp, horizontal = 2.dp),
        verticalAlignment = Alignment.CenterVertically,
        horizontalArrangement = Arrangement.SpaceBetween,
    ) {
        Text(
            text = title,
            style = MaterialTheme.typography.titleSmall,
            fontWeight = FontWeight.SemiBold,
            color = MaterialTheme.colorScheme.onSurface,
            maxLines = 1,
            overflow = TextOverflow.Ellipsis,
            modifier = Modifier.weight(1f).padding(end = 8.dp),
        )
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            if (!valueText.isNullOrBlank()) {
                Text(
                    text = valueText,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.Medium,
                    color = valueColor ?: MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1,
                )
            }
            Text(
                text = "›",
                fontSize = 16.sp,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

/** 可折叠卡片区域（自带旋转箭头与物理弹簧展开动效）。 */
@Composable
fun HyperCollapsibleSection(
    title: String,
    expanded: Boolean,
    onToggle: () -> Unit,
    modifier: Modifier = Modifier,
    trailingText: String? = null,
    content: @Composable ColumnScope.() -> Unit,
) {
    val reduced = LocalMotionReduced.current
    val chevronRotation by animateFloatAsState(
        targetValue = if (expanded) 180f else 0f,
        animationSpec = HyperMotionTokens.floatFast(reduced),
        label = "collapse_chevron_$title",
    )

    HyperCard(
        modifier = modifier.animateContentSize(HyperMotionTokens.expandSpringSize(reduced)),
        contentPaddingDp = 15,
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(10.dp))
                .clickable(onClick = onToggle)
                .padding(vertical = 2.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween,
        ) {
            Text(
                text = title,
                style = MaterialTheme.typography.titleSmall,
                fontWeight = FontWeight.SemiBold,
                color = MaterialTheme.colorScheme.onSurface,
            )
            Row(
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                if (!trailingText.isNullOrBlank()) {
                    Text(
                        text = trailingText,
                        fontSize = 12.sp,
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                    )
                }
                Text(
                    text = "▾",
                    fontSize = 14.sp,
                    fontWeight = FontWeight.Bold,
                    color = if (expanded) {
                        MaterialTheme.colorScheme.primary
                    } else {
                        MaterialTheme.colorScheme.onSurfaceVariant
                    },
                    modifier = Modifier.graphicsLayer { rotationZ = chevronRotation },
                )
            }
        }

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
                content = content,
            )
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

/** 状态与延迟色阶胶囊徽章（支持色阶平滑过渡）。 */
@Composable
fun HyperBadge(
    text: String,
    tone: BadgeTone,
    modifier: Modifier = Modifier,
    tabularNums: Boolean = false,
    onClick: (() -> Unit)? = null,
) {
    val reduced = LocalMotionReduced.current
    val (targetBg, targetFg) = when (tone) {
        BadgeTone.GREEN -> HyperOsTokens.Success.copy(alpha = 0.14f) to HyperOsTokens.Success
        BadgeTone.AMBER -> HyperOsTokens.Warning.copy(alpha = 0.16f) to HyperOsTokens.Warning
        BadgeTone.RED -> HyperOsTokens.Danger.copy(alpha = 0.14f) to HyperOsTokens.Danger
        BadgeTone.BLUE -> MaterialTheme.colorScheme.primary.copy(alpha = 0.14f) to MaterialTheme.colorScheme.primary
        BadgeTone.GRAY -> MaterialTheme.colorScheme.surfaceVariant to MaterialTheme.colorScheme.onSurfaceVariant
    }
    val bg by animateColorAsState(
        targetValue = targetBg,
        animationSpec = HyperMotionTokens.colorFast(reduced),
        label = "badge_bg",
    )
    val fg by animateColorAsState(
        targetValue = targetFg,
        animationSpec = HyperMotionTokens.colorFast(reduced),
        label = "badge_fg",
    )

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

/** 带标题、可选副标题和开关的设置行。 */
@Composable
fun HyperSwitchRow(
    title: String,
    subtitle: String? = null,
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
            if (!subtitle.isNullOrBlank()) {
                Text(
                    text = subtitle,
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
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

/** 离线排障兜底横幅（`helmd` 启动中或未运行时提示用户，支持点击重连并自动恢复 UDS 直连）。 */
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
                text = "离线兜底模式（守护进程启动中，点此重试）",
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

/**
 * 澎湃 OS 4 底部悬浮大圆角弹窗容器：
 * 28dp 超大圆角 + 纯净白/深曜石灰底色 + 1dp 细高光描边 + 弹性入场动效，单手拇指舒适触达。
 */
@Composable
fun HyperDialog(
    title: String,
    onDismiss: () -> Unit,
    titleColor: Color = MaterialTheme.colorScheme.onSurface,
    content: @Composable ColumnScope.() -> Unit,
) {
    val isDark = LocalHelmDarkTheme.current
    val reduced = LocalMotionReduced.current
    val cardBg = if (isDark) Color(0xFF1C212B) else Color(0xFFFFFFFF)
    val cardBorder = if (isDark) Color.White.copy(alpha = 0.10f) else Color.White.copy(alpha = 0.90f)
    val enterProgress = remember { Animatable(if (reduced) 1f else 0f) }

    LaunchedEffect(Unit) {
        if (!reduced) {
            enterProgress.animateTo(1f, HyperMotionTokens.MicroBounceFloat)
        }
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            decorFitsSystemWindows = false,
        ),
    ) {
        val backdropInteraction = remember { MutableInteractionSource() }
        val cardInteraction = remember { MutableInteractionSource() }
        Box(
            modifier = Modifier
                .fillMaxSize()
                .clickable(
                    interactionSource = backdropInteraction,
                    indication = null,
                    onClick = onDismiss,
                )
                .navigationBarsPadding()
                .padding(horizontal = 12.dp, vertical = 12.dp),
            contentAlignment = Alignment.BottomCenter,
        ) {
            val p = enterProgress.value
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .graphicsLayer {
                        alpha = p.coerceIn(0f, 1f)
                        translationY = (1f - p) * 48f
                        val scale = 0.96f + 0.04f * p
                        scaleX = scale
                        scaleY = scale
                    }
                    .clickable(
                        interactionSource = cardInteraction,
                        indication = null,
                        onClick = {},
                    ),
                shape = RoundedCornerShape(28.dp),
                color = cardBg,
                border = BorderStroke(1.dp, cardBorder),
                shadowElevation = 16.dp,
            ) {
                Column(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(start = 22.dp, end = 22.dp, top = 24.dp, bottom = 20.dp),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Text(
                        text = title,
                        fontSize = 18.sp,
                        fontWeight = FontWeight.Bold,
                        color = titleColor,
                        textAlign = TextAlign.Center,
                    )
                    Spacer(modifier = Modifier.height(12.dp))
                    content()
                }
            }
        }
    }
}

/** 方案 D 居中确认弹窗确认按钮语义色。 */
enum class ConfirmTone {
    PRIMARY,
    DANGER,
    DIRECT,
}

/**
 * 方案 D（极简紧凑线框居中卡）全局二次确认弹窗：
 * 正居中实底圆角卡 + 1dp 细边框 + 1dp 横竖细分隔线 + 底部等宽无底色文字双按钮。
 */
@Composable
fun HyperConfirmDialog(
    title: String,
    message: String,
    confirmText: String,
    isDanger: Boolean = false,
    confirmTone: ConfirmTone = if (isDanger) ConfirmTone.DANGER else ConfirmTone.PRIMARY,
    onConfirm: () -> Unit,
    onDismiss: () -> Unit,
) {
    val isDark = LocalHelmDarkTheme.current
    val reduced = LocalMotionReduced.current
    val haptic = LocalHapticFeedback.current

    val cardBg = if (isDark) Color(0xFF191D25) else Color(0xFFFCFCFD)
    val cardBorder = if (isDark) Color.White.copy(alpha = 0.14f) else Color(0xFF0F172A).copy(alpha = 0.12f)
    val dividerColor = if (isDark) Color.White.copy(alpha = 0.10f) else Color(0xFF0F172A).copy(alpha = 0.09f)
    val confirmColor = when (confirmTone) {
        ConfirmTone.PRIMARY -> MaterialTheme.colorScheme.primary
        ConfirmTone.DANGER -> MaterialTheme.colorScheme.error
        ConfirmTone.DIRECT -> if (isDark) Color(0xFF4ADE80) else HyperOsTokens.Success
    }

    val enterProgress = remember { Animatable(if (reduced) 1f else 0f) }
    LaunchedEffect(Unit) {
        if (!reduced) {
            enterProgress.animateTo(1f, HyperMotionTokens.floatFast(false))
        }
    }

    Dialog(
        onDismissRequest = onDismiss,
        properties = DialogProperties(
            usePlatformDefaultWidth = false,
            decorFitsSystemWindows = false,
        ),
    ) {
        val backdropInteraction = remember { MutableInteractionSource() }
        val cardInteraction = remember { MutableInteractionSource() }
        Box(
            modifier = Modifier
                .fillMaxSize()
                .clickable(
                    interactionSource = backdropInteraction,
                    indication = null,
                    onClick = onDismiss,
                )
                .padding(horizontal = 40.dp),
            contentAlignment = Alignment.Center,
        ) {
            val p = enterProgress.value
            Surface(
                modifier = Modifier
                    .fillMaxWidth()
                    .widthIn(max = 296.dp)
                    .graphicsLayer {
                        alpha = p.coerceIn(0f, 1f)
                        val scale = 0.94f + 0.06f * p
                        scaleX = scale
                        scaleY = scale
                    }
                    .clickable(
                        interactionSource = cardInteraction,
                        indication = null,
                        onClick = {},
                    ),
                shape = RoundedCornerShape(18.dp),
                color = cardBg,
                border = BorderStroke(1.dp, cardBorder),
                shadowElevation = 14.dp,
            ) {
                Column(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalAlignment = Alignment.CenterHorizontally,
                ) {
                    Column(
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(start = 18.dp, end = 18.dp, top = 18.dp, bottom = 15.dp),
                        horizontalAlignment = Alignment.CenterHorizontally,
                    ) {
                        Text(
                            text = title,
                            fontSize = 15.sp,
                            fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.onSurface,
                            textAlign = TextAlign.Center,
                        )
                        Spacer(modifier = Modifier.height(6.dp))
                        Text(
                            text = message,
                            fontSize = 12.5.sp,
                            lineHeight = 18.sp,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                            textAlign = TextAlign.Center,
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }

                    HorizontalDivider(thickness = 1.dp, color = dividerColor)

                    Row(
                        modifier = Modifier
                            .fillMaxWidth()
                            .height(44.dp),
                        verticalAlignment = Alignment.CenterVertically,
                    ) {
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxHeight()
                                .clickable(onClick = onDismiss),
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                text = "取消",
                                fontSize = 14.sp,
                                fontWeight = FontWeight.Medium,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                        Box(
                            modifier = Modifier
                                .width(1.dp)
                                .fillMaxHeight()
                                .background(dividerColor),
                        )
                        Box(
                            modifier = Modifier
                                .weight(1f)
                                .fillMaxHeight()
                                .clickable {
                                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                    onConfirm()
                                },
                            contentAlignment = Alignment.Center,
                        ) {
                            Text(
                                text = confirmText,
                                fontSize = 14.sp,
                                fontWeight = FontWeight.Bold,
                                color = confirmColor,
                            )
                        }
                    }
                }
            }
        }
    }
}

/** 澎湃风浅/深双态毛玻璃悬浮提示条：浅色柔白毛玻璃 + 深色清晰字，深色曜石灰毛玻璃 + 浅白字，支持省电降级。 */
@Composable
fun HyperToastHost(
    hostState: SnackbarHostState,
    modifier: Modifier = Modifier,
    hazeState: HazeState? = null,
) {
    val isDark = LocalHelmDarkTheme.current
    val useBlur = hazeState != null && LocalGlassBlurEnabled.current
    val containerColor = if (useBlur) {
        if (isDark) Color(0xD9202632) else Color(0xE0FFFFFF)
    } else {
        if (isDark) Color(0xF2202632) else Color(0xF7FFFFFF)
    }
    val textColor = if (isDark) HyperOsTokens.TextPrimaryDark else HyperOsTokens.TextPrimaryLight
    val borderColor = if (isDark) Color.White.copy(alpha = 0.14f) else Color(0x1414181F)
    val shadowSpot = if (isDark) Color(0x55000000) else Color(0x1F14181F)

    SnackbarHost(
        hostState = hostState,
        modifier = modifier
            .fillMaxWidth()
            .navigationBarsPadding()
            .padding(start = 24.dp, end = 24.dp, bottom = 86.dp),
    ) { data ->
        val msg = data.visuals.message
        val dotColor = when {
            msg.contains("失败") || msg.contains("错误") || msg.contains("无法") ||
                msg.contains("未运行") || msg.contains("HTTP 5") || msg.contains("HTTP 4") ||
                msg.contains("异常") || msg.contains("超时") ->
                HyperOsTokens.Danger
            msg.contains("已") || msg.contains("完成") || msg.contains("生效") || msg.contains("成功") || msg.contains("有效") ->
                HyperOsTokens.Success
            else -> MaterialTheme.colorScheme.primary
        }
        Box(
            modifier = Modifier.fillMaxWidth(),
            contentAlignment = Alignment.Center,
        ) {
            Box(
                modifier = Modifier
                    .shadow(
                        elevation = if (isDark) 10.dp else 8.dp,
                        shape = HyperPillShape,
                        ambientColor = shadowSpot,
                        spotColor = shadowSpot,
                    )
                    .clip(HyperPillShape)
                    .then(
                        if (useBlur && hazeState != null) {
                            Modifier.hazeEffect(
                                state = hazeState,
                                style = HazeStyle(
                                    backgroundColor = containerColor,
                                    tint = HazeTint(containerColor),
                                    blurRadius = 18.dp,
                                    noiseFactor = 0.03f,
                                ),
                            )
                        } else {
                            Modifier.background(containerColor)
                        },
                    )
                    .border(BorderStroke(1.dp, borderColor), HyperPillShape),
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
                        color = textColor,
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
