package com.surfing.app.core.designsystem

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateDpAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.interaction.MutableInteractionSource
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.BoxWithConstraints
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxHeight
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.navigationBarsPadding
import androidx.compose.foundation.layout.offset
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.remember
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.draw.shadow
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.hapticfeedback.HapticFeedbackType
import androidx.compose.ui.platform.LocalHapticFeedback
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import dev.chrisbanes.haze.HazeState
import dev.chrisbanes.haze.HazeStyle
import dev.chrisbanes.haze.HazeTint
import dev.chrisbanes.haze.hazeEffect

data class FloatingNavItem<T>(
    val value: T,
    val label: String,
    val glyph: String,
)

/**
 * 悬浮毛玻璃底部胶囊导航（参考 HyperTool SwitchView 药丸几何 + Haze 实时穿透模糊）：
 * - 120Hz 优化：滑块位移延后至 Layout 阶段，图标缩放延后至 GraphicsLayer Draw 阶段，零逐帧重组合；
 * - 省电模式 / 低内存设备 / 无障碍「移除动画」自动降级为高透纯色玻璃 + 1dp 顶部高光描边。
 */
@Composable
fun <T> FloatingGlassNavBar(
    items: List<FloatingNavItem<T>>,
    selected: T,
    hazeState: HazeState,
    onSelect: (T) -> Unit,
    modifier: Modifier = Modifier,
    enableBlurOverride: Boolean = true,
) {
    if (items.isEmpty()) return

    val isDark = LocalSurfingDarkTheme.current
    val reduced = LocalMotionReduced.current
    val enableBlur = LocalGlassBlurEnabled.current && enableBlurOverride
    val haptic = LocalHapticFeedback.current
    val selectedIndex = items.indexOfFirst { it.value == selected }.coerceAtLeast(0)

    val containerBg = if (enableBlur) {
        if (isDark) Color(0xCC1C212B) else Color(0xD6FFFFFF)
    } else {
        if (isDark) Color(0xEB1C212B) else Color(0xF2FFFFFF)
    }
    val borderBrush = remember(isDark) {
        Brush.verticalGradient(
            colors = if (isDark) {
                listOf(Color.White.copy(alpha = 0.20f), Color.White.copy(alpha = 0.04f))
            } else {
                listOf(Color.White.copy(alpha = 0.90f), Color(0xFF14181F).copy(alpha = 0.08f))
            },
        )
    }
    val indicatorColor = MaterialTheme.colorScheme.primary.copy(alpha = if (isDark) 0.22f else 0.12f)
    val shadowSpot = if (isDark) Color(0x55000000) else Color(0x1814181F)

    Box(
        modifier = modifier
            .fillMaxWidth()
            .navigationBarsPadding()
            .padding(horizontal = 16.dp, vertical = 12.dp),
        contentAlignment = Alignment.Center,
    ) {
        BoxWithConstraints(
            modifier = Modifier
                .fillMaxWidth()
                .height(60.dp)
                .shadow(
                    elevation = if (isDark) 12.dp else 10.dp,
                    shape = CircleShape,
                    ambientColor = shadowSpot,
                    spotColor = shadowSpot,
                )
                .clip(CircleShape)
                .then(
                    if (enableBlur) {
                        Modifier.hazeEffect(
                            state = hazeState,
                            style = HazeStyle(
                                backgroundColor = containerBg,
                                tint = HazeTint(containerBg),
                                blurRadius = 22.dp,
                                noiseFactor = 0.04f,
                            ),
                        )
                    } else {
                        Modifier.background(containerBg)
                    },
                )
                .border(BorderStroke(1.dp, borderBrush), CircleShape)
                .padding(horizontal = 5.dp, vertical = 5.dp),
        ) {
            val slotWidth = maxWidth / items.size
            val indicatorOffset by animateDpAsState(
                targetValue = slotWidth * selectedIndex,
                animationSpec = HyperMotionTokens.navSpringDp(reduced),
                label = "nav_indicator_x",
            )

            // 底层柔光弹性滑块（严禁加 elevation 防 HyperOS 渲染发黑）
            Box(
                modifier = Modifier
                    .offset { IntOffset(indicatorOffset.roundToPx(), 0) }
                    .width(slotWidth)
                    .fillMaxHeight()
                    .clip(CircleShape)
                    .background(indicatorColor),
            )

            // 顶层等宽 Tab
            Row(modifier = Modifier.fillMaxSize()) {
                items.forEach { item ->
                    val active = item.value == selected
                    val iconScale by animateFloatAsState(
                        targetValue = if (active) 1.08f else 1.0f,
                        animationSpec = HyperMotionTokens.microBounceFloat(reduced),
                        label = "nav_icon_scale_${item.label}",
                    )
                    val contentColor by animateColorAsState(
                        targetValue = if (active) {
                            MaterialTheme.colorScheme.primary
                        } else {
                            MaterialTheme.colorScheme.onSurfaceVariant
                        },
                        animationSpec = HyperMotionTokens.colorFast(reduced),
                        label = "nav_color_${item.label}",
                    )
                    val interactionSource = remember { MutableInteractionSource() }

                    Column(
                        modifier = Modifier
                            .weight(1f)
                            .fillMaxHeight()
                            .clip(CircleShape)
                            .clickable(
                                interactionSource = interactionSource,
                                indication = null,
                            ) {
                                if (!active) {
                                    haptic.performHapticFeedback(HapticFeedbackType.TextHandleMove)
                                    onSelect(item.value)
                                }
                            },
                        horizontalAlignment = Alignment.CenterHorizontally,
                        verticalArrangement = Arrangement.Center,
                    ) {
                        Text(
                            text = item.glyph,
                            fontSize = 18.sp,
                            color = contentColor,
                            modifier = Modifier.graphicsLayer {
                                scaleX = iconScale
                                scaleY = iconScale
                            },
                        )
                        Text(
                            text = item.label,
                            fontSize = 11.sp,
                            fontWeight = if (active) FontWeight.Bold else FontWeight.Medium,
                            color = contentColor,
                        )
                    }
                }
            }
        }
    }
}
