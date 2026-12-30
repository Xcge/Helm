package com.surfing.app.core.designsystem

import android.app.ActivityManager
import android.content.Context
import android.os.PowerManager
import android.provider.Settings
import androidx.compose.animation.core.FastOutSlowInEasing
import androidx.compose.animation.core.FiniteAnimationSpec
import androidx.compose.animation.core.LinearOutSlowInEasing
import androidx.compose.animation.core.snap
import androidx.compose.animation.core.spring
import androidx.compose.animation.core.tween
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.runtime.staticCompositionLocalOf
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.IntOffset
import androidx.compose.ui.unit.IntSize
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner

/** 当前生效的主题是否为深色（兼容用户点击右上角 ◐ 手动切换）。 */
val LocalSurfingDarkTheme = staticCompositionLocalOf { false }

/** 是否处于无障碍「移除动画」或省电模式降级态。 */
val LocalMotionReduced = staticCompositionLocalOf { false }

/** 是否启用实时 Backdrop 毛玻璃（省电 / 低内存 / 移除动画时自动降级为高透纯色玻璃）。 */
val LocalGlassBlurEnabled = staticCompositionLocalOf { true }

data class SystemMotionPolicy(
    val reducedMotion: Boolean,
    val enableGlassBlur: Boolean,
)

private fun readSystemMotionPolicy(context: Context): SystemMotionPolicy {
    val animatorScale = runCatching {
        Settings.Global.getFloat(
            context.contentResolver,
            Settings.Global.ANIMATOR_DURATION_SCALE,
            1f,
        )
    }.getOrDefault(1f)
    val animatorDisabled = animatorScale == 0f
    val isPowerSave = runCatching {
        context.getSystemService(PowerManager::class.java)?.isPowerSaveMode == true
    }.getOrDefault(false)
    val isLowRam = runCatching {
        context.getSystemService(ActivityManager::class.java)?.isLowRamDevice == true
    }.getOrDefault(false)

    val reduced = animatorDisabled || isPowerSave
    val blur = !isPowerSave && !isLowRam && !animatorDisabled
    return SystemMotionPolicy(
        reducedMotion = reduced,
        enableGlassBlur = blur,
    )
}

/** 跟随前后台生命周期实时读取无障碍动画缩放、省电模式与低内存设备标志。 */
@Composable
fun rememberSystemMotionPolicy(): SystemMotionPolicy {
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    var policy by remember(context) { mutableStateOf(readSystemMotionPolicy(context)) }

    DisposableEffect(lifecycleOwner, context) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                policy = readSystemMotionPolicy(context)
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
    }
    return policy
}

/**
 * 全局 120Hz 物理动效 Token（澎湃 OS 4 克制阻尼弹簧体系）：
 * 所有组件统一引用此处常量，并在无障碍「移除动画」或省电模式时自动降级为 `snap()`。
 */
object HyperMotionTokens {
    val NavSpringDp: FiniteAnimationSpec<Dp> = spring(
        dampingRatio = 0.78f,
        stiffness = 480f,
    )

    val MicroBounceFloat: FiniteAnimationSpec<Float> = spring(
        dampingRatio = 0.62f,
        stiffness = 550f,
    )

    val ExpandSpringSize: FiniteAnimationSpec<IntSize> = spring(
        dampingRatio = 0.85f,
        stiffness = 420f,
    )

    val TabSlideIntOffset: FiniteAnimationSpec<IntOffset> = tween(
        durationMillis = 220,
        easing = FastOutSlowInEasing,
    )

    val TabFadeIn: FiniteAnimationSpec<Float> = tween(
        durationMillis = 220,
        easing = FastOutSlowInEasing,
    )

    val TabFadeOut: FiniteAnimationSpec<Float> = tween(
        durationMillis = 140,
        easing = LinearOutSlowInEasing,
    )

    val ColorFast: FiniteAnimationSpec<Color> = tween(
        durationMillis = 160,
        easing = LinearOutSlowInEasing,
    )

    val FloatFast: FiniteAnimationSpec<Float> = tween(
        durationMillis = 180,
        easing = FastOutSlowInEasing,
    )

    val ListItemPlacement: FiniteAnimationSpec<IntOffset> = spring(
        dampingRatio = 0.85f,
        stiffness = 520f,
    )

    fun navSpringDp(reduced: Boolean): FiniteAnimationSpec<Dp> =
        if (reduced) snap() else NavSpringDp

    fun microBounceFloat(reduced: Boolean): FiniteAnimationSpec<Float> =
        if (reduced) snap() else MicroBounceFloat

    fun expandSpringSize(reduced: Boolean): FiniteAnimationSpec<IntSize> =
        if (reduced) snap() else ExpandSpringSize

    fun tabSlideOffset(reduced: Boolean): FiniteAnimationSpec<IntOffset> =
        if (reduced) snap() else TabSlideIntOffset

    fun tabFadeIn(reduced: Boolean): FiniteAnimationSpec<Float> =
        if (reduced) snap() else TabFadeIn

    fun tabFadeOut(reduced: Boolean): FiniteAnimationSpec<Float> =
        if (reduced) snap() else TabFadeOut

    fun colorFast(reduced: Boolean): FiniteAnimationSpec<Color> =
        if (reduced) snap() else ColorFast

    fun floatFast(reduced: Boolean): FiniteAnimationSpec<Float> =
        if (reduced) snap() else FloatFast

    fun listItemPlacement(reduced: Boolean): FiniteAnimationSpec<IntOffset> =
        if (reduced) snap() else ListItemPlacement
}
