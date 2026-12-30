package com.surfing.app.core.designsystem

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.runtime.CompositionLocalProvider
import androidx.compose.ui.graphics.Color

/**
 * 方案 A（澎湃 OS 4 原生极简卡片风）Design Tokens，对齐 `prototype-a-hyperos.html`。
 */
object HyperOsTokens {
    val AccentLight = Color(0xFF0D84FF)
    val AccentDark = Color(0xFF3B9EFF)

    val BackgroundLight = Color(0xFFF4F6F9)
    val SurfaceLight = Color(0xFFFFFFFF)
    val SurfaceVariantLight = Color(0xFFEEF2F7)
    val TextPrimaryLight = Color(0xFF14181F)
    val TextSecondaryLight = Color(0xFF687385)

    val BackgroundDark = Color(0xFF0E1116)
    val SurfaceDark = Color(0xFF191D25)
    val SurfaceVariantDark = Color(0xFF232934)
    val TextPrimaryDark = Color(0xFFF2F5FA)
    val TextSecondaryDark = Color(0xFF98A2B3)

    val Success = Color(0xFF16B364)
    val Warning = Color(0xFFF59E0B)
    val Danger = Color(0xFFEF4444)
}

private val HyperOsLightColors = lightColorScheme(
    primary = HyperOsTokens.AccentLight,
    onPrimary = Color.White,
    primaryContainer = Color(0x1F0D84FF),
    onPrimaryContainer = HyperOsTokens.AccentLight,
    background = HyperOsTokens.BackgroundLight,
    onBackground = HyperOsTokens.TextPrimaryLight,
    surface = HyperOsTokens.SurfaceLight,
    onSurface = HyperOsTokens.TextPrimaryLight,
    surfaceVariant = HyperOsTokens.SurfaceVariantLight,
    onSurfaceVariant = HyperOsTokens.TextSecondaryLight,
    surfaceContainerLowest = Color(0xFFFFFFFF),
    surfaceContainerLow = Color(0xFFF8FAFC),
    surfaceContainer = Color(0xFFF4F6F9),
    surfaceContainerHigh = Color(0xFFFFFFFF),
    surfaceContainerHighest = Color(0xFFEEF2F7),
    outline = Color(0x2614181F),
    outlineVariant = Color(0x1214181F),
    error = HyperOsTokens.Danger,
    onError = Color.White,
)

private val HyperOsDarkColors = darkColorScheme(
    primary = HyperOsTokens.AccentDark,
    onPrimary = Color.White,
    primaryContainer = Color(0x293B9EFF),
    onPrimaryContainer = HyperOsTokens.AccentDark,
    background = HyperOsTokens.BackgroundDark,
    onBackground = HyperOsTokens.TextPrimaryDark,
    surface = HyperOsTokens.SurfaceDark,
    onSurface = HyperOsTokens.TextPrimaryDark,
    surfaceVariant = HyperOsTokens.SurfaceVariantDark,
    onSurfaceVariant = HyperOsTokens.TextSecondaryDark,
    surfaceContainerLowest = Color(0xFF0E1116),
    surfaceContainerLow = Color(0xFF151922),
    surfaceContainer = Color(0xFF191D25),
    surfaceContainerHigh = Color(0xFF1E2430),
    surfaceContainerHighest = Color(0xFF262D3B),
    outline = Color(0x33FFFFFF),
    outlineVariant = Color(0x14FFFFFF),
    error = Color(0xFFF87171),
    onError = Color.Black,
)

@Composable
fun SurfingTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit,
) {
    val motionPolicy = rememberSystemMotionPolicy()
    CompositionLocalProvider(
        LocalSurfingDarkTheme provides darkTheme,
        LocalMotionReduced provides motionPolicy.reducedMotion,
        LocalGlassBlurEnabled provides motionPolicy.enableGlassBlur,
    ) {
        MaterialTheme(
            colorScheme = if (darkTheme) HyperOsDarkColors else HyperOsLightColors,
            content = content,
        )
    }
}
