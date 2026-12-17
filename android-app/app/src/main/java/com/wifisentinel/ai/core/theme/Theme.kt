package com.wifisentinel.ai.core.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable

private val DarkColorScheme = darkColorScheme(
    primary = CyberColors.DarkPrimary,
    onPrimary = CyberColors.DarkOnPrimary,
    secondary = CyberColors.DarkAccent,
    onSecondary = CyberColors.DarkOnAccent,
    background = CyberColors.DarkBackground,
    onBackground = CyberColors.DarkTextPrimary,
    surface = CyberColors.DarkSurface,
    onSurface = CyberColors.DarkTextPrimary,
    surfaceVariant = CyberColors.DarkSurfaceElevated,
    onSurfaceVariant = CyberColors.DarkTextSecondary,
    outline = CyberColors.DarkBorder,
    error = CyberColors.RiskCritical
)

private val LightColorScheme = lightColorScheme(
    primary = CyberColors.LightPrimary,
    onPrimary = CyberColors.LightOnPrimary,
    secondary = CyberColors.LightAccent,
    onSecondary = CyberColors.LightOnPrimary,
    background = CyberColors.LightBackground,
    onBackground = CyberColors.LightTextPrimary,
    surface = CyberColors.LightSurface,
    onSurface = CyberColors.LightTextPrimary,
    surfaceVariant = CyberColors.LightSurfaceElevated,
    onSurfaceVariant = CyberColors.LightTextSecondary,
    outline = CyberColors.LightBorder,
    error = CyberColors.RiskCritical
)

@Composable
fun WifiSentinelTheme(
    darkTheme: Boolean = true,
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColorScheme else LightColorScheme,
        typography = CyberTypography,
        content = content
    )
}
