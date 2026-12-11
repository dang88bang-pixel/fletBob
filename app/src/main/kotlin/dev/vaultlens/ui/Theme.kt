package dev.vaultlens.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val DarkColors = darkColorScheme(
    primary = Color(0xFF6FD3C7),
    onPrimary = Color(0xFF00201C),
    primaryContainer = Color(0xFF00443D),
    onPrimaryContainer = Color(0xFF8FF0E3),
    secondary = Color(0xFFB4CCC5),
    background = Color(0xFF0B0F14),
    onBackground = Color(0xFFE2E8E6),
    surface = Color(0xFF121820),
    onSurface = Color(0xFFE2E8E6),
    surfaceVariant = Color(0xFF1B242E),
    onSurfaceVariant = Color(0xFFBCC9C4),
    error = Color(0xFFFFB4AB),
    onError = Color(0xFF690005)
)

private val LightColors = lightColorScheme(
    primary = Color(0xFF00695F),
    onPrimary = Color(0xFFFFFFFF),
    secondary = Color(0xFF4A635D),
    background = Color(0xFFF7FAF8),
    surface = Color(0xFFFFFFFF),
    error = Color(0xFFBA1A1A)
)

@Composable
fun VaultLensTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        content = content
    )
}
