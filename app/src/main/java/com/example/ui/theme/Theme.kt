package com.example.ui.theme

import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Shapes
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.unit.dp

private val CipherRelayDarkColorScheme = darkColorScheme(
    primary = ElectricCyan,
    onPrimary = ObsidianVoid,
    primaryContainer = DeepCyanContainer,
    onPrimaryContainer = SoftCyan,
    secondary = VerifiedEmerald,
    onSecondary = ObsidianVoid,
    secondaryContainer = DeepEmeraldContainer,
    onSecondaryContainer = VerifiedEmerald,
    tertiary = AmberWarning,
    onTertiary = ObsidianVoid,
    tertiaryContainer = DeepAmberContainer,
    onTertiaryContainer = AmberWarning,
    error = CrimsonAlert,
    onError = ObsidianVoid,
    errorContainer = DeepCrimsonContainer,
    onErrorContainer = CrimsonAlert,
    background = ObsidianVoid,
    onBackground = TitaniumText,
    surface = ObsidianSurface,
    onSurface = TitaniumText,
    surfaceVariant = CarbonSurface,
    onSurfaceVariant = MutedSteelText,
    surfaceContainerLowest = ObsidianVoid,
    surfaceContainerLow = ObsidianSurface,
    surfaceContainer = CarbonSurface,
    surfaceContainerHigh = MachinedSlate,
    surfaceContainerHighest = SteelBorder,
    outline = SubtleSteelText,
    outlineVariant = SteelBorder
)

val CipherRelayShapes = Shapes(
    extraSmall = RoundedCornerShape(8.dp),
    small = RoundedCornerShape(12.dp),
    medium = RoundedCornerShape(16.dp),
    large = RoundedCornerShape(22.dp),
    extraLarge = RoundedCornerShape(28.dp)
)

@Composable
fun CipherRelayTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = CipherRelayDarkColorScheme,
        typography = AppTypography,
        shapes = CipherRelayShapes,
        content = content
    )
}
