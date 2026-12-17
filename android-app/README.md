# Android App — WiFi Sentinel AI

Primary mobile client built with **Kotlin**, **Jetpack Compose**, **Material 3**, **Android Keystore**, and **BiometricPrompt**.

## Implemented (Phase 2)
- Gradle Kotlin DSL project (`settings.gradle.kts`, `build.gradle.kts`, `gradle/libs.versions.toml`, `app/build.gradle.kts`).
- Cyber-Obsidian Dark & Light Material 3 theme (`core/theme/Color.kt`, `Type.kt`, `Theme.kt`, `Components.kt`).
- Full 16-screen Compose navigation graph (`ui/navigation/Screen.kt`, `SentinelNavGraph.kt`) and screen composables.
- Unit tests (`NavigationAndThemeTest.kt`) — requires Android Studio / Android SDK + JDK 17 or 21 to execute Gradle builds locally.
