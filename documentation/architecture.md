# System Architecture — WiFi Sentinel AI

## 1. Overview

WiFi Sentinel AI follows a **modular client-server + local-vault** architecture so the Android client (Kotlin/Jetpack Compose), Windows client (Python/PySide6), FastAPI backend, and scikit-learn AI engine can be developed, tested, and deployed independently.

## 2. Component Responsibilities

1. **Android Application (`android-app/`)**:
   - Native Wi-Fi discovery via `WifiManager` respecting `NEARBY_WIFI_DEVICES` / `ACCESS_FINE_LOCATION` and Android scan throttling.
   - Hardware-backed biometric gating (`BiometricPrompt`) and `AndroidKeyStore` AES-256-GCM key protection.
   - Authorized connection orchestration via `WifiNetworkSpecifier` / `WifiManager.addNetworkSuggestions`.
   - 16 Jetpack Compose screens using the Cyber-Obsidian Material 3 theme.
2. **Windows Desktop Application (`windows-app/`)**:
   - Native Windows Wi-Fi discovery & authorized connection via `netsh wlan` / Windows WLAN interfaces.
   - Local credential vault encrypted with `AES-256-GCM`, master key protected by Windows DPAPI (`CryptProtectData`).
   - 16 PySide6 views matching the shared Cyber-Obsidian design tokens (`design-system/design-tokens.json`).
3. **FastAPI Backend (`backend/`)**:
   - Authentication (`Argon2id`), device authorization, session lifecycle & idle timeout enforcement, login attempt lockout.
   - Deterministic security rule engine + AI/ML inference wrapper.
   - SQLAlchemy relational persistence (`SQLite` by default, PostgreSQL-compatible).
   - Downloadable PDF security report generation without any credential fields.
4. **AI/ML Security Engine (`ai-engine/`)**:
   - Trained exclusively on documented synthetic network feature datasets.
   - Classifies configuration risk (`Low`, `Medium`, `High`, `Critical`), detects synthetic anomalies, outputs 0–100 security scores, feature-based explanations, and actionable hardening recommendations.

## 3. Epistemic Analysis Separation

Every Wi-Fi security assessment explicitly separates:
- **Observed Facts**: Directly read from OS scan APIs (protocol, frequency, channel, RSSI, visible BSSID/SSID).
- **Inferred Risks**: Deterministic + ML risk interpretations derived from observable metadata.
- **Unknown Information**: Router firmware status, client isolation, ISP upstream security, or active evil-twin impersonation that cannot be verified passively.
