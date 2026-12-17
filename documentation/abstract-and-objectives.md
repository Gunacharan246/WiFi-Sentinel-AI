# Project Abstract, Problem Statement & Objectives — WiFi Sentinel AI

## 1. Project Abstract

**WiFi Sentinel AI** is a cross-platform, ethical Wi-Fi cybersecurity, local credential protection, and educational platform built for Android (Kotlin/Jetpack Compose), Windows (Python/PySide6), and a shared FastAPI + SQLAlchemy backend integrated with a synthetic-trained AI/ML risk assessment engine. The platform enables authorized users to discover nearby wireless networks via native OS interfaces, evaluate observable protocol security configurations on a 0–100 scale, separate observed facts from inferred risks and passive unknowns, store authorized Wi-Fi credentials locally in an `AES-256-GCM` vault backed by hardware/OS key protection (`AndroidKeyStore` and Windows DPAPI), authenticate via biometrics and memory-hard hashing, practice wireless defense in an interactive Cybersecurity Education Lab, and export sanitized PDF security assessment reports.

## 2. Problem Statement

Everyday users and students frequently connect to public or misconfigured Wi-Fi networks without understanding protocol risks (such as Open networks, deprecated WEP/TKIP ciphers, or weak PSKs), while reusing weak passwords or storing network credentials insecurely. Conversely, many wireless security tools focus on offensive exploitation rather than defensive auditing, clear risk explanation, credential isolation, and ethical learning.

## 3. Project Objectives

1. Provide **OS-compliant native Wi-Fi discovery** on Android and Windows without bypassing permissions or scan throttling.
2. Deliver **transparent security scoring (0–100)** and risk classification (`Low`, `Medium`, `High`, `Critical`) that explicitly distinguishes observed facts, inferred risks, and unknown router state.
3. Implement an **AI/ML risk and anomaly engine** trained exclusively on documented synthetic telemetry with reproducible evaluation metrics.
4. Enforce **zero-leakage credential management** via device-local `AES-256-GCM` + `AndroidKeyStore` / Windows DPAPI and multi-layer authentication (`Argon2id`/`scrypt`, `BiometricPrompt`, lockout, auto-lock).
5. Offer an **interactive Cybersecurity Education Lab** using strictly fictional networks and local password-entropy testing.
6. Export **sanitized PDF security reports** containing zero passwords or secrets.

## 4. Technology Stack

- **Android (Primary)**: Kotlin, Jetpack Compose, Material 3, AndroidX BiometricPrompt, AndroidKeyStore, Retrofit/OkHttp, PdfDocument.
- **Windows (Secondary)**: Python 3.11, PySide6 (Qt6), `cryptography` (AES-256-GCM), Windows DPAPI, `netsh wlan`, `httpx`, `QPdfWriter`.
- **Backend**: Python, FastAPI, Pydantic v2, SQLAlchemy 2.0, SQLite (PostgreSQL-ready), `argon2-cffi` + `scrypt` fallback, PyJWT.
- **AI/ML**: scikit-learn / pure-Python Random Forest & anomaly fallback, pandas, numpy, matplotlib, joblib.
