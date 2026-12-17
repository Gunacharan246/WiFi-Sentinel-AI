# WiFi Sentinel AI

> **Advanced AI-Powered Wi-Fi Cybersecurity, Protection & Education Platform**

WiFi Sentinel AI is a modular, ethical cybersecurity platform built for authorized Wi-Fi network discovery, protocol security analysis, AI-assisted configuration risk assessment, encrypted local credential management, biometric-protected access, interactive cybersecurity education, and downloadable PDF security reporting.

---

## Ethical & Legal Notice

This project is designed strictly for **authorized, defensive, and educational cybersecurity use**:
- Never performs password cracking, brute-force attacks, handshake interception, or authentication bypass.
- Never retrieves or exports credentials belonging to other networks or users.
- Connections require explicit user confirmation and manually supplied or vaulted authorized credentials.
- All Cybersecurity Education Lab scenarios and AI training datasets use fictional networks and synthetic data.

---

## Implemented Screenshots

| Secure Login | Security Dashboard |
|---|---|
| ![Login Screen](screenshots/01_login_screen.png) | ![Dashboard Dark](screenshots/02_dashboard_dark.png) |

| Wi-Fi Discovery | AI Security Analysis |
|---|---|
| ![Wi-Fi Discovery](screenshots/03_wifi_discovery.png) | ![AI Security Analysis](screenshots/04_ai_analysis_comparison.png) |

| Education Lab | PDF Security Reports |
|---|---|
| ![Education Lab](screenshots/05_education_lab.png) | ![Security Reports](screenshots/06_security_reports.png) |

---

## Platform Architecture

| Component | Stack | Responsibility |
|---|---|---|
| **Android App (Primary)** | Kotlin, Jetpack Compose, Material 3, AndroidKeyStore, `BiometricPrompt`, `WifiNetworkSpecifier`, `PdfDocument` | Native Wi-Fi discovery, biometric auth, AES-256-GCM vault, 16-screen UI |
| **Windows App (Secondary)** | Python 3.11, PySide6, Windows DPAPI + AES-256-GCM, `netsh wlan`, `httpx`, `QPdfWriter` | Desktop dashboard, live Windows Wi-Fi discovery, authorized connections, PDF export |
| **Backend API** | FastAPI, Pydantic v2, SQLAlchemy 2.0, SQLite, Argon2id (with stdlib `scrypt` fallback) | Auth, session/device management, security analysis, PDF reporting, audit logs |
| **AI/ML Security Engine** | scikit-learn / pure-Python Random Forest & anomaly fallback, pandas, numpy, matplotlib, joblib | Synthetic risk classification (92.5% test accuracy), anomaly detection, 0–100 scoring |

---

## Documentation Index

- [Project Abstract, Problem Statement & Objectives](documentation/abstract-and-objectives.md)
- [System Architecture](documentation/architecture.md)
- [Database Design](documentation/database.md)
- [REST API Reference](documentation/api.md)
- [Security & Threat Model](documentation/security.md)
- [Ethical-Use Policy](documentation/ethical-use-policy.md)
- [Installation Guide](documentation/installation.md)
- [Testing Guide](documentation/testing.md)
- [Future Enhancements](documentation/future-enhancements.md)

---

## Quick Verification

```powershell
# Run Python unit, integration, API, security, and UI tests
$env:QT_QPA_PLATFORM="offscreen"
.\.venv\Scripts\python.exe -m pytest backend/tests windows-app/tests -v

# Scan repository for exposed secrets before pushing
.\.venv\Scripts\python.exe scripts/secret_scan.py
```

## License

Licensed under the [MIT License](LICENSE).
