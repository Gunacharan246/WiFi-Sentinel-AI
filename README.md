# WiFi Sentinel AI

> **Advanced AI-Powered Wi-Fi Cybersecurity, Protection & Education Platform**

WiFi Sentinel AI is a modular, ethical cybersecurity platform built for authorized Wi-Fi network discovery, protocol security analysis, AI-assisted configuration risk assessment, encrypted local credential management, biometric-protected access, PDF reporting, and interactive cybersecurity learning.

---

## Ethical & Legal Notice

This project is designed strictly for **authorized, defensive, and educational cybersecurity use**:
- Never performs password cracking, brute-force attacks, handshake interception, or authentication bypass.
- Never retrieves or exports credentials belonging to other networks or users.
- Connections require explicit user confirmation and user-provided authorized credentials.
- All Cybersecurity Education Lab scenarios and AI training datasets use fictional networks and synthetic data.

---

## Platform Architecture

| Component | Stack | Responsibility |
|---|---|---|
| **Android App (Primary)** | Kotlin, Jetpack Compose, Material 3, Android Keystore, `BiometricPrompt` | Native Wi-Fi discovery, biometric auth, AES-256-GCM credential vault, 16-screen UI |
| **Windows App (Secondary)** | Python 3.11, PySide6, Windows DPAPI + AES-256-GCM, `netsh wlan` HAL | Desktop dashboard, live Windows Wi-Fi discovery, authorized connections, PDF export |
| **Backend API** | FastAPI, Pydantic v2, SQLAlchemy, SQLite, Argon2id | Auth, session/device management, security analysis, PDF reporting, audit logs |
| **AI/ML Security Engine** | scikit-learn, pandas, numpy, matplotlib | Synthetic risk classification, anomaly detection, 0–100 scoring, recommendations |

---

## Key Capabilities

1. **Multi-Layer Authentication**: Argon2id master password, Android `BiometricPrompt` / OS biometric support, session timeouts, auto-lock, rate limiting, and attempt monitoring.
2. **Native Wi-Fi Discovery**: OS-compliant scanning displaying SSID, permitted BSSID, RSSI, frequency, channel, security protocol, and status.
3. **Security Analysis & AI Engine**: Separates *observed facts*, *inferred risks*, and *unknown information*; computes 0–100 security scores and risk levels (`Low`, `Medium`, `High`, `Critical`).
4. **Encrypted Credential Vault**: Device-local `AES-256-GCM` vault (Android Keystore / Windows DPAPI) with re-authentication before reveal and zero backend/log/report exposure.
5. **Cybersecurity Education Lab**: 8 interactive modules (Wi-Fi fundamentals, WPA2 vs WPA3, encryption, local password-strength analysis, router hardening, authentication, risks, simulated scenarios).
6. **PDF Security Reports**: Downloadable security assessment summaries without any passwords or sensitive secrets.

---

## Repository Structure

```text
WiFi-Sentinel-AI/
├── android-app/        # Kotlin + Jetpack Compose Android application
├── windows-app/        # Python + PySide6 Windows desktop application
├── backend/            # FastAPI REST API + SQLAlchemy database + PDF reports
├── ai-engine/          # Synthetic datasets, training, evaluation, saved models
├── design-system/      # Shared Cyber-Obsidian UI tokens (Dark & Light themes)
├── documentation/      # Architecture, database, security, ethics, install guides
├── scripts/            # Secret scanning and QA utilities
└── screenshots/        # Implemented application screenshots
```

---

## Documentation Index

- [Project Abstract & Objectives](documentation/abstract-and-objectives.md)
- [System Architecture](documentation/architecture.md)
- [Database Design](documentation/database.md)
- [Security & Threat Model](documentation/security.md)
- [Ethical-Use Policy](documentation/ethical-use-policy.md)
- [Installation Guide](documentation/installation.md)
- [Testing Guide](documentation/testing.md)
- [Future Enhancements](documentation/future-enhancements.md)

---

## Secret Scanning Before Push

```powershell
python scripts/secret_scan.py
```

## License

Licensed under the [MIT License](LICENSE).
