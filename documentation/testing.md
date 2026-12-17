# Testing Guide — WiFi Sentinel AI

## 1. Python Test Suite (Backend + Windows Desktop + AI Engine)

Run all unit, integration, API, database, auth, encryption, discovery, education lab, and UI tests:

```powershell
$env:QT_QPA_PLATFORM="offscreen"
.\.venv\Scripts\python.exe -m pytest backend/tests windows-app/tests -v
```

### Coverage Breakdown
- **Authentication & Sessions**: `backend/tests/test_auth_phase3.py`, `windows-app/tests/test_auth_and_session.py` (password policy, Argon2id/scrypt hashing, uniform errors, brute-force lockout, recovery, device revocation, biometric fallback, inactivity auto-lock).
- **Wi-Fi Discovery & Analysis**: `windows-app/tests/test_wifi_discovery.py`, `backend/tests/test_security_analyzer.py`, `windows-app/tests/test_security_analyzer_ui.py`.
- **AI/ML Engine**: `backend/tests/test_ai_engine.py` (synthetic dataset validation, train/save/load/evaluate metrics, anomaly inference, disclaimer).
- **Authorized Connection Manager**: `windows-app/tests/test_connection_manager.py` (confirmation enforcement, XML escaping, zero OS key extraction).
- **Encrypted Vault**: `windows-app/tests/test_password_vault.py` (AES-256-GCM + DPAPI, tamper rejection, re-auth, auto-lock, zero disk/log leakage, clipboard auto-clear).
- **Education Lab & PDF Reports**: `windows-app/tests/test_education_lab.py`, `backend/tests/test_pdf_reports.py`, `windows-app/tests/test_dashboard_and_reports.py`.
- **Full API & Client Integration**: `backend/tests/test_api_integration.py`, `windows-app/tests/test_api_client.py`.

## 2. Secret Scanner Tests

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s scripts -p "test_*.py" -v
.\.venv\Scripts\python.exe scripts/secret_scan.py
```

## 3. Android Unit Tests

Open `android-app/` in Android Studio (with Android SDK + JDK 17 or 21 configured) and run:

```powershell
.\gradlew.bat testDebugUnitTest
```
