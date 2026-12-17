# Installation & Setup Guide — WiFi Sentinel AI

## 1. Prerequisites

- **Python 3.11+** (verified on Python 3.11.9)
- **Git 2.40+**
- **Windows 10/11 Wi-Fi Adapter** (for live Windows discovery and connection testing)
- **Android Studio + Android SDK (API 35) + JDK 17 or 21** (to compile and run `android-app/`)

## 2. Local Environment Setup (Backend, AI Engine & Windows App)

```powershell
# 1. Clone your private repository and enter root
Copy-Item .env.example .env
# Edit .env and set a random JWT_SECRET_KEY before running in production

# 2. Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 3. Install dependencies
pip install -r backend/requirements.txt
pip install -r windows-app/requirements.txt
pip install -r ai-engine/requirements.txt
```

## 3. Generate Synthetic Dataset & Train AI Models

```powershell
.\.venv\Scripts\python.exe ai-engine/datasets/generate_synthetic_dataset.py
.\.venv\Scripts\python.exe ai-engine/training/train_models.py
.\.venv\Scripts\python.exe ai-engine/evaluation/evaluate.py
```

## 4. Run FastAPI Backend

```powershell
cd backend
..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

For HTTPS deployment behind Nginx, see `backend/deploy/nginx-https.conf`.

## 5. Run Windows Desktop Application

```powershell
.\.venv\Scripts\python.exe windows-app/src/main.py
```

## 6. Open & Build Android Application

1. Open `android-app/` in **Android Studio**.
2. Ensure Gradle uses **JDK 17** or **JDK 21** (`Settings -> Build, Execution, Deployment -> Build Tools -> Gradle`).
3. Sync Gradle and run on an Android 10+ (API 29+) emulator or physical device.
