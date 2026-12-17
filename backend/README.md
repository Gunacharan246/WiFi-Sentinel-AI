# FastAPI Backend — WiFi Sentinel AI

Shared REST API built with **FastAPI**, **Pydantic v2**, **SQLAlchemy 2.0**, **SQLite**, and **Argon2id** (with stdlib memory-hard `scrypt` fallback on restricted Windows hosts).

## Run Locally

```powershell
cd backend
..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Interactive OpenAPI docs (development mode): `http://127.0.0.1:8000/docs`.
See `backend/deploy/nginx-https.conf` for HTTPS reverse-proxy setup.
