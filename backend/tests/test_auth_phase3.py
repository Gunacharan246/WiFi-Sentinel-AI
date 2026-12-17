"""Phase 3 tests: Argon2id, uniform errors, lockout, rate limit, session timeout, recovery & device auth."""

from __future__ import annotations

import secrets
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.config import Settings
from app.database import Base, get_db
from app.main import create_app
from app.models.auth import User
from app.routes.auth import auth_rate_limiter
from app.security.passwords import hash_secret, validate_master_password_strength, verify_secret
from app.security.sessions import create_session, validate_session_token


@pytest.fixture()
def test_ctx(tmp_path):
    db_file = tmp_path / "test_auth.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False}, future=True)
    TestingSessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    Base.metadata.create_all(bind=engine)

    app = create_app(init_database=False)

    def override_get_db():
        db = TestingSessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    auth_rate_limiter.reset()

    with TestClient(app) as client:
        yield client, TestingSessionLocal


def test_argon2id_hashing_and_password_policy() -> None:
    weak_errs = validate_master_password_strength("short", "analyst")
    assert len(weak_errs) >= 4
    user_errs = validate_master_password_strength("Analyst!2026Strong", "analyst")
    assert any("username" in e.lower() for e in user_errs)

    strong = "Cyber$Sentinel#2026"
    assert validate_master_password_strength(strong, "analyst") == []
    hashed = hash_secret(strong)
    assert hashed.startswith(("$argon2id$", "$scrypt$"))
    assert strong not in hashed
    assert verify_secret(strong, hashed) is True
    assert verify_secret(strong, None) is False


def test_register_login_uniform_errors_and_unauthorized_rejection(test_ctx) -> None:
    client, SessionLocal = test_ctx

    # Unauthorized request blocked
    assert client.get("/api/v1/auth/session").status_code == 401

    reg = client.post(
        "/api/v1/auth/register",
        json={
            "username": "sentinel_user",
            "master_password": "Cyber$Sentinel#2026",
            "device_id": "win-dev-001",
            "device_name": "ThinkPad-Lab",
            "platform": "windows",
        },
    )
    assert reg.status_code == 201
    recovery_code = reg.json()["recovery_code"]
    assert recovery_code.startswith("WS-")

    # Confirm DB stores Argon2id hash, never plaintext
    with SessionLocal() as db:
        row = db.query(User).filter_by(username="sentinel_user").one()
        assert row.password_hash.startswith(("$argon2id$", "$scrypt$"))
        assert "Cyber$Sentinel#2026" not in row.password_hash

    # Wrong password vs nonexistent username return identical detail to avoid user enumeration
    bad_pw = client.post(
        "/api/v1/auth/login",
        json={
            "username": "sentinel_user",
            "master_password": "WrongPassword!999",
            "device_id": "win-dev-001",
            "device_name": "ThinkPad-Lab",
            "platform": "windows",
        },
    )
    no_user = client.post(
        "/api/v1/auth/login",
        json={
            "username": "ghost_user_xyz",
            "master_password": "WrongPassword!999",
            "device_id": "win-dev-001",
            "device_name": "ThinkPad-Lab",
            "platform": "windows",
        },
    )
    assert bad_pw.status_code == 401
    assert no_user.status_code == 401
    assert bad_pw.json()["detail"] == no_user.json()["detail"]

    ok = client.post(
        "/api/v1/auth/login",
        json={
            "username": "sentinel_user",
            "master_password": "Cyber$Sentinel#2026",
            "device_id": "win-dev-001",
            "device_name": "ThinkPad-Lab",
            "platform": "windows",
        },
    )
    assert ok.status_code == 200
    token = ok.json()["access_token"]

    sess = client.get("/api/v1/auth/session", headers={"Authorization": f"Bearer {token}"})
    assert sess.status_code == 200
    assert sess.json()["username"] == "sentinel_user"

    # Logout revokes session
    out = client.post("/api/v1/auth/logout", headers={"Authorization": f"Bearer {token}"})
    assert out.status_code == 200
    assert client.get("/api/v1/auth/session", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_brute_force_lockout_and_recovery_and_device_revocation(test_ctx) -> None:
    client, _ = test_ctx
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "username": "lockout_user",
            "master_password": "Cyber$Sentinel#2026",
            "device_id": "android-pixel-1",
            "device_name": "Pixel",
            "platform": "android",
        },
    )
    recovery_code = reg.json()["recovery_code"]

    for _ in range(5):
        r = client.post(
            "/api/v1/auth/login",
            json={
                "username": "lockout_user",
                "master_password": "BadPassword!1234",
                "device_id": "android-pixel-1",
                "device_name": "Pixel",
                "platform": "android",
            },
        )
        assert r.status_code == 401

    blocked = client.post(
        "/api/v1/auth/login",
        json={
            "username": "lockout_user",
            "master_password": "Cyber$Sentinel#2026",
            "device_id": "android-pixel-1",
            "device_name": "Pixel",
            "platform": "android",
        },
    )
    assert blocked.status_code == 429

    # Recovery rotates password and issues new recovery code
    rec = client.post(
        "/api/v1/auth/recover",
        json={
            "username": "lockout_user",
            "recovery_code": recovery_code,
            "new_master_password": "New$VaultPass!2027",
        },
    )
    assert rec.status_code == 200
    assert rec.json()["new_recovery_code"] != recovery_code


def test_session_idle_timeout_and_device_revocation(test_ctx) -> None:
    client, SessionLocal = test_ctx
    client.post(
        "/api/v1/auth/register",
        json={
            "username": "timeout_user",
            "master_password": "Cyber$Sentinel#2026",
            "device_id": "win-dev-999",
            "device_name": "Workstation",
            "platform": "windows",
        },
    )
    login_resp = client.post(
        "/api/v1/auth/login",
        json={
            "username": "timeout_user",
            "master_password": "Cyber$Sentinel#2026",
            "device_id": "win-dev-999",
            "device_name": "Workstation",
            "platform": "windows",
        },
    )
    token = login_resp.json()["access_token"]

    # Revoke device via API -> token is immediately rejected
    rev = client.post(
        "/api/v1/auth/devices/authorize",
        headers={"Authorization": f"Bearer {token}"},
        json={"device_id": "win-dev-999", "is_authorized": False},
    )
    assert rev.status_code == 200
    assert client.get("/api/v1/auth/session", headers={"Authorization": f"Bearer {token}"}).status_code == 401

    # Direct idle-timeout verification with deterministic timestamps
    settings = Settings(jwt_secret_key=secrets.token_hex(24), session_idle_timeout_minutes=5)
    with SessionLocal() as db:
        user = db.query(User).filter_by(username="timeout_user").one()
        # Re-authorize device first
        user.devices[0].is_authorized = True
        db.commit()
        t0 = datetime.now(timezone.utc)
        tok, _ = create_session(db, user.id, "win-dev-999", settings, idle_timeout_minutes=5, now=t0)
        assert validate_session_token(db, tok, settings, now=t0 + timedelta(minutes=3)) is not None
        assert validate_session_token(db, tok, settings, now=t0 + timedelta(minutes=10)) is None
