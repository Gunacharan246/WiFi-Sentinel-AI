"""Phase 11 integration tests: FastAPI REST routes, SQLAlchemy persistence, PDF download, and security headers."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

BACKEND_ROOT = Path(__file__).resolve().parents[1]
if str(BACKEND_ROOT) not in sys.path:
    sys.path.insert(0, str(BACKEND_ROOT))

from app.database import Base, get_db
from app.main import create_app
from app.routes.auth import auth_rate_limiter


@pytest.fixture()
def api_client(tmp_path):
    db_file = tmp_path / "integration.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False}, future=True)
    SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)
    import app.models.auth  # noqa: F401
    import app.models.network  # noqa: F401
    Base.metadata.create_all(bind=engine)

    app = create_app(init_database=False)

    def override_db():
        db = SessionLocal()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_db
    auth_rate_limiter.reset()
    with TestClient(app) as client:
        yield client


def _register_and_login(client: TestClient, username: str) -> str:
    reg = client.post(
        "/api/v1/auth/register",
        json={
            "username": username,
            "master_password": "Cyber$Sentinel#2026",
            "device_id": f"dev-{username}",
            "device_name": "LabHost",
            "platform": "windows",
        },
    )
    assert reg.status_code == 201
    login = client.post(
        "/api/v1/auth/login",
        json={
            "username": username,
            "master_password": "Cyber$Sentinel#2026",
            "device_id": f"dev-{username}",
            "device_name": "LabHost",
            "platform": "windows",
        },
    )
    assert login.status_code == 200
    return login.json()["access_token"]


def test_full_end_to_end_api_and_security_headers(api_client: TestClient) -> None:
    health = api_client.get("/health")
    assert health.status_code == 200
    assert health.headers["x-content-type-options"] == "nosniff"
    assert health.headers["x-frame-options"] == "DENY"

    token = _register_and_login(api_client, "alice_analyst")
    headers = {"Authorization": f"Bearer {token}"}

    # Unauthenticated access rejected
    assert api_client.get("/api/v1/profile/me").status_code == 401
    assert api_client.get("/api/v1/scans/").status_code == 401

    # Submit scan telemetry
    scans_resp = api_client.post(
        "/api/v1/scans/",
        headers=headers,
        json={
            "networks": [
                {"ssid": "Corp_WPA3", "bssid": "aa:01", "security_protocol": "WPA3", "cipher": "CCMP", "signal_dbm": -50, "frequency_mhz": 5180, "channel": 36},
                {"ssid": "Guest_Open", "bssid": "aa:02", "security_protocol": "Open", "cipher": "None", "signal_dbm": -70, "frequency_mhz": 2412, "channel": 1},
            ]
        },
    )
    assert scans_resp.status_code == 201
    assert len(scans_resp.json()) == 2

    # Profile reflects scan count
    prof = api_client.get("/api/v1/profile/me", headers=headers)
    assert prof.status_code == 200
    assert prof.json()["scan_count"] == 2

    # AI assess & comparison
    ai_resp = api_client.post(
        "/api/v1/ai/assess",
        headers=headers,
        json={
            "network": {"ssid": "Guest_Open", "bssid": "aa:02", "security_protocol": "Open", "cipher": "None", "signal_dbm": -70, "frequency_mhz": 2412, "channel": 1},
            "beacon_interval_ms": 340,
        },
    )
    assert ai_resp.status_code == 200
    assert ai_resp.json()["predicted_risk_level"] == "Critical"
    assert ai_resp.json()["is_anomaly"] is True

    # Reference-only authorized network (raw password rejected by pattern or not accepted)
    ref_ok = api_client.post(
        "/api/v1/authorized-networks/",
        headers=headers,
        json={
            "ssid": "Corp_WPA3",
            "security_type": "WPA3",
            "encrypted_credential_reference": "vault-ref-uuid-1234",
        },
    )
    assert ref_ok.status_code == 201

    # Generate report & download PDF
    rep = api_client.post(
        "/api/v1/reports/generate",
        headers=headers,
        json={
            "networks": [
                {"ssid": "Corp_WPA3", "bssid": "aa:01", "security_protocol": "WPA3", "cipher": "CCMP", "signal_dbm": -50, "frequency_mhz": 5180, "channel": 36}
            ],
            "scan_id": scans_resp.json()[0]["id"],
        },
    )
    assert rep.status_code == 201
    rep_id = rep.json()["id"]

    pdf = api_client.get(f"/api/v1/reports/{rep_id}/pdf", headers=headers)
    assert pdf.status_code == 200
    assert pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF-1.4")

    # Cross-user isolation: second user cannot download user 1's PDF report
    bob_token = _register_and_login(api_client, "bob_analyst")
    bob_pdf = api_client.get(f"/api/v1/reports/{rep_id}/pdf", headers={"Authorization": f"Bearer {bob_token}"})
    assert bob_pdf.status_code == 404

    # Audit events logged
    events = api_client.get("/api/v1/profile/events", headers=headers)
    assert events.status_code == 200
    event_types = {e["event_type"] for e in events.json()}
    assert {"USER_REGISTERED", "LOGIN_SUCCESS", "SCAN_RECORDED", "REPORT_GENERATED", "REPORT_PDF_DOWNLOADED"}.issubset(event_types)
