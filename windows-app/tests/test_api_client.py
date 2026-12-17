"""Phase 11 tests: Windows SentinelApiClient communicating with FastAPI backend."""

from __future__ import annotations

import sys
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

PROJECT_ROOT = Path(__file__).resolve().parents[2]
BACKEND_ROOT = PROJECT_ROOT / "backend"
WIN_SRC = PROJECT_ROOT / "windows-app" / "src"
for p in (BACKEND_ROOT, WIN_SRC):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

from api.client import SentinelApiClient
from app.database import Base, get_db
from app.main import create_app
from app.routes.auth import auth_rate_limiter
from wifi.models import DiscoveredNetwork


def test_windows_api_client_end_to_end(tmp_path) -> None:
    db_file = tmp_path / "win_client.db"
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

    with TestClient(app) as tc:
        client = SentinelApiClient(client=tc)
        assert client.health()["status"] == "ok"

        client.register("win_user", "Cyber$Sentinel#2026", "win-01", "Workstation")
        client.login("win_user", "Cyber$Sentinel#2026", "win-01", "Workstation")
        assert client.is_connected

        nets = [
            DiscoveredNetwork("Lab_WPA3", "aa:01", 90, -55, 5180, "5 GHz", 36, "WPA3", "CCMP", "WPA3-Personal", "Connected", "2026-12-17")
        ]
        saved = client.submit_scans(nets)
        assert len(saved) == 1
        assert client.get_profile()["scan_count"] == 1

        ai_out = client.assess_ai(nets[0])
        assert ai_out["predicted_risk_level"] == "Low"

        meta, pdf_bytes = client.generate_and_download_report(nets)
        assert meta["security_score"] >= 80
        assert pdf_bytes.startswith(b"%PDF-1.4")

        client.logout()
        assert not client.is_connected
