"""Phase 3 Windows authentication, biometric fallback, lockout, and session auto-lock tests."""

from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from core.navigation import ScreenId
from security.auth_manager import AuthManager
from ui.main_window import MainWindow


def test_auth_manager_register_login_lockout_and_recovery() -> None:
    mgr = AuthManager(max_attempts=5, lockout_minutes=15, idle_timeout_minutes=5)
    ok, err = mgr.register("analyst", "weak")
    assert not ok
    assert "12 characters" in err

    ok, recovery_code = mgr.register("analyst", "Cyber$Sentinel#2026")
    assert ok
    assert recovery_code.startswith("WS-")

    t0 = datetime.now(timezone.utc)
    for i in range(5):
        logged_in, msg = mgr.login("analyst", "Wrong!Pass123", now=t0 + timedelta(seconds=i))
        assert not logged_in
        assert "Invalid credentials" in msg

    # 6th attempt even with right password is locked out
    logged_in, msg = mgr.login("analyst", "Cyber$Sentinel#2026", now=t0 + timedelta(seconds=10))
    assert not logged_in
    assert "locked" in msg.lower()

    # Recovery succeeds and rotates password
    rec_ok, new_code = mgr.recover_password("analyst", recovery_code, "Rotated$Vault#2027")
    assert rec_ok
    assert new_code != recovery_code

    # After lockout expires, new password works
    logged_in, _ = mgr.login("analyst", "Rotated$Vault#2027", now=t0 + timedelta(minutes=20))
    assert logged_in
    assert mgr.current_user == "analyst"


def test_biometric_fallback_when_unavailable() -> None:
    mgr = AuthManager()
    mgr.register("analyst", "Cyber$Sentinel#2026")
    mgr.biometric_available = False
    ok, msg = mgr.authenticate_biometric()
    assert not ok
    assert "master password" in msg.lower()
    assert not mgr.is_authenticated

    mgr.biometric_available = True
    ok, _ = mgr.authenticate_biometric()
    assert ok
    assert mgr.is_authenticated


def test_main_window_auto_locks_on_idle_timeout(qtbot) -> None:
    mgr = AuthManager(idle_timeout_minutes=1)
    mgr.register("analyst", "Cyber$Sentinel#2026")
    t0 = datetime.now(timezone.utc)
    ok, _ = mgr.login("analyst", "Cyber$Sentinel#2026", now=t0)
    assert ok

    window = MainWindow(start_screen=ScreenId.DASHBOARD, auth_manager=mgr)
    qtbot.addWidget(window)
    assert window.current_screen == ScreenId.DASHBOARD

    # Within timeout -> stays unlocked
    assert window.enforce_session_timeout(now=t0 + timedelta(seconds=30)) is False
    assert window.current_screen == ScreenId.DASHBOARD

    # Past 1 minute -> automatically locks and returns to LoginScreen
    assert window.enforce_session_timeout(now=t0 + timedelta(minutes=2)) is True
    assert window.current_screen == ScreenId.LOGIN
    assert not mgr.is_authenticated
