"""Phase 8 tests: AES-256-GCM + DPAPI vault, tamper detection, re-auth, auto-lock, and clipboard clear."""

from __future__ import annotations

import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from PySide6.QtWidgets import QApplication

SRC_DIR = Path(__file__).resolve().parents[1] / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from core.navigation import ScreenId
from security.auth_manager import AuthManager
from security.vault import EncryptedPasswordVault, VaultLockedError, VaultTamperError
from ui.main_window import MainWindow


def _setup_auth() -> AuthManager:
    mgr = AuthManager()
    mgr.register("analyst", "Cyber$Sentinel#2026")
    mgr.login("analyst", "Cyber$Sentinel#2026")
    return mgr


def test_aes_gcm_dpapi_roundtrip_and_zero_plaintext_on_disk(tmp_path) -> None:
    mgr = _setup_auth()
    vault = EncryptedPasswordVault(storage_dir=tmp_path, auto_lock_minutes=3)

    # Locked by default -> refuses operations
    with pytest.raises(VaultLockedError):
        vault.add_entry("Home_WPA3", "WPA3", "MyUltraSecretWiFi#2026")

    # Wrong master password re-auth fails
    ok, _ = vault.unlock_with_reauth(mgr, username="analyst", master_password="WrongPassword!123")
    assert not ok
    assert not vault.is_unlocked

    # Valid re-auth unlocks vault
    ok, _ = vault.unlock_with_reauth(mgr, username="analyst", master_password="Cyber$Sentinel#2026")
    assert ok
    assert vault.is_unlocked

    entry = vault.add_entry("Home_WPA3", "WPA3", "MyUltraSecretWiFi#2026", notes="Living room router")
    assert entry.masked_password == "••••••••••••"

    # Verify disk files contain ZERO plaintext password
    disk_data = (tmp_path / "vault.entries.json").read_text(encoding="utf-8")
    disk_key = (tmp_path / "vault.key.dpapi").read_bytes()
    assert "MyUltraSecretWiFi#2026" not in disk_data
    assert b"MyUltraSecretWiFi#2026" not in disk_key

    # Zero leakage in auth activity logs
    assert all("MyUltraSecretWiFi#2026" not in json.dumps(e) for e in mgr.activity_log)

    # List entries returns masked passwords only, even after lock
    vault.lock()
    summaries = vault.list_entries("Home")
    assert len(summaries) == 1
    assert summaries[0].masked_password == "••••••••••••"
    with pytest.raises(VaultLockedError):
        vault.reveal_password(entry.entry_id)


def test_tamper_detection_crud_and_auto_lock(tmp_path) -> None:
    mgr = _setup_auth()
    t0 = datetime.now(timezone.utc)
    vault = EncryptedPasswordVault(storage_dir=tmp_path, auto_lock_minutes=2)
    vault.unlock_with_reauth(mgr, username="analyst", master_password="Cyber$Sentinel#2026", now=t0)

    e1 = vault.add_entry("Office_WPA2", "WPA2", "OfficeKey!789")
    vault.edit_entry(e1.entry_id, "Office_WPA2", "WPA2", "OfficeKeyRotated!999", notes="Updated")
    assert vault.reveal_password(e1.entry_id) == "OfficeKeyRotated!999"

    # Tampering with persisted SSID (AAD mismatch) must fail AES-GCM verification
    raw = json.loads((tmp_path / "vault.entries.json").read_text(encoding="utf-8"))
    raw[e1.entry_id]["ssid"] = "Tampered_SSID"
    (tmp_path / "vault.entries.json").write_text(json.dumps(raw), encoding="utf-8")
    vault._load_entries_from_disk()
    with pytest.raises(VaultTamperError):
        vault.reveal_password(e1.entry_id)

    assert vault.delete_entry(e1.entry_id) is True
    assert vault.list_entries() == []

    # Auto-lock after timeout
    assert vault.check_auto_lock(now=t0 + timedelta(minutes=5)) is True
    assert not vault.is_unlocked


def test_vault_ui_reauth_reveal_and_clipboard_autoclear(qtbot, tmp_path) -> None:
    mgr = _setup_auth()
    vault = EncryptedPasswordVault(storage_dir=tmp_path)
    window = MainWindow(start_screen=ScreenId.PASSWORD_VAULT, auth_manager=mgr, vault=vault)
    qtbot.addWidget(window)
    screen = window.password_vault_screen
    screen.clipboard_clear_ms = 50

    # Unlock via UI password re-auth
    screen.reauth_password.setText("Cyber$Sentinel#2026")
    screen._unlock_with_password()
    assert vault.is_unlocked

    vault.add_entry("Lab_WiFi", "WPA3", "ClipSecret#2026")
    screen.refresh_entries()
    screen.table.selectRow(0)

    assert screen.reveal_selected() == "ClipSecret#2026"
    assert screen.copy_selected_to_clipboard() is True
    assert QApplication.clipboard().text() == "ClipSecret#2026"

    # Wait for auto-clear timer to wipe clipboard
    qtbot.waitUntil(lambda: QApplication.clipboard().text() == "", timeout=1500)

    # Locking vault wipes revealed label
    screen.lock_vault()
    assert "Hidden" in screen.revealed_label.text()
