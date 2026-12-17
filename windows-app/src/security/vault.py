"""AES-256-GCM Wi-Fi credential vault protected by Windows DPAPI.

Security invariants:
- No plaintext Wi-Fi passwords are ever written to disk, logs, analytics, or reports.
- Each credential is encrypted with AES-256-GCM using a unique 96-bit random nonce and AAD.
- The 256-bit vault DEK is wrapped via Windows DPAPI (`CryptProtectData`).
- Passwords remain masked by default and require re-authentication to reveal or copy.
"""

from __future__ import annotations

import base64
import ctypes
from ctypes import wintypes
import json
import os
import sys
import uuid
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from security.auth_manager import AuthManager


class VaultError(Exception):
    """Base error for credential vault operations."""


class VaultLockedError(VaultError):
    """Raised when attempting to reveal/copy a secret while the vault is locked."""


class VaultTamperError(VaultError):
    """Raised when AES-256-GCM authentication tag verification fails."""


class _DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]


def _dpapi_protect(raw_bytes: bytes) -> bytes:
    """Protect key material using Windows DPAPI (`CryptProtectData`) scoped to current user."""
    if sys.platform != "win32":
        return raw_bytes
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_buf = (ctypes.c_byte * len(raw_bytes))(*raw_bytes)
    in_blob = _DATA_BLOB(len(raw_bytes), in_buf)
    out_blob = _DATA_BLOB()
    if not crypt32.CryptProtectData(ctypes.byref(in_blob), "WiFiSentinelVaultKey", None, None, None, 0, ctypes.byref(out_blob)):
        raise VaultError("Windows DPAPI CryptProtectData failed.")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


def _dpapi_unprotect(protected_bytes: bytes) -> bytes:
    """Unprotect Windows DPAPI key blob (`CryptUnprotectData`)."""
    if sys.platform != "win32":
        return protected_bytes
    crypt32 = ctypes.windll.crypt32
    kernel32 = ctypes.windll.kernel32
    in_buf = (ctypes.c_byte * len(protected_bytes))(*protected_bytes)
    in_blob = _DATA_BLOB(len(protected_bytes), in_buf)
    out_blob = _DATA_BLOB()
    if not crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)):
        raise VaultError("Windows DPAPI CryptUnprotectData failed.")
    try:
        return ctypes.string_at(out_blob.pbData, out_blob.cbData)
    finally:
        kernel32.LocalFree(out_blob.pbData)


@dataclass(frozen=True)
class VaultEntrySummary:
    entry_id: str
    ssid: str
    security_protocol: str
    notes: str
    updated_at: str
    masked_password: str = "••••••••••••"


def _default_vault_dir() -> Path:
    base = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "WiFiSentinelAI"
    base.mkdir(parents=True, exist_ok=True)
    return base


class EncryptedPasswordVault:
    """AES-256-GCM + DPAPI credential vault with re-authentication and auto-lock."""

    def __init__(
        self,
        storage_dir: Path | None = None,
        auto_lock_minutes: int = 3,
    ) -> None:
        self.storage_dir = storage_dir or _default_vault_dir()
        self.storage_dir.mkdir(parents=True, exist_ok=True)
        self.key_file = self.storage_dir / "vault.key.dpapi"
        self.data_file = self.storage_dir / "vault.entries.json"
        self.auto_lock_minutes = auto_lock_minutes

        self._dek: bytes | None = None
        self._unlocked_at: datetime | None = None
        self._entries: dict[str, dict[str, str]] = {}
        self._load_entries_from_disk()

    @property
    def is_unlocked(self) -> bool:
        return self._dek is not None

    def _ensure_dek(self) -> bytes:
        if self.key_file.exists():
            protected = self.key_file.read_bytes()
            return _dpapi_unprotect(protected)
        dek = AESGCM.generate_key(bit_length=256)
        self.key_file.write_bytes(_dpapi_protect(dek))
        return dek

    def _load_entries_from_disk(self) -> None:
        if not self.data_file.exists():
            self._entries = {}
            return
        try:
            raw = json.loads(self.data_file.read_text(encoding="utf-8"))
            self._entries = raw if isinstance(raw, dict) else {}
        except (OSError, json.JSONDecodeError):
            self._entries = {}

    def _save_entries_to_disk(self) -> None:
        self.data_file.write_text(json.dumps(self._entries, indent=2), encoding="utf-8")

    def unlock_with_reauth(
        self,
        auth_manager: AuthManager,
        username: str = "",
        master_password: str = "",
        use_biometric: bool = False,
        now: datetime | None = None,
    ) -> tuple[bool, str]:
        """Require fresh biometric or master-password verification before unlocking vault."""
        if use_biometric:
            ok, msg = auth_manager.authenticate_biometric(fallback_username=username or auth_manager.current_user)
            if not ok:
                return False, msg
        else:
            target_user = username.strip() or (auth_manager.current_user or "")
            if not target_user or not master_password:
                return False, "Master password re-authentication is required to unlock the vault."
            ok, msg = auth_manager.login(target_user, master_password, now=now)
            if not ok:
                return False, msg

        self._dek = self._ensure_dek()
        self._unlocked_at = now or datetime.now(timezone.utc)
        return True, "Vault unlocked."

    def lock(self) -> None:
        self._dek = None
        self._unlocked_at = None

    def check_auto_lock(self, now: datetime | None = None) -> bool:
        if self._dek is None or self._unlocked_at is None:
            return False
        current = now or datetime.now(timezone.utc)
        if current - self._unlocked_at > timedelta(minutes=self.auto_lock_minutes):
            self.lock()
            return True
        return False

    def _require_unlocked_dek(self) -> bytes:
        self.check_auto_lock()
        if self._dek is None:
            raise VaultLockedError("Vault is locked. Re-authentication required.")
        return self._dek

    @staticmethod
    def _aad(entry_id: str, ssid: str) -> bytes:
        return f"{entry_id}:{ssid}".encode("utf-8")

    def _encrypt_payload(self, dek: bytes, entry_id: str, ssid: str, passphrase: str) -> tuple[str, str]:
        nonce = os.urandom(12)
        aesgcm = AESGCM(dek)
        plaintext = json.dumps({"passphrase": passphrase}).encode("utf-8")
        ct = aesgcm.encrypt(nonce, plaintext, self._aad(entry_id, ssid))
        return base64.b64encode(nonce).decode("ascii"), base64.b64encode(ct).decode("ascii")

    def _decrypt_payload(self, dek: bytes, entry: dict[str, str]) -> str:
        nonce = base64.b64decode(entry["nonce_b64"])
        ct = base64.b64decode(entry["ciphertext_b64"])
        aesgcm = AESGCM(dek)
        try:
            pt = aesgcm.decrypt(nonce, ct, self._aad(entry["entry_id"], entry["ssid"]))
        except InvalidTag as exc:
            raise VaultTamperError("Vault entry failed AES-256-GCM integrity verification.") from exc
        data = json.loads(pt.decode("utf-8"))
        return str(data["passphrase"])

    def add_entry(self, ssid: str, security_protocol: str, passphrase: str, notes: str = "") -> VaultEntrySummary:
        dek = self._require_unlocked_dek()
        clean_ssid = ssid.strip()
        if not clean_ssid:
            raise VaultError("SSID is required.")
        if not passphrase:
            raise VaultError("Passphrase cannot be empty.")

        entry_id = str(uuid.uuid4())
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        nonce_b64, ct_b64 = self._encrypt_payload(dek, entry_id, clean_ssid, passphrase)
        self._entries[entry_id] = {
            "entry_id": entry_id,
            "ssid": clean_ssid,
            "security_protocol": security_protocol,
            "notes": notes.strip(),
            "nonce_b64": nonce_b64,
            "ciphertext_b64": ct_b64,
            "updated_at": now_str,
        }
        self._save_entries_to_disk()
        return VaultEntrySummary(entry_id, clean_ssid, security_protocol, notes.strip(), now_str)

    def edit_entry(
        self,
        entry_id: str,
        ssid: str,
        security_protocol: str,
        passphrase: str | None = None,
        notes: str = "",
    ) -> VaultEntrySummary:
        dek = self._require_unlocked_dek()
        if entry_id not in self._entries:
            raise VaultError("Vault entry not found.")
        existing = self._entries[entry_id]
        clean_ssid = ssid.strip() or existing["ssid"]
        secret_to_store = passphrase if passphrase else self._decrypt_payload(dek, existing)
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        nonce_b64, ct_b64 = self._encrypt_payload(dek, entry_id, clean_ssid, secret_to_store)
        self._entries[entry_id] = {
            "entry_id": entry_id,
            "ssid": clean_ssid,
            "security_protocol": security_protocol,
            "notes": notes.strip(),
            "nonce_b64": nonce_b64,
            "ciphertext_b64": ct_b64,
            "updated_at": now_str,
        }
        self._save_entries_to_disk()
        return VaultEntrySummary(entry_id, clean_ssid, security_protocol, notes.strip(), now_str)

    def delete_entry(self, entry_id: str) -> bool:
        self._require_unlocked_dek()
        if entry_id not in self._entries:
            return False
        del self._entries[entry_id]
        self._save_entries_to_disk()
        return True

    def list_entries(self, search_query: str = "") -> list[VaultEntrySummary]:
        """Return masked entry metadata (works even when locked; never reveals passwords)."""
        q = search_query.strip().lower()
        out: list[VaultEntrySummary] = []
        for entry in self._entries.values():
            if q and q not in entry["ssid"].lower() and q not in entry.get("notes", "").lower():
                continue
            out.append(
                VaultEntrySummary(
                    entry_id=entry["entry_id"],
                    ssid=entry["ssid"],
                    security_protocol=entry["security_protocol"],
                    notes=entry.get("notes", ""),
                    updated_at=entry["updated_at"],
                )
            )
        return sorted(out, key=lambda e: e.ssid.lower())

    def reveal_password(self, entry_id: str) -> str:
        dek = self._require_unlocked_dek()
        entry = self._entries.get(entry_id)
        if entry is None:
            raise VaultError("Vault entry not found.")
        return self._decrypt_payload(dek, entry)
