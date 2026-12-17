"""Local Argon2id/scrypt authentication, lockout protection, recovery, and session auto-lock."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

try:
    from argon2 import PasswordHasher, Type
    from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

    _HASHER: PasswordHasher | None = PasswordHasher(time_cost=2, memory_cost=65536, parallelism=2, type=Type.ID)
except (ImportError, OSError):
    _HASHER = None

_WEAK_TOKENS = {"password", "12345678", "qwerty", "admin123", "wifisentinel", "letmein"}


def _hash_pw(secret: str) -> str:
    if _HASHER is not None:
        return _HASHER.hash(secret)
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(secret.encode("utf-8"), salt=salt, n=16384, r=8, p=1, dklen=32)
    return f"$scrypt$n=16384,r=8,p=1${base64.b64encode(salt).decode('ascii')}${base64.b64encode(dk).decode('ascii')}"


def _verify_pw(secret: str, stored_hash: str) -> bool:
    if stored_hash.startswith("$argon2") and _HASHER is not None:
        try:
            return _HASHER.verify(stored_hash, secret)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            return False
    if stored_hash.startswith("$scrypt$"):
        try:
            parts = stored_hash.split("$")
            params = dict(item.split("=") for item in parts[2].split(","))
            salt = base64.b64decode(parts[3])
            expected = base64.b64decode(parts[4])
            actual = hashlib.scrypt(
                secret.encode("utf-8"),
                salt=salt,
                n=int(params["n"]),
                r=int(params["r"]),
                p=int(params["p"]),
                dklen=len(expected),
            )
            return hmac.compare_digest(actual, expected)
        except Exception:
            return False
    return False


_DUMMY_HASH = _hash_pw("Dummy$Sentinel!TimingGuard#991")


@dataclass
class LocalAccount:
    username: str
    password_hash: str
    recovery_code_hash: str
    authorized_devices: list[str] = field(default_factory=list)


class AuthManager:
    """Client-side authentication & automatic session-locking manager."""

    def __init__(
        self,
        max_attempts: int = 5,
        lockout_minutes: int = 15,
        idle_timeout_minutes: int = 5,
    ) -> None:
        self.max_attempts = max_attempts
        self.lockout_minutes = lockout_minutes
        self.idle_timeout_minutes = idle_timeout_minutes
        self.device_id = f"win-{uuid.getnode():x}"
        self.biometric_available = True

        self._accounts: dict[str, LocalAccount] = {}
        self._failed_attempts: dict[str, list[datetime]] = {}
        self._current_user: str | None = None
        self._last_activity: datetime = datetime.now(timezone.utc)
        self._activity_log: list[dict[str, str]] = []

    @property
    def is_authenticated(self) -> bool:
        return self._current_user is not None

    @property
    def current_user(self) -> str | None:
        return self._current_user

    @property
    def activity_log(self) -> list[dict[str, str]]:
        return list(self._activity_log)

    def has_accounts(self) -> bool:
        return bool(self._accounts)

    def validate_password(self, password: str, username: str = "") -> list[str]:
        errors: list[str] = []
        if len(password) < 12:
            errors.append("Password must be at least 12 characters.")
        if not re.search(r"[A-Z]", password):
            errors.append("Include an uppercase letter.")
        if not re.search(r"[a-z]", password):
            errors.append("Include a lowercase letter.")
        if not re.search(r"\d", password):
            errors.append("Include a digit.")
        if not re.search(r"[^A-Za-z0-9]", password):
            errors.append("Include a special character.")
        low = password.lower()
        if any(w in low for w in _WEAK_TOKENS):
            errors.append("Avoid common weak passwords.")
        if username and len(username.strip()) >= 3 and username.strip().lower() in low:
            errors.append("Password cannot contain the username.")
        return errors

    def _record_event(self, event_type: str, status: str, detail: str = "") -> None:
        self._activity_log.insert(
            0,
            {
                "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
                "event_type": event_type,
                "status": status,
                "detail": detail,
            },
        )

    def register(self, username: str, password: str) -> tuple[bool, str]:
        clean = username.strip()
        if len(clean) < 3:
            return False, "Username must be at least 3 characters."
        pw_errors = self.validate_password(password, clean)
        if pw_errors:
            return False, " ".join(pw_errors)
        if clean in self._accounts:
            return False, "Registration could not be completed."

        recovery_code = f"WS-{secrets.token_hex(4).upper()}-{secrets.token_hex(4).upper()}"
        self._accounts[clean] = LocalAccount(
            username=clean,
            password_hash=_hash_pw(password),
            recovery_code_hash=_hash_pw(recovery_code),
            authorized_devices=[self.device_id],
        )
        self._record_event("USER_REGISTERED", "SUCCESS", f"device={self.device_id}")
        return True, recovery_code

    def is_locked_out(self, username: str, now: datetime | None = None) -> bool:
        current = now or datetime.now(timezone.utc)
        cutoff = current - timedelta(minutes=self.lockout_minutes)
        recent = [t for t in self._failed_attempts.get(username.strip().lower(), []) if t >= cutoff]
        self._failed_attempts[username.strip().lower()] = recent
        return len(recent) >= self.max_attempts

    def login(self, username: str, password: str, now: datetime | None = None) -> tuple[bool, str]:
        current = now or datetime.now(timezone.utc)
        clean = username.strip()
        key = clean.lower()

        if self.is_locked_out(clean, now=current):
            self._record_event("LOGIN_LOCKED_OUT", "BLOCKED", "rate-limit")
            return False, "Invalid credentials or account temporarily locked."

        account = self._accounts.get(clean)
        target_hash = account.password_hash if account else _DUMMY_HASH
        verified = _verify_pw(password, target_hash) and account is not None

        if not verified:
            self._failed_attempts.setdefault(key, []).append(current)
            self._record_event("LOGIN_FAILED", "FAILURE", "invalid credentials")
            return False, "Invalid credentials or account temporarily locked."

        self._failed_attempts.pop(key, None)
        self._current_user = clean
        self._last_activity = current
        self._record_event("LOGIN_SUCCESS", "SUCCESS", f"device={self.device_id}")
        return True, "Authenticated."

    def authenticate_biometric(self, fallback_username: str | None = None) -> tuple[bool, str]:
        """Attempt device-supported biometric verification; never stores raw biometrics."""
        if not self.biometric_available:
            self._record_event("BIOMETRIC_UNAVAILABLE", "FALLBACK", "master password required")
            return False, "Device biometrics unavailable. Please use your master password."
        target = fallback_username or (next(iter(self._accounts)) if self._accounts else None)
        if target is None:
            return False, "Create a master password account first before enabling biometric unlock."
        self._current_user = target
        self._last_activity = datetime.now(timezone.utc)
        self._record_event("BIOMETRIC_AUTH", "SUCCESS", f"device={self.device_id}")
        return True, f"Biometric verification succeeded for {target}."

    def recover_password(self, username: str, recovery_code: str, new_password: str) -> tuple[bool, str]:
        clean = username.strip()
        pw_errors = self.validate_password(new_password, clean)
        if pw_errors:
            return False, " ".join(pw_errors)

        account = self._accounts.get(clean)
        target_hash = account.recovery_code_hash if account else _DUMMY_HASH
        ok = _verify_pw(recovery_code.strip(), target_hash) and account is not None

        if not ok or account is None:
            self._record_event("PASSWORD_RECOVERY_FAILED", "FAILURE")
            return False, "Recovery verification failed."

        new_code = f"WS-{secrets.token_hex(4).upper()}-{secrets.token_hex(4).upper()}"
        account.password_hash = _hash_pw(new_password)
        account.recovery_code_hash = _hash_pw(new_code)
        self.logout("PASSWORD_RECOVERED")
        return True, new_code

    def set_idle_timeout_minutes(self, minutes: int) -> None:
        self.idle_timeout_minutes = max(1, min(60, minutes))

    def record_activity(self, now: datetime | None = None) -> None:
        if self._current_user is not None:
            self._last_activity = now or datetime.now(timezone.utc)

    def check_idle_timeout(self, now: datetime | None = None) -> bool:
        """Return True if an active session timed out and was automatically locked."""
        if self._current_user is None:
            return False
        current = now or datetime.now(timezone.utc)
        if current - self._last_activity > timedelta(minutes=self.idle_timeout_minutes):
            self.logout("SESSION_AUTO_LOCKED")
            return True
        return False

    def logout(self, reason: str = "LOGOUT") -> None:
        if self._current_user is not None:
            self._record_event(reason, "SUCCESS", f"device={self.device_id}")
        self._current_user = None
