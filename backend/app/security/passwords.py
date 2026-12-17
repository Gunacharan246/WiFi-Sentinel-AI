"""Argon2id password hashing (with stdlib memory-hard scrypt fallback) and validation."""

from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets

try:
    from argon2 import PasswordHasher, Type
    from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

    _ARGON2_HASHER: PasswordHasher | None = PasswordHasher(
        time_cost=3,
        memory_cost=65536,
        parallelism=2,
        hash_len=32,
        salt_len=16,
        type=Type.ID,
    )
except (ImportError, OSError):
    _ARGON2_HASHER = None

_COMMON_WEAK = {"password", "12345678", "qwerty", "admin123", "wifisentinel", "letmein"}
_SCRYPT_N = 16384
_SCRYPT_R = 8
_SCRYPT_P = 1


def _scrypt_hash(secret: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(
        secret.encode("utf-8"),
        salt=salt,
        n=_SCRYPT_N,
        r=_SCRYPT_R,
        p=_SCRYPT_P,
        dklen=32,
    )
    salt_b64 = base64.b64encode(salt).decode("ascii")
    dk_b64 = base64.b64encode(digest).decode("ascii")
    return f"$scrypt$n={_SCRYPT_N},r={_SCRYPT_R},p={_SCRYPT_P}${salt_b64}${dk_b64}"


def _scrypt_verify(secret: str, stored_hash: str) -> bool:
    try:
        parts = stored_hash.split("$")
        if len(parts) != 5 or parts[1] != "scrypt":
            return False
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


def hash_secret(secret: str) -> str:
    """Hash a master password or recovery code using Argon2id (or stdlib scrypt if native DLL blocked)."""
    if _ARGON2_HASHER is not None:
        return _ARGON2_HASHER.hash(secret)
    return _scrypt_hash(secret)


# Precomputed dummy hash to equalize timing when a username does not exist.
_DUMMY_HASH = hash_secret("Dummy$Sentinel!TimingGuard#991")


def validate_master_password_strength(password: str, username: str = "") -> list[str]:
    """Validate master password complexity; return a list of unmet requirements."""
    errors: list[str] = []
    if len(password) < 12:
        errors.append("Must be at least 12 characters long.")
    if not re.search(r"[A-Z]", password):
        errors.append("Must include at least one uppercase letter.")
    if not re.search(r"[a-z]", password):
        errors.append("Must include at least one lowercase letter.")
    if not re.search(r"\d", password):
        errors.append("Must include at least one digit.")
    if not re.search(r"[^A-Za-z0-9]", password):
        errors.append("Must include at least one special symbol.")

    lowered = password.lower()
    if any(w in lowered for w in _COMMON_WEAK):
        errors.append("Must not contain common weak dictionary patterns.")
    if username and len(username.strip()) >= 3 and username.strip().lower() in lowered:
        errors.append("Must not contain the username.")
    return errors


def verify_secret(secret: str, stored_hash: str | None) -> bool:
    """Verify a secret in constant time, running dummy verification if user hash is absent."""
    target = stored_hash or _DUMMY_HASH
    matched = False
    if target.startswith("$argon2") and _ARGON2_HASHER is not None:
        try:
            matched = _ARGON2_HASHER.verify(target, secret)
        except (VerifyMismatchError, VerificationError, InvalidHashError):
            matched = False
    elif target.startswith("$scrypt$"):
        matched = _scrypt_verify(secret, target)
    return bool(stored_hash and matched)


def needs_rehash(stored_hash: str) -> bool:
    if _ARGON2_HASHER is not None and stored_hash.startswith("$argon2"):
        return _ARGON2_HASHER.check_needs_rehash(stored_hash)
    return False
