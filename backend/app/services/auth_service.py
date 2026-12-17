"""Authentication, device authorization, recovery, and audit logging service."""

from __future__ import annotations

import secrets
from datetime import datetime, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models.auth import AuthorizedDevice, SecurityEvent, User
from app.security.passwords import (
    hash_secret,
    validate_master_password_strength,
    verify_secret,
)
from app.security.rate_limiter import is_locked_out, record_login_attempt
from app.security.sessions import create_session, revoke_all_user_sessions, revoke_session


class AuthError(Exception):
    """Domain authentication/authorization error with HTTP status code."""

    def __init__(self, message: str, status_code: int = 401) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def log_security_event(
    db: Session,
    event_type: str,
    status: str,
    details: str = "",
    user_id: int | None = None,
) -> None:
    db.add(SecurityEvent(user_id=user_id, event_type=event_type, status=status, details=details))
    db.commit()


def register_user(
    db: Session,
    username: str,
    master_password: str,
    device_id: str,
    device_name: str,
    platform: str,
) -> tuple[User, str]:
    """Create a user with Argon2id hash, authorize initial device, and return one-time recovery code."""
    clean_username = username.strip()
    if len(clean_username) < 3 or len(clean_username) > 64:
        raise AuthError("Username must be between 3 and 64 characters.", status_code=400)

    pw_errors = validate_master_password_strength(master_password, clean_username)
    if pw_errors:
        raise AuthError(" ".join(pw_errors), status_code=400)

    existing = db.scalar(select(User).where(User.username == clean_username))
    if existing is not None:
        raise AuthError("Registration could not be completed with the provided details.", status_code=409)

    recovery_code = f"WS-{secrets.token_hex(4).upper()}-{secrets.token_hex(4).upper()}"
    user = User(
        username=clean_username,
        password_hash=hash_secret(master_password),
        recovery_code_hash=hash_secret(recovery_code),
    )
    db.add(user)
    db.flush()

    device = AuthorizedDevice(
        user_id=user.id,
        device_id=device_id,
        device_name=device_name,
        platform=platform,
        is_authorized=True,
    )
    db.add(device)
    db.commit()
    db.refresh(user)

    log_security_event(db, "USER_REGISTERED", "SUCCESS", f"platform={platform}", user_id=user.id)
    return user, recovery_code


def authenticate_user(
    db: Session,
    username: str,
    master_password: str,
    device_id: str,
    device_name: str,
    platform: str,
    ip_address: str,
    settings: Settings,
    idle_timeout_minutes: int | None = None,
    now: datetime | None = None,
) -> tuple[User, str]:
    """Authenticate credentials without revealing whether a username exists."""
    current = now or datetime.now(timezone.utc)
    if is_locked_out(
        db,
        username=username,
        ip_address=ip_address,
        max_attempts=settings.max_login_attempts,
        lockout_minutes=settings.lockout_minutes,
        now=current,
    ):
        log_security_event(db, "LOGIN_LOCKED_OUT", "BLOCKED", f"ip={ip_address}")
        raise AuthError("Authentication failed or temporarily locked. Try again later.", status_code=429)

    user = db.scalar(select(User).where(User.username == username.strip()))
    valid = verify_secret(master_password, user.password_hash if user else None)

    if not valid or user is None or not user.is_active:
        record_login_attempt(db, username, ip_address, success=False, now=current)
        log_security_event(db, "LOGIN_FAILED", "FAILURE", f"ip={ip_address}", user_id=user.id if user else None)
        raise AuthError("Invalid credentials.", status_code=401)

    device = db.scalar(
        select(AuthorizedDevice).where(
            AuthorizedDevice.user_id == user.id,
            AuthorizedDevice.device_id == device_id,
        )
    )
    if device is None:
        device = AuthorizedDevice(
            user_id=user.id,
            device_id=device_id,
            device_name=device_name,
            platform=platform,
            is_authorized=True,
            last_seen_at=current,
        )
        db.add(device)
        db.commit()
    elif not device.is_authorized:
        record_login_attempt(db, username, ip_address, success=False, now=current)
        log_security_event(db, "UNAUTHORIZED_DEVICE", "BLOCKED", f"device={device_id}", user_id=user.id)
        raise AuthError("Device is not authorized.", status_code=403)
    else:
        device.last_seen_at = current
        db.commit()

    record_login_attempt(db, username, ip_address, success=True, now=current)
    token, _ = create_session(
        db,
        user_id=user.id,
        device_id=device_id,
        settings=settings,
        idle_timeout_minutes=idle_timeout_minutes,
        now=current,
    )
    log_security_event(db, "LOGIN_SUCCESS", "SUCCESS", f"platform={platform}", user_id=user.id)
    return user, token


def recover_master_password(
    db: Session,
    username: str,
    recovery_code: str,
    new_master_password: str,
) -> str:
    """Verify recovery code, rotate master password (Argon2id), revoke old sessions, return new recovery code."""
    pw_errors = validate_master_password_strength(new_master_password, username.strip())
    if pw_errors:
        raise AuthError(" ".join(pw_errors), status_code=400)

    user = db.scalar(select(User).where(User.username == username.strip()))
    if not verify_secret(recovery_code.strip(), user.recovery_code_hash if user else None) or user is None:
        log_security_event(db, "PASSWORD_RECOVERY_FAILED", "FAILURE", user_id=user.id if user else None)
        raise AuthError("Recovery verification failed.", status_code=401)

    new_code = f"WS-{secrets.token_hex(4).upper()}-{secrets.token_hex(4).upper()}"
    user.password_hash = hash_secret(new_master_password)
    user.recovery_code_hash = hash_secret(new_code)
    db.commit()

    revoke_all_user_sessions(db, user.id)
    log_security_event(db, "PASSWORD_RECOVERED", "SUCCESS", user_id=user.id)
    return new_code


def set_device_authorization(db: Session, user_id: int, device_id: str, authorized: bool) -> AuthorizedDevice:
    device = db.scalar(
        select(AuthorizedDevice).where(
            AuthorizedDevice.user_id == user_id,
            AuthorizedDevice.device_id == device_id,
        )
    )
    if device is None:
        raise AuthError("Device not found.", status_code=404)
    device.is_authorized = authorized
    db.commit()
    if not authorized:
        revoke_all_user_sessions(db, user_id)
    log_security_event(
        db,
        "DEVICE_AUTHORIZATION_UPDATED",
        "SUCCESS",
        f"device={device_id},authorized={authorized}",
        user_id=user_id,
    )
    return device


def logout_session(db: Session, token_jti: str, user_id: int) -> None:
    revoke_session(db, token_jti)
    log_security_event(db, "LOGOUT", "SUCCESS", user_id=user_id)
