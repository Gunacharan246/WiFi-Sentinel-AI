"""JWT & server-tracked session management with idle timeout and revocation."""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta, timezone

import jwt
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings
from app.models.auth import AuthorizedDevice, UserSession


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def create_session(
    db: Session,
    user_id: int,
    device_id: str,
    settings: Settings,
    idle_timeout_minutes: int | None = None,
    now: datetime | None = None,
) -> tuple[str, UserSession]:
    """Create a DB-tracked session and return a signed JWT access token."""
    current = now or datetime.now(timezone.utc)
    jti = secrets.token_hex(24)
    expires_at = current + timedelta(minutes=settings.access_token_expire_minutes)
    timeout_mins = idle_timeout_minutes or settings.session_idle_timeout_minutes

    session_row = UserSession(
        user_id=user_id,
        device_id=device_id,
        token_jti=jti,
        idle_timeout_minutes=timeout_mins,
        last_activity_at=current,
        expires_at=expires_at,
        revoked=False,
    )
    db.add(session_row)
    db.commit()
    db.refresh(session_row)

    payload = {
        "sub": str(user_id),
        "jti": jti,
        "device_id": device_id,
        "iat": int(current.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    token = jwt.encode(payload, settings.jwt_secret_key, algorithm=settings.jwt_algorithm)
    return token, session_row


def validate_session_token(
    db: Session,
    token: str,
    settings: Settings,
    now: datetime | None = None,
) -> UserSession | None:
    """Validate signature, expiry, revocation, device authorization, and idle timeout."""
    current = now or datetime.now(timezone.utc)
    try:
        payload = jwt.decode(
            token,
            settings.jwt_secret_key,
            algorithms=[settings.jwt_algorithm],
            options={"verify_exp": False},
        )
    except jwt.PyJWTError:
        return None

    jti = payload.get("jti")
    if not jti:
        return None

    session_row = db.scalar(select(UserSession).where(UserSession.token_jti == jti))
    if session_row is None or session_row.revoked:
        return None

    if current >= _ensure_utc(session_row.expires_at):
        session_row.revoked = True
        db.commit()
        return None

    idle_limit = _ensure_utc(session_row.last_activity_at) + timedelta(minutes=session_row.idle_timeout_minutes)
    if current > idle_limit:
        session_row.revoked = True
        db.commit()
        return None

    device = db.scalar(
        select(AuthorizedDevice).where(
            AuthorizedDevice.user_id == session_row.user_id,
            AuthorizedDevice.device_id == session_row.device_id,
            AuthorizedDevice.is_authorized.is_(True),
        )
    )
    if device is None:
        return None

    session_row.last_activity_at = current
    db.commit()
    return session_row


def revoke_session(db: Session, token_jti: str) -> bool:
    session_row = db.scalar(select(UserSession).where(UserSession.token_jti == token_jti))
    if session_row is None:
        return False
    session_row.revoked = True
    db.commit()
    return True


def revoke_all_user_sessions(db: Session, user_id: int) -> None:
    sessions = list(db.scalars(select(UserSession).where(UserSession.user_id == user_id, UserSession.revoked.is_(False))))
    for s in sessions:
        s.revoked = True
    db.commit()
