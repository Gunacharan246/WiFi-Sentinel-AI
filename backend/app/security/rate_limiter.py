"""Rate limiting and brute-force login lockout enforcement."""

from __future__ import annotations

import hashlib
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.auth import LoginAttempt


def hash_identifier(value: str) -> str:
    """Hash username/IP identifiers before storing in login attempt logs."""
    return hashlib.sha256(value.strip().lower().encode("utf-8")).hexdigest()


class SlidingWindowRateLimiter:
    """In-memory per-key sliding-window rate limiter."""

    def __init__(self, max_requests: int = 20, window_seconds: int = 60) -> None:
        self.max_requests = max_requests
        self.window_seconds = window_seconds
        self._hits: dict[str, deque[datetime]] = defaultdict(deque)

    def allow(self, key: str, now: datetime | None = None) -> bool:
        current = now or datetime.now(timezone.utc)
        cutoff = current - timedelta(seconds=self.window_seconds)
        bucket = self._hits[key]
        while bucket and bucket[0] < cutoff:
            bucket.popleft()
        if len(bucket) >= self.max_requests:
            return False
        bucket.append(current)
        return True

    def reset(self) -> None:
        self._hits.clear()


def is_locked_out(
    db: Session,
    username: str,
    ip_address: str,
    max_attempts: int = 5,
    lockout_minutes: int = 15,
    now: datetime | None = None,
) -> bool:
    """Return True if recent failed attempts meet/exceed threshold inside the lockout window."""
    current = now or datetime.now(timezone.utc)
    cutoff = current - timedelta(minutes=lockout_minutes)
    u_hash = hash_identifier(username)

    stmt = (
        select(LoginAttempt)
        .where(
            LoginAttempt.username_hash == u_hash,
            LoginAttempt.attempted_at >= cutoff,
        )
        .order_by(LoginAttempt.attempted_at.desc())
    )
    attempts = list(db.scalars(stmt))

    consecutive_failures = 0
    for attempt in attempts:
        if attempt.success:
            break
        consecutive_failures += 1
        if consecutive_failures >= max_attempts:
            return True

    ip_stmt = (
        select(LoginAttempt)
        .where(
            LoginAttempt.ip_address == ip_address,
            LoginAttempt.attempted_at >= cutoff,
            LoginAttempt.success.is_(False),
        )
    )
    ip_failures = len(list(db.scalars(ip_stmt)))
    return ip_failures >= max_attempts * 2


def record_login_attempt(
    db: Session,
    username: str,
    ip_address: str,
    success: bool,
    now: datetime | None = None,
) -> None:
    attempt = LoginAttempt(
        username_hash=hash_identifier(username),
        ip_address=ip_address,
        success=success,
        attempted_at=now or datetime.now(timezone.utc),
    )
    db.add(attempt)
    db.commit()
