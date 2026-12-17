"""User profile and security audit event routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.auth import AuthorizedDevice, SecurityEvent, User, UserSession
from app.models.network import NetworkScan
from app.routes.auth import get_current_session
from app.schemas.platform import SecurityEventOut, UserProfileOut

router = APIRouter(prefix="/api/v1/profile", tags=["Profile & Audit"])


@router.get("/me", response_model=UserProfileOut)
def get_profile(
    ctx: tuple[User, UserSession] = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> UserProfileOut:
    user, _ = ctx
    dev_cnt = db.scalar(
        select(func.count()).select_from(AuthorizedDevice).where(
            AuthorizedDevice.user_id == user.id, AuthorizedDevice.is_authorized.is_(True)
        )
    ) or 0
    scan_cnt = db.scalar(select(func.count()).select_from(NetworkScan).where(NetworkScan.user_id == user.id)) or 0
    return UserProfileOut(
        user_id=user.id,
        username=user.username,
        is_active=user.is_active,
        created_at=user.created_at,
        authorized_device_count=int(dev_cnt),
        scan_count=int(scan_cnt),
    )


@router.get("/events", response_model=list[SecurityEventOut])
def get_security_events(
    limit: int = 50,
    ctx: tuple[User, UserSession] = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> list[SecurityEventOut]:
    user, _ = ctx
    bounded = max(1, min(200, limit))
    rows = list(
        db.scalars(
            select(SecurityEvent)
            .where(SecurityEvent.user_id == user.id)
            .order_by(SecurityEvent.timestamp.desc())
            .limit(bounded)
        )
    )
    return [
        SecurityEventOut(
            id=r.id,
            event_type=r.event_type,
            status=r.status,
            details=r.details,
            timestamp=r.timestamp,
        )
        for r in rows
    ]
