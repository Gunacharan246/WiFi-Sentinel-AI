"""Authentication, session, device authorization, and recovery API routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.database import get_db
from app.models.auth import AuthorizedDevice, User, UserSession
from app.schemas.auth import (
    DeviceAuthorizationRequest,
    DeviceOut,
    LoginRequest,
    RecoveryRequest,
    RecoveryResponse,
    RegisterRequest,
    RegisterResponse,
    SessionStatusOut,
    TokenResponse,
)
from app.security.rate_limiter import SlidingWindowRateLimiter
from app.security.sessions import validate_session_token
from app.services.auth_service import (
    AuthError,
    authenticate_user,
    logout_session,
    recover_master_password,
    register_user,
    set_device_authorization,
)

router = APIRouter(prefix="/api/v1/auth", tags=["Authentication"])
auth_rate_limiter = SlidingWindowRateLimiter(max_requests=30, window_seconds=60)


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _enforce_rate_limit(request: Request) -> None:
    if not auth_rate_limiter.allow(_client_ip(request)):
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit exceeded. Please wait before retrying.",
        )


def get_current_session(
    authorization: str | None = Header(default=None),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> tuple[User, UserSession]:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")
    token = authorization.split(" ", 1)[1].strip()
    session_row = validate_session_token(db, token, settings)
    if session_row is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Session expired, locked, or revoked.")
    user = db.get(User, session_row.user_id)
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Authentication required.")
    return user, session_row


@router.post("/register", response_model=RegisterResponse, status_code=status.HTTP_201_CREATED)
def register(
    payload: RegisterRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> RegisterResponse:
    _enforce_rate_limit(request)
    try:
        user, recovery_code = register_user(
            db,
            username=payload.username,
            master_password=payload.master_password,
            device_id=payload.device_id,
            device_name=payload.device_name,
            platform=payload.platform,
        )
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return RegisterResponse(
        user_id=user.id,
        username=user.username,
        recovery_code=recovery_code,
        message="Account created. Store your one-time recovery code securely offline.",
    )


@router.post("/login", response_model=TokenResponse)
def login(
    payload: LoginRequest,
    request: Request,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> TokenResponse:
    _enforce_rate_limit(request)
    try:
        user, token = authenticate_user(
            db,
            username=payload.username,
            master_password=payload.master_password,
            device_id=payload.device_id,
            device_name=payload.device_name,
            platform=payload.platform,
            ip_address=_client_ip(request),
            settings=settings,
            idle_timeout_minutes=payload.idle_timeout_minutes,
        )
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc

    return TokenResponse(
        access_token=token,
        username=user.username,
        idle_timeout_minutes=payload.idle_timeout_minutes or settings.session_idle_timeout_minutes,
    )


@router.post("/logout")
def logout(
    ctx: tuple[User, UserSession] = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    user, session_row = ctx
    logout_session(db, session_row.token_jti, user.id)
    return {"message": "Session securely logged out."}


@router.get("/session", response_model=SessionStatusOut)
def session_status(
    ctx: tuple[User, UserSession] = Depends(get_current_session),
) -> SessionStatusOut:
    user, session_row = ctx
    return SessionStatusOut(
        username=user.username,
        device_id=session_row.device_id,
        idle_timeout_minutes=session_row.idle_timeout_minutes,
        expires_at=session_row.expires_at,
    )


@router.post("/recover", response_model=RecoveryResponse)
def recover_password(
    payload: RecoveryRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> RecoveryResponse:
    _enforce_rate_limit(request)
    try:
        new_code = recover_master_password(
            db,
            username=payload.username,
            recovery_code=payload.recovery_code,
            new_master_password=payload.new_master_password,
        )
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return RecoveryResponse(
        message="Master password updated and previous sessions revoked.",
        new_recovery_code=new_code,
    )


@router.get("/devices", response_model=list[DeviceOut])
def list_devices(
    ctx: tuple[User, UserSession] = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> list[DeviceOut]:
    user, _ = ctx
    devices = list(db.scalars(select(AuthorizedDevice).where(AuthorizedDevice.user_id == user.id)))
    return [
        DeviceOut(
            device_id=d.device_id,
            device_name=d.device_name,
            platform=d.platform,
            is_authorized=d.is_authorized,
            last_seen_at=d.last_seen_at,
        )
        for d in devices
    ]


@router.post("/devices/authorize", response_model=DeviceOut)
def update_device(
    payload: DeviceAuthorizationRequest,
    ctx: tuple[User, UserSession] = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> DeviceOut:
    user, _ = ctx
    try:
        device = set_device_authorization(db, user.id, payload.device_id, payload.is_authorized)
    except AuthError as exc:
        raise HTTPException(status_code=exc.status_code, detail=exc.message) from exc
    return DeviceOut(
        device_id=device.device_id,
        device_name=device.device_name,
        platform=device.platform,
        is_authorized=device.is_authorized,
        last_seen_at=device.last_seen_at,
    )
