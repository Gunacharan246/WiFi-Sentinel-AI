"""Scan history and reference-only authorized network API routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.auth import User, UserSession
from app.models.network import AuthorizedNetwork, NetworkScan
from app.routes.auth import get_current_session
from app.schemas.platform import (
    AuthorizedNetworkCreate,
    AuthorizedNetworkOut,
    NetworkScanOut,
    ScanCreateBatch,
)
from app.services.auth_service import log_security_event
from app.services.security_analyzer import analyze_network_configuration

router = APIRouter(prefix="/api/v1", tags=["Scans & Authorized Networks"])


@router.post("/scans/", response_model=list[NetworkScanOut], status_code=status.HTTP_201_CREATED)
def record_scan_batch(
    payload: ScanCreateBatch,
    ctx: tuple[User, UserSession] = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> list[NetworkScanOut]:
    user, _ = ctx
    created: list[NetworkScan] = []
    for net in payload.networks:
        analysis = analyze_network_configuration(net)
        row = NetworkScan(
            user_id=user.id,
            ssid=net.ssid,
            bssid_masked=net.bssid,
            security_type=analysis.security_protocol,
            cipher=net.cipher,
            signal_strength=net.signal_dbm,
            frequency_mhz=net.frequency_mhz,
            channel=net.channel,
            risk_score=analysis.security_score,
            risk_level=analysis.risk_level,
        )
        db.add(row)
        created.append(row)
    db.commit()
    for r in created:
        db.refresh(r)

    log_security_event(db, "SCAN_RECORDED", "SUCCESS", f"count={len(created)}", user_id=user.id)
    return [
        NetworkScanOut(
            id=r.id,
            ssid=r.ssid,
            bssid_masked=r.bssid_masked,
            security_type=r.security_type,
            cipher=r.cipher,
            signal_strength=r.signal_strength,
            frequency_mhz=r.frequency_mhz,
            channel=r.channel,
            risk_score=r.risk_score,
            risk_level=r.risk_level,
            scan_timestamp=r.scan_timestamp,
        )
        for r in created
    ]


@router.get("/scans/", response_model=list[NetworkScanOut])
def list_scan_history(
    limit: int = 50,
    ctx: tuple[User, UserSession] = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> list[NetworkScanOut]:
    user, _ = ctx
    bounded = max(1, min(200, limit))
    rows = list(
        db.scalars(
            select(NetworkScan)
            .where(NetworkScan.user_id == user.id)
            .order_by(NetworkScan.scan_timestamp.desc())
            .limit(bounded)
        )
    )
    return [
        NetworkScanOut(
            id=r.id,
            ssid=r.ssid,
            bssid_masked=r.bssid_masked,
            security_type=r.security_type,
            cipher=r.cipher,
            signal_strength=r.signal_strength,
            frequency_mhz=r.frequency_mhz,
            channel=r.channel,
            risk_score=r.risk_score,
            risk_level=r.risk_level,
            scan_timestamp=r.scan_timestamp,
        )
        for r in rows
    ]


@router.post("/authorized-networks/", response_model=AuthorizedNetworkOut, status_code=status.HTTP_201_CREATED)
def add_authorized_network_ref(
    payload: AuthorizedNetworkCreate,
    ctx: tuple[User, UserSession] = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> AuthorizedNetworkOut:
    user, _ = ctx
    row = AuthorizedNetwork(
        user_id=user.id,
        ssid=payload.ssid,
        security_type=payload.security_type,
        encrypted_credential_reference=payload.encrypted_credential_reference,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    log_security_event(db, "AUTHORIZED_NETWORK_REF_ADDED", "SUCCESS", f"ssid={row.ssid}", user_id=user.id)
    return AuthorizedNetworkOut(
        id=row.id,
        ssid=row.ssid,
        security_type=row.security_type,
        encrypted_credential_reference=row.encrypted_credential_reference,
        created_at=row.created_at,
    )


@router.get("/authorized-networks/", response_model=list[AuthorizedNetworkOut])
def list_authorized_network_refs(
    ctx: tuple[User, UserSession] = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> list[AuthorizedNetworkOut]:
    user, _ = ctx
    rows = list(db.scalars(select(AuthorizedNetwork).where(AuthorizedNetwork.user_id == user.id)))
    return [
        AuthorizedNetworkOut(
            id=r.id,
            ssid=r.ssid,
            security_type=r.security_type,
            encrypted_credential_reference=r.encrypted_credential_reference,
            created_at=r.created_at,
        )
        for r in rows
    ]


@router.delete("/authorized-networks/{entry_id}")
def delete_authorized_network_ref(
    entry_id: int,
    ctx: tuple[User, UserSession] = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    user, _ = ctx
    row = db.scalar(
        select(AuthorizedNetwork).where(AuthorizedNetwork.id == entry_id, AuthorizedNetwork.user_id == user.id)
    )
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Authorized network reference not found.")
    db.delete(row)
    db.commit()
    return {"message": "Authorized network reference removed."}
