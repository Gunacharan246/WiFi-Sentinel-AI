"""Security report persistence and downloadable PDF API routes."""

from __future__ import annotations

import json
from dataclasses import asdict

from fastapi import APIRouter, Depends, HTTPException, Response, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.auth import User, UserSession
from app.models.network import SecurityReport
from app.routes.auth import get_current_session
from app.schemas.platform import ReportGenerateRequest, SecurityReportOut
from app.services.auth_service import log_security_event
from app.services.pdf_report import (
    SecurityReportPayload,
    build_report_payload,
    render_report_pdf_bytes,
)

router = APIRouter(prefix="/api/v1/reports", tags=["Security Reports"])


@router.post("/generate", response_model=SecurityReportOut, status_code=status.HTTP_201_CREATED)
def generate_report(
    payload: ReportGenerateRequest,
    ctx: tuple[User, UserSession] = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> SecurityReportOut:
    user, _ = ctx
    report_data = build_report_payload(payload.networks, extra_recommendations=payload.extra_recommendations)
    row = SecurityReport(
        user_id=user.id,
        scan_id=payload.scan_id,
        risk_level=report_data.risk_classification,
        security_score=report_data.overall_score,
        recommendation="\n".join(report_data.ai_recommendations),
        summary=report_data.final_summary,
        report_payload_json=json.dumps(asdict(report_data)),
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    log_security_event(db, "REPORT_GENERATED", "SUCCESS", f"report_id={row.id}", user_id=user.id)
    return SecurityReportOut(
        id=row.id,
        scan_id=row.scan_id,
        risk_level=row.risk_level,
        security_score=row.security_score,
        recommendation=row.recommendation,
        summary=row.summary,
        created_at=row.created_at,
    )


@router.get("/", response_model=list[SecurityReportOut])
def list_reports(
    ctx: tuple[User, UserSession] = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> list[SecurityReportOut]:
    user, _ = ctx
    rows = list(
        db.scalars(
            select(SecurityReport)
            .where(SecurityReport.user_id == user.id)
            .order_by(SecurityReport.created_at.desc())
        )
    )
    return [
        SecurityReportOut(
            id=r.id,
            scan_id=r.scan_id,
            risk_level=r.risk_level,
            security_score=r.security_score,
            recommendation=r.recommendation,
            summary=r.summary,
            created_at=r.created_at,
        )
        for r in rows
    ]


@router.get("/{report_id}/pdf")
def download_report_pdf(
    report_id: int,
    ctx: tuple[User, UserSession] = Depends(get_current_session),
    db: Session = Depends(get_db),
) -> Response:
    user, _ = ctx
    row = db.scalar(
        select(SecurityReport).where(SecurityReport.id == report_id, SecurityReport.user_id == user.id)
    )
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Security report not found.")

    raw = json.loads(row.report_payload_json)
    payload = SecurityReportPayload(**raw)
    pdf_bytes = render_report_pdf_bytes(payload)
    log_security_event(db, "REPORT_PDF_DOWNLOADED", "SUCCESS", f"report_id={row.id}", user_id=user.id)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="wifi_sentinel_report_{row.id}.pdf"'},
    )
