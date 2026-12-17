"""Pydantic schemas for profile, scans, AI assessments, authorized references, and reports."""

from __future__ import annotations

from datetime import datetime
from pydantic import BaseModel, Field

from app.schemas.analysis import NetworkAnalysisInput


class UserProfileOut(BaseModel):
    user_id: int
    username: str
    is_active: bool
    created_at: datetime
    authorized_device_count: int
    scan_count: int


class SecurityEventOut(BaseModel):
    id: int
    event_type: str
    status: str
    details: str
    timestamp: datetime


class ScanCreateBatch(BaseModel):
    networks: list[NetworkAnalysisInput] = Field(min_length=1, max_length=100)


class NetworkScanOut(BaseModel):
    id: int
    ssid: str
    bssid_masked: str
    security_type: str
    cipher: str
    signal_strength: int
    frequency_mhz: int | None
    channel: int | None
    risk_score: int
    risk_level: str
    scan_timestamp: datetime


class AuthorizedNetworkCreate(BaseModel):
    ssid: str = Field(min_length=1, max_length=128)
    security_type: str = Field(min_length=1, max_length=32)
    encrypted_credential_reference: str = Field(
        min_length=8,
        max_length=128,
        pattern=r"^[A-Za-z0-9\-_:]+$",
        description="Opaque local vault reference ID only; never a raw password.",
    )


class AuthorizedNetworkOut(BaseModel):
    id: int
    ssid: str
    security_type: str
    encrypted_credential_reference: str
    created_at: datetime


class AiAssessRequest(BaseModel):
    network: NetworkAnalysisInput
    wps_advertised: bool = False
    pmf_enabled: bool | None = None
    beacon_interval_ms: int = Field(default=100, ge=20, le=1000)


class AiAssessOut(BaseModel):
    ssid: str
    predicted_risk_level: str
    risk_confidence: float
    predicted_security_score: int
    is_anomaly: bool
    anomaly_note: str
    risk_explanation: str
    recommendations: list[str]
    model_backend: str
    disclaimer: str


class ReportGenerateRequest(BaseModel):
    networks: list[NetworkAnalysisInput] = Field(min_length=1, max_length=100)
    scan_id: int | None = None
    extra_recommendations: list[str] = Field(default_factory=list)


class SecurityReportOut(BaseModel):
    id: int
    scan_id: int | None
    risk_level: str
    security_score: int
    recommendation: str
    summary: str
    created_at: datetime
