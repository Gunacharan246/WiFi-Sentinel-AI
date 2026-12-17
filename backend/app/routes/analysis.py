"""Security analysis, network comparison, and AI assessment API routes."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from app.ai_engine.predictor import AiSecurityPredictor
from app.models.auth import User, UserSession
from app.routes.auth import get_current_session
from app.schemas.analysis import (
    NetworkAnalysisInput,
    NetworkAnalysisResult,
    NetworkComparisonResponse,
)
from app.schemas.platform import AiAssessOut, AiAssessRequest
from app.services.security_analyzer import analyze_network_configuration, compare_networks

router = APIRouter(prefix="/api/v1", tags=["Analysis & AI"])
_predictor = AiSecurityPredictor()


@router.post("/analysis/evaluate", response_model=NetworkAnalysisResult)
def evaluate_network(
    payload: NetworkAnalysisInput,
    _ctx: tuple[User, UserSession] = Depends(get_current_session),
) -> NetworkAnalysisResult:
    return analyze_network_configuration(payload)


@router.post("/analysis/compare", response_model=NetworkComparisonResponse)
def compare_network_configs(
    payload: list[NetworkAnalysisInput],
    _ctx: tuple[User, UserSession] = Depends(get_current_session),
) -> NetworkComparisonResponse:
    return compare_networks(payload)


@router.post("/ai/assess", response_model=AiAssessOut)
def ai_assess_network(
    payload: AiAssessRequest,
    _ctx: tuple[User, UserSession] = Depends(get_current_session),
) -> AiAssessOut:
    res = _predictor.assess(
        payload.network,
        wps_advertised=payload.wps_advertised,
        pmf_enabled=payload.pmf_enabled,
        beacon_interval_ms=payload.beacon_interval_ms,
    )
    return AiAssessOut(
        ssid=res.ssid,
        predicted_risk_level=res.predicted_risk_level,
        risk_confidence=res.risk_confidence,
        predicted_security_score=res.predicted_security_score,
        is_anomaly=res.is_anomaly,
        anomaly_note=res.anomaly_note,
        risk_explanation=res.risk_explanation,
        recommendations=res.recommendations,
        model_backend=res.model_backend,
        disclaimer=res.disclaimer,
    )
