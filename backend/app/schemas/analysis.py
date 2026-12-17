"""Pydantic schemas for Wi-Fi security analysis and network comparison."""

from __future__ import annotations

from typing import Literal
from pydantic import BaseModel, Field

RiskLevel = Literal["Low", "Medium", "High", "Critical"]


class NetworkAnalysisInput(BaseModel):
    ssid: str = Field(min_length=1, max_length=128)
    bssid: str = Field(default="00:00:00:00:00:00", max_length=64)
    security_protocol: str = Field(min_length=1, max_length=32)
    cipher: str = Field(default="Unknown", max_length=32)
    signal_dbm: int = Field(default=-65, ge=-110, le=0)
    frequency_mhz: int | None = Field(default=None, ge=2400, le=7200)
    channel: int | None = Field(default=None, ge=1, le=233)
    is_hidden: bool = False


class NetworkAnalysisResult(BaseModel):
    ssid: str
    security_protocol: str
    security_score: int = Field(ge=0, le=100)
    risk_level: RiskLevel
    encryption_explanation: str
    observed_facts: list[str]
    inferred_risks: list[str]
    unknown_information: list[str]
    configuration_weaknesses: list[str]
    recommendations: list[str]


class NetworkComparisonResponse(BaseModel):
    compared_count: int
    ranked_networks: list[NetworkAnalysisResult]
    best_network_ssid: str | None
    comparison_summary: str
