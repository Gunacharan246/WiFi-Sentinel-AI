"""Pydantic v2 schemas for authentication, device management, and password recovery."""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from pydantic import BaseModel, Field


class RegisterRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    master_password: str = Field(min_length=12, max_length=128)
    device_id: str = Field(min_length=4, max_length=128)
    device_name: str = Field(min_length=2, max_length=128)
    platform: Literal["android", "windows", "cli"] = "windows"


class RegisterResponse(BaseModel):
    user_id: int
    username: str
    recovery_code: str
    message: str


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=64)
    master_password: str = Field(min_length=1, max_length=128)
    device_id: str = Field(min_length=4, max_length=128)
    device_name: str = Field(min_length=2, max_length=128)
    platform: Literal["android", "windows", "cli"] = "windows"
    idle_timeout_minutes: int | None = Field(default=None, ge=1, le=60)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    username: str
    idle_timeout_minutes: int


class RecoveryRequest(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    recovery_code: str = Field(min_length=6, max_length=64)
    new_master_password: str = Field(min_length=12, max_length=128)


class RecoveryResponse(BaseModel):
    message: str
    new_recovery_code: str


class DeviceAuthorizationRequest(BaseModel):
    device_id: str = Field(min_length=4, max_length=128)
    is_authorized: bool


class DeviceOut(BaseModel):
    device_id: str
    device_name: str
    platform: str
    is_authorized: bool
    last_seen_at: datetime


class SessionStatusOut(BaseModel):
    username: str
    device_id: str
    idle_timeout_minutes: int
    expires_at: datetime
