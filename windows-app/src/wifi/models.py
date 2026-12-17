"""Data models and protocol normalization helpers for discovered Wi-Fi networks."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Literal

SecurityProtocol = Literal["WPA3", "WPA2", "WPA", "WEP", "Open", "Unknown"]


def normalize_protocol(auth_text: str, cipher_text: str = "") -> SecurityProtocol:
    """Normalize OS authentication strings into canonical security protocol categories."""
    auth = auth_text.upper()
    cipher = cipher_text.upper()
    if "WPA3" in auth or "SAE" in auth:
        return "WPA3"
    if "WPA2" in auth:
        return "WPA2"
    if "WPA" in auth:
        return "WPA"
    if "WEP" in auth or "WEP" in cipher:
        return "WEP"
    if "OPEN" in auth or (auth and "NONE" in cipher and "WPA" not in auth):
        return "Open"
    return "Unknown"


def channel_to_frequency_mhz(channel: int | None, band: str = "") -> int | None:
    """Convert 802.11 channel and band string into approximate center frequency (MHz)."""
    if channel is None or channel <= 0:
        return None
    b = band.lower()
    if "6" in b and 1 <= channel <= 233:
        return 5950 + (channel * 5)
    if "5" in b or channel > 14:
        return 5000 + (channel * 5)
    if channel == 14:
        return 2484
    if 1 <= channel <= 13:
        return 2407 + (channel * 5)
    return None


def signal_percent_to_dbm(percent: int) -> int:
    """Convert Windows 0-100% signal quality into approximate RSSI dBm."""
    clamped = max(0, min(100, percent))
    return int((clamped / 2.0) - 100)


@dataclass
class DiscoveredNetwork:
    ssid: str
    bssid: str
    signal_percent: int
    signal_dbm: int
    frequency_mhz: int | None
    band: str
    channel: int | None
    security_protocol: SecurityProtocol
    cipher: str
    auth_raw: str
    network_status: str
    discovery_timestamp: str
    radio_type: str = ""
    security_warnings: list[str] = field(default_factory=list)

    @property
    def risk_hint(self) -> str:
        if self.security_protocol in ("Open", "WEP"):
            return "Critical" if self.security_protocol == "Open" else "High"
        if self.security_protocol == "WPA" or "TKIP" in self.cipher.upper():
            return "High"
        if self.security_protocol == "WPA2":
            return "Low"
        if self.security_protocol == "WPA3":
            return "Low"
        return "Medium"


@dataclass
class ScanResultBundle:
    networks: list[DiscoveredNetwork]
    connected_ssid: str | None
    connected_bssid: str | None
    timestamp: str
    status_message: str
    error_message: str | None = None

    @staticmethod
    def now_iso() -> str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
