"""Typed HTTP client connecting Windows Desktop to the FastAPI backend.

Strictly transmits non-secret network telemetry, auth tokens, and opaque vault references.
Never transmits raw Wi-Fi passwords.
"""

from __future__ import annotations

from typing import Any

import httpx

from wifi.models import DiscoveredNetwork


class SentinelApiClient:
    def __init__(
        self,
        base_url: str = "http://127.0.0.1:8000",
        client: httpx.Client | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self._client = client or httpx.Client(base_url=self.base_url, timeout=10.0)
        self._access_token: str | None = None

    @property
    def is_connected(self) -> bool:
        return self._access_token is not None

    def _headers(self) -> dict[str, str]:
        if not self._access_token:
            return {}
        return {"Authorization": f"Bearer {self._access_token}"}

    def health(self) -> dict[str, Any]:
        resp = self._client.get("/health")
        resp.raise_for_status()
        return resp.json()

    def register(self, username: str, master_password: str, device_id: str, device_name: str) -> dict[str, Any]:
        resp = self._client.post(
            "/api/v1/auth/register",
            json={
                "username": username,
                "master_password": master_password,
                "device_id": device_id,
                "device_name": device_name,
                "platform": "windows",
            },
        )
        resp.raise_for_status()
        return resp.json()

    def login(self, username: str, master_password: str, device_id: str, device_name: str) -> str:
        resp = self._client.post(
            "/api/v1/auth/login",
            json={
                "username": username,
                "master_password": master_password,
                "device_id": device_id,
                "device_name": device_name,
                "platform": "windows",
            },
        )
        resp.raise_for_status()
        token = resp.json()["access_token"]
        self._access_token = token
        return token

    def get_profile(self) -> dict[str, Any]:
        resp = self._client.get("/api/v1/profile/me", headers=self._headers())
        resp.raise_for_status()
        return resp.json()

    def submit_scans(self, networks: list[DiscoveredNetwork]) -> list[dict[str, Any]]:
        payload = {
            "networks": [
                {
                    "ssid": n.ssid,
                    "bssid": n.bssid,
                    "security_protocol": n.security_protocol,
                    "cipher": n.cipher,
                    "signal_dbm": max(-110, min(0, n.signal_dbm)),
                    "frequency_mhz": n.frequency_mhz,
                    "channel": n.channel,
                    "is_hidden": (n.ssid == "<Hidden SSID>"),
                }
                for n in networks
            ]
        }
        resp = self._client.post("/api/v1/scans/", json=payload, headers=self._headers())
        resp.raise_for_status()
        return resp.json()

    def get_scan_history(self) -> list[dict[str, Any]]:
        resp = self._client.get("/api/v1/scans/", headers=self._headers())
        resp.raise_for_status()
        return resp.json()

    def assess_ai(self, net: DiscoveredNetwork) -> dict[str, Any]:
        resp = self._client.post(
            "/api/v1/ai/assess",
            json={
                "network": {
                    "ssid": net.ssid,
                    "bssid": net.bssid,
                    "security_protocol": net.security_protocol,
                    "cipher": net.cipher,
                    "signal_dbm": max(-110, min(0, net.signal_dbm)),
                    "frequency_mhz": net.frequency_mhz,
                    "channel": net.channel,
                    "is_hidden": (net.ssid == "<Hidden SSID>"),
                }
            },
            headers=self._headers(),
        )
        resp.raise_for_status()
        return resp.json()

    def generate_and_download_report(self, networks: list[DiscoveredNetwork]) -> tuple[dict[str, Any], bytes]:
        payload = {
            "networks": [
                {
                    "ssid": n.ssid,
                    "bssid": n.bssid,
                    "security_protocol": n.security_protocol,
                    "cipher": n.cipher,
                    "signal_dbm": max(-110, min(0, n.signal_dbm)),
                    "frequency_mhz": n.frequency_mhz,
                    "channel": n.channel,
                    "is_hidden": (n.ssid == "<Hidden SSID>"),
                }
                for n in networks
            ]
        }
        gen = self._client.post("/api/v1/reports/generate", json=payload, headers=self._headers())
        gen.raise_for_status()
        meta = gen.json()
        pdf_resp = self._client.get(f"/api/v1/reports/{meta['id']}/pdf", headers=self._headers())
        pdf_resp.raise_for_status()
        return meta, pdf_resp.content

    def logout(self) -> None:
        if self._access_token:
            self._client.post("/api/v1/auth/logout", headers=self._headers())
            self._access_token = None
