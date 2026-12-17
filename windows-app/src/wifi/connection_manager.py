"""Authorized Wi-Fi connection manager using native Windows WLAN APIs.

Strictly enforces explicit user confirmation and manually entered or authorized
credentials. Never cracks passwords, guesses credentials, or extracts OS keys.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable
from xml.sax.saxutils import escape

from wifi.models import DiscoveredNetwork
from wifi.scanner import parse_netsh_interfaces


@dataclass(frozen=True)
class AuthorizedNetworkEntry:
    ssid: str
    security_protocol: str
    added_at: str


@dataclass(frozen=True)
class ConnectionResult:
    success: bool
    status: str
    message: str
    ssid: str | None = None
    bssid: str | None = None


def build_wlan_profile_xml(ssid: str, security_protocol: str, passphrase: str = "") -> str:
    """Build a sanitized Windows WLAN XML profile for an explicitly authorized connection."""
    clean_ssid = ssid.strip()
    if not clean_ssid:
        raise ValueError("SSID cannot be empty.")

    escaped_ssid = escape(clean_ssid)
    proto = security_protocol.upper()

    if proto == "OPEN":
        auth_block = (
            "<authEncryption>"
            "<authentication>open</authentication>"
            "<encryption>none</encryption>"
            "<useOneX>false</useOneX>"
            "</authEncryption>"
        )
        key_block = ""
    elif proto in ("WPA3", "WPA2"):
        if not passphrase:
            raise ValueError(f"Authorized passphrase is required for {proto}.")
        auth_name = "WPA3SAE" if proto == "WPA3" else "WPA2PSK"
        escaped_key = escape(passphrase)
        auth_block = (
            "<authEncryption>"
            f"<authentication>{auth_name}</authentication>"
            "<encryption>AES</encryption>"
            "<useOneX>false</useOneX>"
            "</authEncryption>"
        )
        key_block = (
            "<sharedKey>"
            "<keyType>passPhrase</keyType>"
            "<protected>false</protected>"
            f"<keyMaterial>{escaped_key}</keyMaterial>"
            "</sharedKey>"
        )
    else:
        raise ValueError(f"Unsupported or insecure protocol for automated profile creation: {security_protocol}")

    return (
        '<?xml version="1.0"?>\n'
        '<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">\n'
        f"  <name>{escaped_ssid}</name>\n"
        "  <SSIDConfig>\n"
        "    <SSID>\n"
        f"      <name>{escaped_ssid}</name>\n"
        "    </SSID>\n"
        "  </SSIDConfig>\n"
        "  <connectionType>ESS</connectionType>\n"
        "  <connectionMode>manual</connectionMode>\n"
        "  <MSM>\n"
        "    <security>\n"
        f"      {auth_block}\n"
        f"      {key_block}\n"
        "    </security>\n"
        "  </MSM>\n"
        "</WLANProfile>\n"
    )


def parse_netsh_profiles(output: str) -> list[str]:
    """Parse profile names from `netsh wlan show profiles` (never reads keys)."""
    profiles: list[str] = []
    for line in output.splitlines():
        m = re.match(r"^\s*All User Profile\s*:\s*(.+)$", line, re.IGNORECASE)
        if m:
            profiles.append(m.group(1).strip())
    return profiles


class WindowsConnectionManager:
    """Manages authorized Wi-Fi connections and OS profile metadata."""

    def __init__(self, runner: Callable[..., subprocess.CompletedProcess[str]] | None = None) -> None:
        self._runner = runner or subprocess.run
        self._authorized: dict[str, AuthorizedNetworkEntry] = {}

    def _run_netsh(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        return self._runner(
            ["netsh", "wlan", *args],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )

    def get_status(self) -> ConnectionResult:
        try:
            proc = self._run_netsh(["show", "interfaces"])
        except (OSError, subprocess.TimeoutExpired) as exc:
            return ConnectionResult(False, "Unavailable", str(exc))
        ssid, bssid, state = parse_netsh_interfaces(proc.stdout)
        if state == "connected" and ssid:
            return ConnectionResult(True, "Connected", f"Connected to {ssid}", ssid=ssid, bssid=bssid)
        return ConnectionResult(True, state.capitalize(), "Not connected to a Wi-Fi network.")

    def connect(
        self,
        network: DiscoveredNetwork,
        passphrase: str,
        user_confirmed: bool,
    ) -> ConnectionResult:
        """Connect to a discovered network only after explicit user confirmation."""
        if not user_confirmed:
            return ConnectionResult(
                False,
                "Authorization Required",
                "Connection blocked: explicit user confirmation is required.",
                ssid=network.ssid,
            )

        if network.ssid == "<Hidden SSID>":
            return ConnectionResult(False, "Blocked", "Specify a valid SSID before connecting.")

        try:
            xml_content = build_wlan_profile_xml(network.ssid, network.security_protocol, passphrase)
        except ValueError as exc:
            return ConnectionResult(False, "Validation Failed", str(exc), ssid=network.ssid)

        tmp_path: Path | None = None
        try:
            fd, raw_path = tempfile.mkstemp(prefix="ws_profile_", suffix=".xml")
            tmp_path = Path(raw_path)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(xml_content)

            add_res = self._run_netsh(["add", "profile", f"filename={tmp_path}", "user=current"])
            if add_res.returncode != 0:
                err = (add_res.stdout + " " + add_res.stderr).strip() or "Failed to register WLAN profile."
                return ConnectionResult(False, "Failed", err, ssid=network.ssid)

            conn_res = self._run_netsh(["connect", f"name={network.ssid}"])
            if conn_res.returncode != 0:
                err = (conn_res.stdout + " " + conn_res.stderr).strip() or "Failed to connect."
                return ConnectionResult(False, "Failed", err, ssid=network.ssid)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return ConnectionResult(False, "Error", str(exc), ssid=network.ssid)
        finally:
            if tmp_path and tmp_path.exists():
                tmp_path.unlink(missing_ok=True)

        self._authorized[network.ssid] = AuthorizedNetworkEntry(
            ssid=network.ssid,
            security_protocol=network.security_protocol,
            added_at=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
        )
        return ConnectionResult(
            True,
            "Connecting",
            f"Authorized connection initiated for {network.ssid}.",
            ssid=network.ssid,
            bssid=network.bssid,
        )

    def disconnect(self) -> ConnectionResult:
        try:
            proc = self._run_netsh(["disconnect"])
        except (OSError, subprocess.TimeoutExpired) as exc:
            return ConnectionResult(False, "Error", str(exc))
        if proc.returncode != 0:
            return ConnectionResult(False, "Failed", (proc.stdout + " " + proc.stderr).strip() or "Disconnect failed.")
        return ConnectionResult(True, "Disconnected", "Disconnected from Wi-Fi network.")

    def list_authorized_networks(self) -> list[AuthorizedNetworkEntry]:
        entries = dict(self._authorized)
        try:
            proc = self._run_netsh(["show", "profiles"])
            if proc.returncode == 0:
                for ssid in parse_netsh_profiles(proc.stdout):
                    if ssid not in entries:
                        entries[ssid] = AuthorizedNetworkEntry(ssid=ssid, security_protocol="OS Profile", added_at="System")
        except (OSError, subprocess.TimeoutExpired):
            pass
        return list(entries.values())

    def remove_authorized_network(self, ssid: str, user_confirmed: bool) -> ConnectionResult:
        if not user_confirmed:
            return ConnectionResult(False, "Authorization Required", "Confirmation required to remove profile.", ssid=ssid)
        self._authorized.pop(ssid, None)
        try:
            proc = self._run_netsh(["delete", "profile", f"name={ssid}"])
            if proc.returncode != 0:
                msg = (proc.stdout + " " + proc.stderr).strip() or "Removed local authorization entry."
                return ConnectionResult(True, "Removed Locally", msg, ssid=ssid)
        except (OSError, subprocess.TimeoutExpired) as exc:
            return ConnectionResult(False, "Error", str(exc), ssid=ssid)
        return ConnectionResult(True, "Removed", f"Removed authorized profile for {ssid}.", ssid=ssid)
