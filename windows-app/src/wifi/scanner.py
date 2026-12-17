"""OS-compliant Windows Wi-Fi discovery via netsh wlan interfaces."""

from __future__ import annotations

import re
import subprocess
from typing import Sequence

from wifi.models import (
    DiscoveredNetwork,
    ScanResultBundle,
    channel_to_frequency_mhz,
    normalize_protocol,
    signal_percent_to_dbm,
)


def parse_netsh_interfaces(output: str) -> tuple[str | None, str | None, str]:
    """Parse `netsh wlan show interfaces` for connected SSID, BSSID, and adapter state."""
    state = "disconnected"
    ssid: str | None = None
    bssid: str | None = None
    for raw in output.splitlines():
        line = raw.strip()
        if ":" not in line:
            continue
        key, val = [part.strip() for part in line.split(":", 1)]
        low_key = key.lower()
        if low_key == "state":
            state = val.lower()
        elif low_key == "ssid":
            ssid = val or None
        elif low_key in ("ap bssid", "bssid"):
            bssid = val.lower() or None
    if state != "connected":
        return None, None, state
    return ssid, bssid, state


def _build_warnings(protocol: str, cipher: str, is_hidden: bool) -> list[str]:
    warnings: list[str] = []
    if protocol == "Open":
        warnings.append("Open network: wireless traffic is unencrypted.")
    elif protocol == "WEP":
        warnings.append("Legacy WEP protocol: cryptographically broken.")
    elif protocol == "WPA":
        warnings.append("Legacy WPA (WPA1): upgrade router to WPA2-AES or WPA3.")
    if "TKIP" in cipher.upper():
        warnings.append("Deprecated TKIP cipher detected; prefer CCMP (AES) or GCMP.")
    if is_hidden:
        warnings.append("Hidden SSID broadcast: provides obscurity, not cryptographic security.")
    return warnings


def parse_netsh_networks(
    output: str,
    connected_ssid: str | None = None,
    connected_bssid: str | None = None,
    discovered_at: str | None = None,
) -> list[DiscoveredNetwork]:
    """Parse `netsh wlan show networks mode=bssid` output into DiscoveredNetwork records."""
    timestamp = discovered_at or ScanResultBundle.now_iso()
    networks: list[DiscoveredNetwork] = []

    current_ssid = ""
    current_auth = ""
    current_cipher = ""
    current_bssid_data: dict[str, str] | None = None

    def flush_bssid() -> None:
        nonlocal current_bssid_data
        if not current_bssid_data:
            return
        bssid = current_bssid_data.get("bssid", "00:00:00:00:00:00").lower()
        sig_match = re.search(r"(\d+)", current_bssid_data.get("signal", "0"))
        sig_pct = int(sig_match.group(1)) if sig_match else 0
        chan_match = re.search(r"(\d+)", current_bssid_data.get("channel", ""))
        channel = int(chan_match.group(1)) if chan_match else None
        band = current_bssid_data.get("band", "2.4 GHz")
        radio = current_bssid_data.get("radio", "")
        protocol = normalize_protocol(current_auth, current_cipher)
        is_hidden = not bool(current_ssid.strip())
        display_ssid = current_ssid.strip() or "<Hidden SSID>"
        is_connected = (
            (connected_bssid and bssid == connected_bssid.lower())
            or (connected_ssid and display_ssid == connected_ssid and not is_hidden)
        )
        networks.append(
            DiscoveredNetwork(
                ssid=display_ssid,
                bssid=bssid,
                signal_percent=sig_pct,
                signal_dbm=signal_percent_to_dbm(sig_pct),
                frequency_mhz=channel_to_frequency_mhz(channel, band),
                band=band,
                channel=channel,
                security_protocol=protocol,
                cipher=current_cipher or "Unknown",
                auth_raw=current_auth or "Unknown",
                network_status="Connected" if is_connected else "Available",
                discovery_timestamp=timestamp,
                radio_type=radio,
                security_warnings=_build_warnings(protocol, current_cipher, is_hidden),
            )
        )
        current_bssid_data = None

    for raw in output.splitlines():
        line = raw.strip()
        if not line or ":" not in line:
            continue
        key, val = [part.strip() for part in line.split(":", 1)]

        if re.match(r"^SSID\s+\d+$", key, re.IGNORECASE):
            flush_bssid()
            current_ssid = val
            current_auth = ""
            current_cipher = ""
        elif key.lower() == "authentication":
            current_auth = val
        elif key.lower() == "encryption":
            current_cipher = val
        elif re.match(r"^BSSID\s+\d+$", key, re.IGNORECASE):
            flush_bssid()
            current_bssid_data = {"bssid": val}
        elif current_bssid_data is not None:
            low_k = key.lower()
            if low_k == "signal":
                current_bssid_data["signal"] = val
            elif low_k == "radio type":
                current_bssid_data["radio"] = val
            elif low_k == "band":
                current_bssid_data["band"] = val
            elif low_k == "channel":
                current_bssid_data["channel"] = val

    flush_bssid()
    return networks


def filter_and_sort_networks(
    networks: Sequence[DiscoveredNetwork],
    search_query: str = "",
    protocol_filter: str = "All",
    descending_signal: bool = True,
) -> list[DiscoveredNetwork]:
    """Filter networks by SSID query and security protocol, then sort by signal strength."""
    q = search_query.strip().lower()
    filtered = [
        net
        for net in networks
        if (not q or q in net.ssid.lower() or q in net.bssid.lower())
        and (protocol_filter == "All" or net.security_protocol.lower() == protocol_filter.lower())
    ]
    return sorted(filtered, key=lambda n: n.signal_percent, reverse=descending_signal)


class WindowsWifiScanner:
    """Native Windows WLAN discovery service respecting OS restrictions."""

    def scan(self) -> ScanResultBundle:
        ts = ScanResultBundle.now_iso()
        try:
            iface_proc = subprocess.run(
                ["netsh", "wlan", "show", "interfaces"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            net_proc = subprocess.run(
                ["netsh", "wlan", "show", "networks", "mode=bssid"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
        except OSError as exc:
            return ScanResultBundle(
                networks=[],
                connected_ssid=None,
                connected_bssid=None,
                timestamp=ts,
                status_message="Windows WLAN command unavailable.",
                error_message=str(exc),
            )
        except subprocess.TimeoutExpired:
            return ScanResultBundle(
                networks=[],
                connected_ssid=None,
                connected_bssid=None,
                timestamp=ts,
                status_message="Wi-Fi scan timed out.",
                error_message="OS WLAN interface did not respond within 10 seconds.",
            )

        combined_err = (net_proc.stdout + "\n" + net_proc.stderr).strip()
        if net_proc.returncode != 0:
            if "location" in combined_err.lower() or "access is denied" in combined_err.lower():
                msg = "Windows Location permission is required by the OS for Wi-Fi scanning."
            elif "no wireless interface" in combined_err.lower():
                msg = "No active wireless interface found on this device."
            else:
                msg = combined_err or "Unable to query Windows WLAN networks."
            return ScanResultBundle(
                networks=[],
                connected_ssid=None,
                connected_bssid=None,
                timestamp=ts,
                status_message="Scan blocked by OS policy or missing adapter.",
                error_message=msg,
            )

        conn_ssid, conn_bssid, _ = parse_netsh_interfaces(iface_proc.stdout)
        networks = parse_netsh_networks(
            net_proc.stdout,
            connected_ssid=conn_ssid,
            connected_bssid=conn_bssid,
            discovered_at=ts,
        )
        return ScanResultBundle(
            networks=networks,
            connected_ssid=conn_ssid,
            connected_bssid=conn_bssid,
            timestamp=ts,
            status_message=f"Discovered {len(networks)} visible access point(s).",
        )
