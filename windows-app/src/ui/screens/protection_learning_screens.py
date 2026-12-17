"""Screens 9-12: Connection Manager, Password Vault, Education Lab, Security Reports."""

from __future__ import annotations

from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QPushButton,
)

from core.navigation import ScreenId
from ui.components.widgets import RiskBadge, SentinelCard
from ui.screens.base_screen import BaseScreen
from wifi.connection_manager import WindowsConnectionManager
from wifi.models import DiscoveredNetwork


class ConnectionManagerScreen(BaseScreen):
    """Screen 9: Authorized Wi-Fi connection manager."""

    def __init__(
        self,
        navigate,
        notify,
        conn_manager: WindowsConnectionManager | None = None,
        parent=None,
    ) -> None:
        super().__init__(ScreenId.CONNECTION_MANAGER, navigate, notify, parent)
        self.conn_manager = conn_manager or WindowsConnectionManager()
        self._networks: list[DiscoveredNetwork] = []

        refresh_btn = QPushButton("Refresh Status")
        refresh_btn.setObjectName("SecondaryButton")
        refresh_btn.clicked.connect(self.refresh_status)
        self.header_actions.addWidget(refresh_btn)

        status_card = SentinelCard("Active Connection Status", "Live OS WLAN interface state.")
        self.status_badge = RiskBadge("Low")
        self.status_label = QLabel("Status: Ready")
        self.status_label.setWordWrap(True)
        disconnect_btn = QPushButton("Disconnect Current Wi-Fi")
        disconnect_btn.setObjectName("DangerButton")
        disconnect_btn.clicked.connect(self._handle_disconnect)
        status_card.card_layout.addWidget(self.status_badge)
        status_card.card_layout.addWidget(self.status_label)
        status_card.card_layout.addWidget(disconnect_btn)
        self.body_layout.addWidget(status_card)

        connect_card = SentinelCard(
            "Connect to Authorized Network",
            "Requires explicit user confirmation and manually entered authorized credentials.",
        )
        self.network_combo = QComboBox()
        self.passphrase_input = QLineEdit()
        self.passphrase_input.setPlaceholderText("Enter Wi-Fi passphrase manually (not required for Open)")
        self.passphrase_input.setEchoMode(QLineEdit.EchoMode.Password)

        self.confirm_checkbox = QCheckBox(
            "I confirm I am authorized to connect to this Wi-Fi network."
        )
        self.connect_feedback = QLabel("")
        self.connect_feedback.setWordWrap(True)

        btn_row = QHBoxLayout()
        connect_btn = QPushButton("Connect (Authorized)")
        connect_btn.setObjectName("PrimaryButton")
        connect_btn.clicked.connect(self._handle_connect)
        scan_btn = QPushButton("Scan / Select Network")
        scan_btn.setObjectName("SecondaryButton")
        scan_btn.clicked.connect(lambda: self.navigate(ScreenId.WIFI_DISCOVERY))
        vault_btn = QPushButton("Open Encrypted Vault")
        vault_btn.setObjectName("SecondaryButton")
        vault_btn.clicked.connect(lambda: self.navigate(ScreenId.PASSWORD_VAULT))
        btn_row.addWidget(connect_btn)
        btn_row.addWidget(scan_btn)
        btn_row.addWidget(vault_btn)

        connect_card.card_layout.addWidget(QLabel("Discovered Network"))
        connect_card.card_layout.addWidget(self.network_combo)
        connect_card.card_layout.addWidget(QLabel("Authorized Passphrase"))
        connect_card.card_layout.addWidget(self.passphrase_input)
        connect_card.card_layout.addWidget(self.confirm_checkbox)
        connect_card.card_layout.addWidget(self.connect_feedback)
        connect_card.card_layout.addLayout(btn_row)
        self.body_layout.addWidget(connect_card)

        auth_card = SentinelCard(
            "Previously Authorized Networks",
            "Profile names only (OS credentials are never extracted or displayed).",
        )
        self.authorized_list = QListWidget()
        self.authorized_list.setMaximumHeight(150)
        remove_btn = QPushButton("Remove Selected Authorized Network")
        remove_btn.setObjectName("SecondaryButton")
        remove_btn.clicked.connect(self._handle_remove_profile)
        auth_card.card_layout.addWidget(self.authorized_list)
        auth_card.card_layout.addWidget(remove_btn)
        self.body_layout.addWidget(auth_card)

        self.finish_layout()
        self.refresh_authorized_list()

    def set_discovered_networks(self, networks: list[DiscoveredNetwork], selected_ssid: str | None = None) -> None:
        self._networks = list(networks)
        self.network_combo.clear()
        for net in self._networks:
            self.network_combo.addItem(f"{net.ssid} ({net.security_protocol}, {net.signal_percent}%)", net.ssid)
        if selected_ssid:
            idx = self.network_combo.findData(selected_ssid)
            if idx >= 0:
                self.network_combo.setCurrentIndex(idx)

    def refresh_status(self) -> None:
        res = self.conn_manager.get_status()
        self.status_badge.setText(f"● {res.status.upper()}")
        self.status_label.setText(f"{res.message}" + (f" (BSSID: {res.bssid})" if res.bssid else ""))

    def refresh_authorized_list(self) -> None:
        self.authorized_list.clear()
        for entry in self.conn_manager.list_authorized_networks():
            self.authorized_list.addItem(f"{entry.ssid} [{entry.security_protocol}]")

    def _selected_network(self) -> DiscoveredNetwork | None:
        idx = self.network_combo.currentIndex()
        if 0 <= idx < len(self._networks):
            return self._networks[idx]
        return None

    def _handle_connect(self) -> None:
        net = self._selected_network()
        if net is None:
            self.connect_feedback.setText("Run Wi-Fi Discovery and select a network first.")
            self.connect_feedback.setStyleSheet("color: #F59E0B;")
            return
        res = self.conn_manager.connect(
            net,
            passphrase=self.passphrase_input.text(),
            user_confirmed=self.confirm_checkbox.isChecked(),
        )
        self.passphrase_input.clear()
        self.connect_feedback.setText(f"{res.status}: {res.message}")
        self.connect_feedback.setStyleSheet("color: #10B981;" if res.success else "color: #EF4444;")
        self.notify(res.message)
        if res.success:
            self.confirm_checkbox.setChecked(False)
            self.refresh_authorized_list()
            self.refresh_status()

    def _handle_disconnect(self) -> None:
        res = self.conn_manager.disconnect()
        self.status_badge.setText(f"● {res.status.upper()}")
        self.status_label.setText(res.message)
        self.notify(res.message)

    def _handle_remove_profile(self) -> None:
        item = self.authorized_list.currentItem()
        if item is None:
            self.notify("Select an authorized network entry first.")
            return
        ssid = item.text().split(" [", 1)[0]
        res = self.conn_manager.remove_authorized_network(ssid, user_confirmed=True)
        self.notify(res.message)
        self.refresh_authorized_list()


class PasswordVaultScreen(BaseScreen):
    """Screen 10: AES-256-GCM encrypted local credential vault."""

    def __init__(self, navigate, notify, parent=None) -> None:
        super().__init__(ScreenId.PASSWORD_VAULT, navigate, notify, parent)

        lock_btn = QPushButton("Lock Vault Now")
        lock_btn.setObjectName("DangerButton")
        lock_btn.clicked.connect(lambda: self.notify("Vault locked (AES-256-GCM + DPAPI implemented in Phase 8)."))
        self.header_actions.addWidget(lock_btn)

        card = SentinelCard(
            "Zero-Leakage Credential Storage",
            "Passwords stay encrypted on this device with AES-256-GCM & Windows DPAPI. Masked by default; re-auth required to reveal.",
        )
        badge = RiskBadge("Low")
        badge.setText("● AES-256-GCM + DPAPI PROTECTED")
        card.card_layout.addWidget(badge)
        card.card_layout.addWidget(QLabel("No credentials are ever logged, reported, or transmitted to the AI backend."))
        self.body_layout.addWidget(card)
        self.finish_layout()


class EducationLabScreen(BaseScreen):
    """Screen 11: Interactive Cybersecurity Education Lab (fictional networks only)."""

    def __init__(self, navigate, notify, parent=None) -> None:
        super().__init__(ScreenId.EDUCATION_LAB, navigate, notify, parent)

        modules = [
            ("A. Wi-Fi Security Fundamentals", "Frames, beacons, BSSID/SSID, and wireless threat surface."),
            ("B. WPA2 vs WPA3", "4-way handshake vs SAE (Dragonfly) & forward secrecy."),
            ("C. Encryption Concepts", "RC4/TKIP deprecation vs CCMP-AES & GCMP-256."),
            ("D. Password Strength Lab", "Local entropy calculation on user-typed test strings."),
            ("E. Router Hardening", "Disabling WPS, updating firmware, guest network isolation."),
            ("F. Authentication Concepts", "PSK vs 802.1X/RADIUS enterprise authentication."),
            ("G. Network Security Risks", "Open AP risks, rogue AP indicators, downgrade risks."),
            ("H. Simulated Scenarios", "Fictional lab networks with synthetic security configurations."),
        ]
        for title, desc in modules:
            c = SentinelCard(title, desc)
            btn = QPushButton("Explore Module")
            btn.setObjectName("SecondaryButton")
            btn.clicked.connect(lambda _=False, t=title: self.notify(f"Selected '{t}' — full interactive lab launches in Phase 9."))
            c.card_layout.addWidget(btn)
            self.body_layout.addWidget(c)
        self.finish_layout()


class SecurityReportsScreen(BaseScreen):
    """Screen 12: Downloadable PDF report generator (zero credentials)."""

    def __init__(self, navigate, notify, parent=None) -> None:
        super().__init__(ScreenId.SECURITY_REPORTS, navigate, notify, parent)

        card = SentinelCard(
            "PDF Security Report Generator",
            "Preview and export clean security assessment reports containing scan metrics, scores, risks, and AI recommendations — never passwords.",
        )
        preview_btn = QPushButton("Preview Latest Summary")
        preview_btn.setObjectName("PrimaryButton")
        preview_btn.clicked.connect(lambda: self.notify("PDF generator & preview engine will activate in Phase 10."))
        card.card_layout.addWidget(preview_btn)
        self.body_layout.addWidget(card)
        self.finish_layout()
