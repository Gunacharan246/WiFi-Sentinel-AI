"""Screens 9-12: Connection Manager, Password Vault, Education Lab, Security Reports."""

from __future__ import annotations

from PySide6.QtWidgets import QHBoxLayout, QLabel, QPushButton

from core.navigation import ScreenId
from ui.components.widgets import RiskBadge, SentinelCard
from ui.screens.base_screen import BaseScreen


class ConnectionManagerScreen(BaseScreen):
    """Screen 9: Authorized Wi-Fi connection manager."""

    def __init__(self, navigate, notify, parent=None) -> None:
        super().__init__(ScreenId.CONNECTION_MANAGER, navigate, notify, parent)

        card = SentinelCard(
            "Authorized Network Connection",
            "Connections require explicit user confirmation and manually entered or vaulted authorized credentials.",
        )
        btn_row = QHBoxLayout()
        vault_btn = QPushButton("Open Encrypted Vault")
        vault_btn.setObjectName("SecondaryButton")
        vault_btn.clicked.connect(lambda: self.navigate(ScreenId.PASSWORD_VAULT))
        scan_btn = QPushButton("Select Discovered Network")
        scan_btn.setObjectName("PrimaryButton")
        scan_btn.clicked.connect(lambda: self.navigate(ScreenId.WIFI_DISCOVERY))
        btn_row.addWidget(scan_btn)
        btn_row.addWidget(vault_btn)
        card.card_layout.addLayout(btn_row)
        self.body_layout.addWidget(card)
        self.finish_layout()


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
