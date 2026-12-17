"""Screens 5-8: Main Dashboard, Wi-Fi Discovery, Network Details, AI Security Analysis."""

from __future__ import annotations

from PySide6.QtWidgets import QHBoxLayout, QLabel, QLineEdit, QPushButton, QVBoxLayout

from core.navigation import ScreenId
from ui.components.widgets import (
    RiskBadge,
    SecurityScoreGauge,
    SentinelCard,
    StatTile,
)
from ui.screens.base_screen import BaseScreen


class DashboardScreen(BaseScreen):
    """Screen 5: Main cybersecurity overview dashboard."""

    def __init__(self, navigate, notify, parent=None) -> None:
        super().__init__(ScreenId.DASHBOARD, navigate, notify, parent)

        scan_btn = QPushButton("Scan Nearby Wi-Fi")
        scan_btn.setObjectName("PrimaryButton")
        scan_btn.clicked.connect(lambda: self.navigate(ScreenId.WIFI_DISCOVERY))
        report_btn = QPushButton("Generate PDF Report")
        report_btn.setObjectName("SecondaryButton")
        report_btn.clicked.connect(lambda: self.navigate(ScreenId.SECURITY_REPORTS))
        self.header_actions.addWidget(scan_btn)
        self.header_actions.addWidget(report_btn)

        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(14)
        kpi_row.addWidget(StatTile("Networks Discovered", "0", "Run native scan in Phase 4", "#06B6D4"))
        kpi_row.addWidget(StatTile("Secure (WPA2/WPA3)", "0", "Compliant encrypted APs", "#10B981"))
        kpi_row.addWidget(StatTile("Open Networks", "0", "Unencrypted traffic risk", "#F59E0B"))
        kpi_row.addWidget(StatTile("High / Critical Risk", "0", "Weak or legacy configs", "#EF4444"))
        self.body_layout.addLayout(kpi_row)

        mid_row = QHBoxLayout()
        mid_row.setSpacing(16)

        posture_card = SentinelCard("Overall Security Posture", "Live score synthesized from observed protocol telemetry.")
        posture_inner = QHBoxLayout()
        posture_inner.addWidget(SecurityScoreGauge(84, "POSTURE"))
        posture_notes = QVBoxLayout()
        posture_notes.addWidget(RiskBadge("Low"))
        lbl = QLabel("Connection Status: Authorized adapter ready.\nLatest Scan: Pending Phase 4 live scan.")
        lbl.setObjectName("MutedText")
        lbl.setWordWrap(True)
        posture_notes.addWidget(lbl)
        analyze_btn = QPushButton("Open AI Security Analysis")
        analyze_btn.setObjectName("PrimaryButton")
        analyze_btn.clicked.connect(lambda: self.navigate(ScreenId.AI_ANALYSIS))
        posture_notes.addWidget(analyze_btn)
        posture_inner.addLayout(posture_notes, 1)
        posture_card.card_layout.addLayout(posture_inner)

        rec_card = SentinelCard("AI Security Recommendations", "Top defensive actions prioritized by risk reduction.")
        rec_lbl = QLabel(
            "• Prefer WPA3-SAE (or WPA2-AES with strong 14+ char passphrases).\n"
            "• Avoid transmitting sensitive sessions over Open networks without VPN.\n"
            "• Store authorized credentials only in the AES-256-GCM local vault."
        )
        rec_lbl.setWordWrap(True)
        rec_card.card_layout.addWidget(rec_lbl)
        lab_btn = QPushButton("Practice in Education Lab")
        lab_btn.setObjectName("SecondaryButton")
        lab_btn.clicked.connect(lambda: self.navigate(ScreenId.EDUCATION_LAB))
        rec_card.card_layout.addWidget(lab_btn)

        mid_row.addWidget(posture_card, 1)
        mid_row.addWidget(rec_card, 1)
        self.body_layout.addLayout(mid_row)
        self.finish_layout()


class WifiDiscoveryScreen(BaseScreen):
    """Screen 6: Native OS-compliant Wi-Fi discovery."""

    def __init__(self, navigate, notify, parent=None) -> None:
        super().__init__(ScreenId.WIFI_DISCOVERY, navigate, notify, parent)

        refresh_btn = QPushButton("Refresh Scan")
        refresh_btn.setObjectName("PrimaryButton")
        refresh_btn.clicked.connect(lambda: self.notify("Native Windows WLAN scanner connects in Phase 4."))
        self.header_actions.addWidget(refresh_btn)

        filter_card = SentinelCard("Search & Protocol Filter")
        row = QHBoxLayout()
        search_box = QLineEdit()
        search_box.setPlaceholderText("Filter by SSID...")
        row.addWidget(search_box, 1)
        inspect_btn = QPushButton("Inspect Sample Details")
        inspect_btn.setObjectName("SecondaryButton")
        inspect_btn.clicked.connect(lambda: self.navigate(ScreenId.NETWORK_DETAILS))
        row.addWidget(inspect_btn)
        filter_card.card_layout.addLayout(row)
        self.body_layout.addWidget(filter_card)

        list_card = SentinelCard(
            "Discovered Access Points",
            "Respects OS permissions and scan throttling. Select a network to inspect telemetry or connect with authorized credentials.",
        )
        connect_btn = QPushButton("Go to Authorized Connection Manager")
        connect_btn.setObjectName("PrimaryButton")
        connect_btn.clicked.connect(lambda: self.navigate(ScreenId.CONNECTION_MANAGER))
        list_card.card_layout.addWidget(connect_btn)
        self.body_layout.addWidget(list_card)
        self.finish_layout()


class NetworkDetailsScreen(BaseScreen):
    """Screen 7: Network details separating Observed Facts, Inferred Risks, and Unknowns."""

    def __init__(self, navigate, notify, parent=None) -> None:
        super().__init__(ScreenId.NETWORK_DETAILS, navigate, notify, parent)

        ai_btn = QPushButton("Run AI Risk Assessment")
        ai_btn.setObjectName("PrimaryButton")
        ai_btn.clicked.connect(lambda: self.navigate(ScreenId.AI_ANALYSIS))
        self.header_actions.addWidget(ai_btn)

        facts = SentinelCard("Observed Facts", "Directly reported by OS Wi-Fi discovery interfaces.")
        facts.card_layout.addWidget(QLabel("SSID, BSSID (where permitted), RSSI (dBm), Band, Channel, Protocol, Timestamp"))

        inferred = SentinelCard("Inferred Risks", "Deterministic & AI configuration risk classification.")
        inferred.card_layout.addWidget(RiskBadge("Medium"))
        inferred.card_layout.addWidget(QLabel("Protocol weakness notes and signal/configuration context."))

        unknowns = SentinelCard("Unknown Information", "Properties not observable passively.")
        unknowns.card_layout.addWidget(QLabel("Router firmware patch level, AP client isolation, upstream ISP path, evil-twin status."))

        self.body_layout.addWidget(facts)
        self.body_layout.addWidget(inferred)
        self.body_layout.addWidget(unknowns)
        self.finish_layout()


class AiAnalysisScreen(BaseScreen):
    """Screen 8: AI/ML Security Engine classification, anomaly detection & comparison."""

    def __init__(self, navigate, notify, parent=None) -> None:
        super().__init__(ScreenId.AI_ANALYSIS, navigate, notify, parent)

        report_btn = QPushButton("Export Analysis to PDF")
        report_btn.setObjectName("PrimaryButton")
        report_btn.clicked.connect(lambda: self.navigate(ScreenId.SECURITY_REPORTS))
        self.header_actions.addWidget(report_btn)

        card = SentinelCard(
            "AI/ML Configuration Risk Engine",
            "Trained exclusively on documented synthetic telemetry. Advisory risk assessment only — never guarantees total network safety.",
        )
        gauge_row = QHBoxLayout()
        gauge_row.addWidget(SecurityScoreGauge(78, "AI SCORE"))
        notes = QLabel(
            "Pipeline Components (Phase 6):\n"
            "1. Configuration Risk Classifier (Low / Medium / High / Critical)\n"
            "2. Synthetic Anomaly Detector\n"
            "3. Feature Attribution & Hardening Recommendations\n"
            "4. Side-by-Side Network Security Comparison"
        )
        notes.setWordWrap(True)
        gauge_row.addLayout(QHBoxLayout())
        gauge_row.addWidget(notes, 1)
        card.card_layout.addLayout(gauge_row)
        self.body_layout.addWidget(card)
        self.finish_layout()
