"""Screens 5-8: Main Dashboard, Wi-Fi Discovery, Network Details, AI Security Analysis."""

from __future__ import annotations

from typing import Callable

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from core.navigation import ScreenId
from ui.components.widgets import (
    ErrorStateWidget,
    ProtocolDistributionChart,
    RiskBadge,
    SecurityScoreGauge,
    SentinelCard,
    StatTile,
)
from ui.screens.base_screen import BaseScreen
from wifi.ai_bridge import WindowsAiBridge
from wifi.analyzer import NetworkSecurityReport, analyze_network, compare_discovered_networks
from wifi.models import DiscoveredNetwork, ScanResultBundle
from wifi.scanner import WindowsWifiScanner, filter_and_sort_networks


class DashboardScreen(BaseScreen):
    """Screen 5: Main cybersecurity overview dashboard."""

    def __init__(
        self,
        navigate,
        notify,
        on_scan_requested: Callable[[], None] | None = None,
        parent=None,
    ) -> None:
        super().__init__(ScreenId.DASHBOARD, navigate, notify, parent)
        self._on_scan_requested = on_scan_requested

        scan_btn = QPushButton("Scan Nearby Wi-Fi")
        scan_btn.setObjectName("PrimaryButton")
        scan_btn.clicked.connect(self._trigger_scan)
        report_btn = QPushButton("Generate PDF Report")
        report_btn.setObjectName("SecondaryButton")
        report_btn.clicked.connect(lambda: self.navigate(ScreenId.SECURITY_REPORTS))
        self.header_actions.addWidget(scan_btn)
        self.header_actions.addWidget(report_btn)

        kpi_row = QHBoxLayout()
        kpi_row.setSpacing(14)
        self.tile_total = StatTile("Networks Discovered", "0", "Click Scan to inspect nearby APs", "#06B6D4")
        self.tile_secure = StatTile("Secure (WPA2/WPA3)", "0", "Encrypted modern protocols", "#10B981")
        self.tile_open = StatTile("Open Networks", "0", "Unencrypted traffic exposure", "#F59E0B")
        self.tile_high = StatTile("High / Critical Risk", "0", "WEP, WPA1, TKIP, or Open", "#EF4444")
        kpi_row.addWidget(self.tile_total)
        kpi_row.addWidget(self.tile_secure)
        kpi_row.addWidget(self.tile_open)
        kpi_row.addWidget(self.tile_high)
        self.body_layout.addLayout(kpi_row)

        mid_row = QHBoxLayout()
        mid_row.setSpacing(16)

        posture_card = SentinelCard("Overall Security Posture", "Synthesized from observed protocol telemetry.")
        posture_inner = QHBoxLayout()
        self.gauge = SecurityScoreGauge(84, "POSTURE")
        posture_inner.addWidget(self.gauge)
        posture_notes = QVBoxLayout()
        self.posture_badge = RiskBadge("Low")
        posture_notes.addWidget(self.posture_badge)
        self.posture_summary = QLabel("Connection Status: Ready\nLatest Scan: Not run yet")
        self.posture_summary.setObjectName("MutedText")
        self.posture_summary.setWordWrap(True)
        posture_notes.addWidget(self.posture_summary)
        analyze_btn = QPushButton("Open AI Security Analysis")
        analyze_btn.setObjectName("PrimaryButton")
        analyze_btn.clicked.connect(lambda: self.navigate(ScreenId.AI_ANALYSIS))
        posture_notes.addWidget(analyze_btn)
        posture_inner.addLayout(posture_notes, 1)
        posture_card.card_layout.addLayout(posture_inner)

        rec_card = SentinelCard("AI Security Recommendations", "Top defensive actions prioritized by risk reduction.")
        self.rec_label = QLabel(
            "• Prefer WPA3-SAE (or WPA2-CCMP with strong 14+ char passphrases).\n"
            "• Avoid transmitting sensitive sessions over Open networks.\n"
            "• Store authorized credentials only in the AES-256-GCM local vault."
        )
        self.rec_label.setWordWrap(True)
        rec_card.card_layout.addWidget(self.rec_label)
        lab_btn = QPushButton("Practice in Education Lab")
        lab_btn.setObjectName("SecondaryButton")
        lab_btn.clicked.connect(lambda: self.navigate(ScreenId.EDUCATION_LAB))
        rec_card.card_layout.addWidget(lab_btn)

        mid_row.addWidget(posture_card, 1)
        mid_row.addWidget(rec_card, 1)
        self.body_layout.addLayout(mid_row)

        bottom_row = QHBoxLayout()
        bottom_row.setSpacing(16)
        chart_card = SentinelCard("Protocol Distribution", "Live count of discovered Wi-Fi security protocols.")
        self.protocol_chart = ProtocolDistributionChart()
        chart_card.card_layout.addWidget(self.protocol_chart)

        activity_card = SentinelCard("Recent Security Activity", "Latest scan & authentication audit summary.")
        self.recent_activity_label = QLabel("No recent activity yet.")
        self.recent_activity_label.setWordWrap(True)
        hist_btn = QPushButton("View Full Activity History")
        hist_btn.setObjectName("SecondaryButton")
        hist_btn.clicked.connect(lambda: self.navigate(ScreenId.ACTIVITY_HISTORY))
        activity_card.card_layout.addWidget(self.recent_activity_label)
        activity_card.card_layout.addWidget(hist_btn)

        bottom_row.addWidget(chart_card, 1)
        bottom_row.addWidget(activity_card, 1)
        self.body_layout.addLayout(bottom_row)
        self.finish_layout()

    def set_recent_activity(self, events: list[dict[str, str]]) -> None:
        if not events:
            self.recent_activity_label.setText("No recent activity recorded.")
            return
        lines = [f"• [{e['status']}] {e['event_type']} ({e['timestamp']})" for e in events[:4]]
        self.recent_activity_label.setText("\n".join(lines))

    def _trigger_scan(self) -> None:
        if self._on_scan_requested:
            self._on_scan_requested()
        self.navigate(ScreenId.WIFI_DISCOVERY)

    def update_from_scan(self, bundle: ScanResultBundle) -> None:
        total = len(bundle.networks)
        secure = sum(1 for n in bundle.networks if n.security_protocol in ("WPA3", "WPA2") and "TKIP" not in n.cipher.upper())
        open_cnt = sum(1 for n in bundle.networks if n.security_protocol == "Open")
        high_cnt = sum(1 for n in bundle.networks if n.risk_hint in ("High", "Critical"))

        self.tile_total.value_label.setText(str(total))
        self.tile_secure.value_label.setText(str(secure))
        self.tile_open.value_label.setText(str(open_cnt))
        self.tile_high.value_label.setText(str(high_cnt))

        proto_counts = {"WPA3": 0, "WPA2": 0, "WPA": 0, "WEP": 0, "Open": 0}
        for net in bundle.networks:
            if net.security_protocol in proto_counts:
                proto_counts[net.security_protocol] += 1
        self.protocol_chart.set_counts(proto_counts)

        conn = bundle.connected_ssid or "Disconnected"
        self.posture_summary.setText(f"Connected SSID: {conn}\nLatest Scan: {bundle.timestamp}")
        if total > 0:
            score = max(15, min(98, int((secure / total) * 95) - (open_cnt * 10)))
            self.gauge.set_score(score)
            self.posture_badge.set_level("Low" if score >= 80 else ("Medium" if score >= 55 else "High"))
        recs = []
        if open_cnt > 0:
            recs.append(f"• {open_cnt} Open network(s) detected: avoid unencrypted traffic or enforce VPN.")
        if high_cnt > 0:
            recs.append(f"• {high_cnt} High/Critical risk configuration(s) found: prefer WPA3/WPA2-AES.")
        if not recs:
            recs.append("• Discovered networks use modern encryption; verify router firmware & strong passphrases.")
        self.rec_label.setText("\n".join(recs))


class WifiDiscoveryScreen(BaseScreen):
    """Screen 6: Native OS-compliant Wi-Fi discovery."""

    def __init__(
        self,
        navigate,
        notify,
        scanner: WindowsWifiScanner | None = None,
        on_network_selected: Callable[[DiscoveredNetwork], None] | None = None,
        on_connect_selected: Callable[[DiscoveredNetwork], None] | None = None,
        on_scan_completed: Callable[[ScanResultBundle], None] | None = None,
        parent=None,
    ) -> None:
        super().__init__(ScreenId.WIFI_DISCOVERY, navigate, notify, parent)
        self.scanner = scanner or WindowsWifiScanner()
        self._on_network_selected = on_network_selected
        self._on_connect_selected = on_connect_selected
        self._on_scan_completed = on_scan_completed
        self._all_networks: list[DiscoveredNetwork] = []
        self._visible_networks: list[DiscoveredNetwork] = []
        self._sort_desc = True

        refresh_btn = QPushButton("Refresh Scan")
        refresh_btn.setObjectName("PrimaryButton")
        refresh_btn.clicked.connect(self.run_scan)
        self.header_actions.addWidget(refresh_btn)

        self.error_banner = ErrorStateWidget("Wi-Fi Scan Notice", "")
        self.error_banner.retry_requested.connect(self.run_scan)
        self.error_banner.hide()
        self.body_layout.addWidget(self.error_banner)

        filter_card = SentinelCard("Search, Protocol Filter & Sort")
        row = QHBoxLayout()
        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("Search SSID or BSSID...")
        self.search_box.textChanged.connect(self._refresh_table)

        self.protocol_combo = QComboBox()
        self.protocol_combo.addItems(["All", "WPA3", "WPA2", "WPA", "WEP", "Open"])
        self.protocol_combo.currentTextChanged.connect(self._refresh_table)

        self.sort_btn = QPushButton("Signal: High → Low")
        self.sort_btn.setObjectName("SecondaryButton")
        self.sort_btn.clicked.connect(self._toggle_sort)

        row.addWidget(self.search_box, 1)
        row.addWidget(self.protocol_combo)
        row.addWidget(self.sort_btn)
        filter_card.card_layout.addLayout(row)
        self.body_layout.addWidget(filter_card)

        list_card = SentinelCard(
            "Discovered Access Points",
            "OS-compliant scan respecting Windows permissions. Select any network to inspect details or authorize a connection.",
        )
        self.status_label = QLabel("Click 'Refresh Scan' to discover nearby Wi-Fi networks.")
        self.status_label.setObjectName("MutedText")
        list_card.card_layout.addWidget(self.status_label)

        self.table = QTableWidget(0, 8)
        self.table.verticalHeader().setVisible(False)
        self.table.setHorizontalHeaderLabels(
            ["SSID", "BSSID", "Signal", "Freq / Band", "Channel", "Protocol", "Status", "Timestamp"]
        )
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.setMinimumHeight(240)
        self.table.itemDoubleClicked.connect(lambda _item: self._inspect_selected())
        list_card.card_layout.addWidget(self.table)

        action_row = QHBoxLayout()
        inspect_btn = QPushButton("Inspect Network Details")
        inspect_btn.setObjectName("PrimaryButton")
        inspect_btn.clicked.connect(self._inspect_selected)

        connect_btn = QPushButton("Connect (Authorized)")
        connect_btn.setObjectName("SecondaryButton")
        connect_btn.clicked.connect(self._connect_selected)
        action_row.addWidget(inspect_btn)
        action_row.addWidget(connect_btn)
        list_card.card_layout.addLayout(action_row)

        self.body_layout.addWidget(list_card)
        self.finish_layout()

    def run_scan(self) -> ScanResultBundle:
        bundle = self.scanner.scan()
        self.load_scan_bundle(bundle)
        if self._on_scan_completed:
            self._on_scan_completed(bundle)
        return bundle

    def load_scan_bundle(self, bundle: ScanResultBundle) -> None:
        self._all_networks = list(bundle.networks)
        if bundle.error_message:
            self.error_banner.show()
            self.status_label.setText(f"{bundle.status_message} ({bundle.error_message})")
        else:
            self.error_banner.hide()
            self.status_label.setText(f"{bundle.status_message} • {bundle.timestamp}")
        self._refresh_table()

    def _toggle_sort(self) -> None:
        self._sort_desc = not self._sort_desc
        self.sort_btn.setText("Signal: High → Low" if self._sort_desc else "Signal: Low → High")
        self._refresh_table()

    def _refresh_table(self) -> None:
        self._visible_networks = filter_and_sort_networks(
            self._all_networks,
            search_query=self.search_box.text(),
            protocol_filter=self.protocol_combo.currentText(),
            descending_signal=self._sort_desc,
        )
        self.table.setRowCount(len(self._visible_networks))
        for row_idx, net in enumerate(self._visible_networks):
            freq_txt = f"{net.frequency_mhz} MHz ({net.band})" if net.frequency_mhz else net.band
            chan_txt = str(net.channel) if net.channel is not None else "—"
            cells = [
                net.ssid,
                net.bssid,
                f"{net.signal_percent}% ({net.signal_dbm} dBm)",
                freq_txt,
                chan_txt,
                f"{net.security_protocol} ({net.cipher})",
                net.network_status,
                net.discovery_timestamp,
            ]
            for col_idx, text in enumerate(cells):
                item = QTableWidgetItem(text)
                if col_idx == 5 and net.risk_hint in ("High", "Critical"):
                    item.setForeground(Qt.GlobalColor.red)
                self.table.setItem(row_idx, col_idx, item)

    def _inspect_selected(self) -> None:
        row = self.table.currentRow()
        if row < 0 and self._visible_networks:
            row = 0
        if 0 <= row < len(self._visible_networks):
            selected = self._visible_networks[row]
            if self._on_network_selected:
                self._on_network_selected(selected)
            self.navigate(ScreenId.NETWORK_DETAILS)
        else:
            self.notify("Run a scan and select a network first.")

    def _connect_selected(self) -> None:
        row = self.table.currentRow()
        if row < 0 and self._visible_networks:
            row = 0
        if 0 <= row < len(self._visible_networks):
            selected = self._visible_networks[row]
            if self._on_connect_selected:
                self._on_connect_selected(selected)
        self.navigate(ScreenId.CONNECTION_MANAGER)


class NetworkDetailsScreen(BaseScreen):
    """Screen 7: Network details separating Observed Facts, Inferred Risks, and Unknowns."""

    def __init__(self, navigate, notify, parent=None) -> None:
        super().__init__(ScreenId.NETWORK_DETAILS, navigate, notify, parent)

        ai_btn = QPushButton("Run AI Risk Assessment")
        ai_btn.setObjectName("PrimaryButton")
        ai_btn.clicked.connect(lambda: self.navigate(ScreenId.AI_ANALYSIS))
        self.header_actions.addWidget(ai_btn)

        score_card = SentinelCard("Security Score & Encryption Explanation")
        score_row = QHBoxLayout()
        self.score_gauge = SecurityScoreGauge(0, "SECURITY")
        score_col = QVBoxLayout()
        self.risk_badge = RiskBadge("Medium")
        self.encryption_label = QLabel("Select a discovered network to view encryption details.")
        self.encryption_label.setWordWrap(True)
        score_col.addWidget(self.risk_badge)
        score_col.addWidget(self.encryption_label)
        score_row.addWidget(self.score_gauge)
        score_row.addLayout(score_col, 1)
        score_card.card_layout.addLayout(score_row)

        self.facts_card = SentinelCard("Observed Facts", "Directly reported by OS Wi-Fi discovery interfaces.")
        self.facts_label = QLabel("Select a discovered network from Wi-Fi Discovery to view observed telemetry.")
        self.facts_label.setWordWrap(True)
        self.facts_card.card_layout.addWidget(self.facts_label)

        self.inferred_card = SentinelCard("Inferred Risks, Weaknesses & Recommendations", "Derived from observable settings.")
        self.warnings_label = QLabel("No network selected yet.")
        self.warnings_label.setWordWrap(True)
        self.inferred_card.card_layout.addWidget(self.warnings_label)

        unknowns = SentinelCard("Unknown Information", "Properties not observable passively without router access.")
        self.unknowns_label = QLabel(
            "• Router firmware version & patch state\n"
            "• AP client isolation & PMF enforcement\n"
            "• Upstream ISP / evil-twin legitimacy (never inferred from SSID/signal alone)"
        )
        self.unknowns_label.setWordWrap(True)
        unknowns.card_layout.addWidget(self.unknowns_label)

        self.body_layout.addWidget(score_card)
        self.body_layout.addWidget(self.facts_card)
        self.body_layout.addWidget(self.inferred_card)
        self.body_layout.addWidget(unknowns)
        self.finish_layout()

    def display_network(self, net: DiscoveredNetwork) -> None:
        report: NetworkSecurityReport = analyze_network(net)
        self.score_gauge.set_score(report.security_score)
        self.risk_badge.set_level(report.risk_level)
        self.encryption_label.setText(report.encryption_explanation)
        self.facts_label.setText("\n".join(report.observed_facts))

        sections = ["Inferred Risks:"] + [f"• {r}" for r in report.inferred_risks]
        if report.weaknesses:
            sections += ["", "Configuration Weaknesses:"] + [f"⚠ {w}" for w in report.weaknesses]
        sections += ["", "Security Recommendations:"] + [f"✓ {rec}" for rec in report.recommendations]
        self.warnings_label.setText("\n".join(sections))
        self.unknowns_label.setText("\n".join(f"• {u}" for u in report.unknown_information))


class AiAnalysisScreen(BaseScreen):
    """Screen 8: AI/ML Security Engine classification, anomaly detection & comparison."""

    def __init__(self, navigate, notify, parent=None) -> None:
        super().__init__(ScreenId.AI_ANALYSIS, navigate, notify, parent)
        self.ai_bridge = WindowsAiBridge()

        report_btn = QPushButton("Export Analysis to PDF")
        report_btn.setObjectName("PrimaryButton")
        report_btn.clicked.connect(lambda: self.navigate(ScreenId.SECURITY_REPORTS))
        self.header_actions.addWidget(report_btn)

        card = SentinelCard(
            "AI/ML Configuration Risk Engine",
            "Trained exclusively on documented synthetic telemetry. Advisory risk assessment only — never guarantees total network safety.",
        )
        gauge_row = QHBoxLayout()
        self.ai_gauge = SecurityScoreGauge(78, "AI SCORE")
        gauge_row.addWidget(self.ai_gauge)
        self.ai_summary_label = QLabel(
            f"Model Engine: {self.ai_bridge.predictor._engine_name}\n"
            "• Configuration Risk Classification (Low / Medium / High / Critical)\n"
            "• Synthetic Anomaly Detection & Feature Explanation\n"
            "• Side-by-Side Network Security Comparison"
        )
        self.ai_summary_label.setWordWrap(True)
        gauge_row.addWidget(self.ai_summary_label, 1)
        card.card_layout.addLayout(gauge_row)
        self.body_layout.addWidget(card)

        comp_card = SentinelCard("AI Assessment & Network Comparison", "ML risk prediction and ranked comparison across discovered networks.")
        self.comparison_table = QTableWidget(0, 6)
        self.comparison_table.verticalHeader().setVisible(False)
        self.comparison_table.setHorizontalHeaderLabels(
            ["Rank", "SSID", "Protocol", "AI Score", "AI Risk", "Anomaly"]
        )
        self.comparison_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.comparison_table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.comparison_table.setMinimumHeight(200)
        comp_card.card_layout.addWidget(self.comparison_table)
        self.body_layout.addWidget(comp_card)
        self.finish_layout()

    def update_comparison(self, networks: list[DiscoveredNetwork]) -> None:
        assessments = [self.ai_bridge.assess_network(n) for n in networks]
        assessments.sort(key=lambda a: a.predicted_security_score, reverse=True)
        self.comparison_table.setRowCount(len(assessments))
        if assessments:
            avg = int(sum(a.predicted_security_score for a in assessments) / len(assessments))
            self.ai_gauge.set_score(avg)
            top = assessments[0]
            self.ai_summary_label.setText(
                f"Model Engine: {top.model_backend}\n"
                f"Top Network: {top.ssid} ({top.predicted_risk_level}, {top.risk_confidence:.0%} confidence)\n"
                f"Explanation: {top.risk_explanation}\n"
                f"Notice: {top.disclaimer}"
            )
        for idx, (net, ass) in enumerate(
            sorted(zip(networks, [self.ai_bridge.assess_network(n) for n in networks]), key=lambda p: p[1].predicted_security_score, reverse=True)
        ):
            vals = [
                f"#{idx + 1}",
                net.ssid,
                net.security_protocol,
                str(ass.predicted_security_score),
                f"{ass.predicted_risk_level} ({ass.risk_confidence:.0%})",
                "Anomaly" if ass.is_anomaly else "Normal",
            ]
            for col, val in enumerate(vals):
                self.comparison_table.setItem(idx, col, QTableWidgetItem(val))
