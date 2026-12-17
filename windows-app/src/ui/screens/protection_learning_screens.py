"""Screens 9-12: Connection Manager, Password Vault, Education Lab, Security Reports."""

from __future__ import annotations

import hashlib

from pathlib import Path

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QProgressBar,
    QPushButton,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from core.navigation import ScreenId
from education.lab_engine import (
    FICTIONAL_LAB_NETWORKS,
    LEARNING_MODULES,
    PROTOCOL_COMPARISON_MATRIX,
    analyze_local_password_strength,
    simulate_scenario_remediation,
)
from reports.pdf_exporter import build_windows_report_payload, export_report_pdf, render_report_text
from security.auth_manager import AuthManager
from security.vault import EncryptedPasswordVault, VaultError, VaultLockedError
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


class _VaultEntryDialog(QDialog):
    def __init__(
        self,
        title: str,
        ssid: str = "",
        protocol: str = "WPA2",
        notes: str = "",
        require_password: bool = True,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        layout = QFormLayout(self)
        self.ssid_edit = QLineEdit(ssid)
        self.proto_combo = QComboBox()
        self.proto_combo.addItems(["WPA3", "WPA2", "WPA", "Open"])
        idx = self.proto_combo.findText(protocol)
        if idx >= 0:
            self.proto_combo.setCurrentIndex(idx)
        self.pass_edit = QLineEdit()
        self.pass_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.pass_edit.setPlaceholderText("Required" if require_password else "Leave blank to keep existing")
        self.notes_edit = QLineEdit(notes)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)

        layout.addRow("SSID:", self.ssid_edit)
        layout.addRow("Protocol:", self.proto_combo)
        layout.addRow("Passphrase:", self.pass_edit)
        layout.addRow("Notes:", self.notes_edit)
        layout.addRow(buttons)


class PasswordVaultScreen(BaseScreen):
    """Screen 10: AES-256-GCM + DPAPI encrypted local credential vault."""

    def __init__(
        self,
        navigate,
        notify,
        auth_manager: AuthManager | None = None,
        vault: EncryptedPasswordVault | None = None,
        clipboard_clear_ms: int = 15000,
        parent=None,
    ) -> None:
        super().__init__(ScreenId.PASSWORD_VAULT, navigate, notify, parent)
        self.auth_manager = auth_manager or AuthManager()
        self.vault = vault or EncryptedPasswordVault()
        self.clipboard_clear_ms = clipboard_clear_ms
        self._visible_entries = []
        self._copied_digest: str | None = None
        self._clip_timer = QTimer(self)
        self._clip_timer.setSingleShot(True)
        self._clip_timer.timeout.connect(self.clear_clipboard_if_owned)

        lock_btn = QPushButton("Lock Vault Now")
        lock_btn.setObjectName("DangerButton")
        lock_btn.clicked.connect(self.lock_vault)
        self.header_actions.addWidget(lock_btn)

        auth_card = SentinelCard(
            "Zero-Leakage Credential Storage",
            "AES-256-GCM + Windows DPAPI. Passwords are hidden by default and require re-authentication to reveal or copy.",
        )
        self.lock_badge = RiskBadge("Medium")
        self.lock_badge.setText("● VAULT LOCKED")
        auth_card.card_layout.addWidget(self.lock_badge)

        reauth_row = QHBoxLayout()
        self.reauth_password = QLineEdit()
        self.reauth_password.setPlaceholderText("Re-enter master password to unlock vault")
        self.reauth_password.setEchoMode(QLineEdit.EchoMode.Password)
        unlock_pw_btn = QPushButton("Unlock with Master Password")
        unlock_pw_btn.setObjectName("PrimaryButton")
        unlock_pw_btn.clicked.connect(self._unlock_with_password)
        unlock_bio_btn = QPushButton("Unlock with Biometrics")
        unlock_bio_btn.setObjectName("SecondaryButton")
        unlock_bio_btn.clicked.connect(self._unlock_with_biometric)
        reauth_row.addWidget(self.reauth_password, 1)
        reauth_row.addWidget(unlock_pw_btn)
        reauth_row.addWidget(unlock_bio_btn)
        auth_card.card_layout.addLayout(reauth_row)
        self.body_layout.addWidget(auth_card)

        entries_card = SentinelCard("Saved Authorized Credentials")
        search_row = QHBoxLayout()
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Search saved SSIDs or notes...")
        self.search_input.textChanged.connect(self.refresh_entries)
        add_btn = QPushButton("+ Add Credential")
        add_btn.setObjectName("PrimaryButton")
        add_btn.clicked.connect(self._add_entry_dialog)
        search_row.addWidget(self.search_input, 1)
        search_row.addWidget(add_btn)
        entries_card.card_layout.addLayout(search_row)

        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["SSID", "Protocol", "Password", "Notes", "Updated"])
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        self.table.setMinimumHeight(180)
        entries_card.card_layout.addWidget(self.table)

        self.revealed_label = QLabel("Revealed Secret: [Hidden — Re-authenticate and select Reveal]")
        self.revealed_label.setObjectName("AccentLabel")
        entries_card.card_layout.addWidget(self.revealed_label)

        actions = QHBoxLayout()
        reveal_btn = QPushButton("Reveal Password")
        reveal_btn.setObjectName("SecondaryButton")
        reveal_btn.clicked.connect(self.reveal_selected)
        copy_btn = QPushButton("Copy (Auto-Clear)")
        copy_btn.setObjectName("SecondaryButton")
        copy_btn.clicked.connect(self.copy_selected_to_clipboard)
        edit_btn = QPushButton("Edit")
        edit_btn.setObjectName("SecondaryButton")
        edit_btn.clicked.connect(self._edit_entry_dialog)
        del_btn = QPushButton("Delete")
        del_btn.setObjectName("DangerButton")
        del_btn.clicked.connect(self.delete_selected)
        actions.addWidget(reveal_btn)
        actions.addWidget(copy_btn)
        actions.addWidget(edit_btn)
        actions.addWidget(del_btn)
        entries_card.card_layout.addLayout(actions)
        self.body_layout.addWidget(entries_card)

        self.finish_layout()
        self.refresh_entries()

    def _update_lock_badge(self) -> None:
        if self.vault.is_unlocked:
            self.lock_badge.set_level("Low")
            self.lock_badge.setText("● VAULT UNLOCKED (AES-256-GCM)")
        else:
            self.lock_badge.set_level("Medium")
            self.lock_badge.setText("● VAULT LOCKED")
            self.revealed_label.setText("Revealed Secret: [Hidden — Re-authenticate and select Reveal]")

    def _unlock_with_password(self) -> None:
        pw = self.reauth_password.text()
        self.reauth_password.clear()
        ok, msg = self.vault.unlock_with_reauth(self.auth_manager, master_password=pw)
        self._update_lock_badge()
        self.notify(msg)
        if ok:
            self.refresh_entries()

    def _unlock_with_biometric(self) -> None:
        ok, msg = self.vault.unlock_with_reauth(self.auth_manager, use_biometric=True)
        self._update_lock_badge()
        self.notify(msg)
        if ok:
            self.refresh_entries()

    def lock_vault(self) -> None:
        self.vault.lock()
        self.clear_clipboard_if_owned()
        self._update_lock_badge()
        self.notify("Credential vault locked.")

    def refresh_entries(self) -> None:
        self._visible_entries = self.vault.list_entries(self.search_input.text())
        self.table.setRowCount(len(self._visible_entries))
        for idx, entry in enumerate(self._visible_entries):
            vals = [entry.ssid, entry.security_protocol, entry.masked_password, entry.notes, entry.updated_at]
            for col, val in enumerate(vals):
                self.table.setItem(idx, col, QTableWidgetItem(val))

    def _selected_entry_id(self) -> str | None:
        row = self.table.currentRow()
        if row < 0 and self._visible_entries:
            row = 0
        if 0 <= row < len(self._visible_entries):
            return self._visible_entries[row].entry_id
        return None

    def _add_entry_dialog(self) -> None:
        if not self.vault.is_unlocked:
            self.notify("Unlock the vault before adding credentials.")
            return
        dlg = _VaultEntryDialog("Add Authorized Wi-Fi Credential", parent=self)
        if dlg.exec() == QDialog.DialogCode.Accepted:
            try:
                self.vault.add_entry(
                    dlg.ssid_edit.text(),
                    dlg.proto_combo.currentText(),
                    dlg.pass_edit.text(),
                    dlg.notes_edit.text(),
                )
                self.refresh_entries()
                self.notify("Credential encrypted with AES-256-GCM and saved.")
            except VaultError as exc:
                self.notify(str(exc))

    def _edit_entry_dialog(self) -> None:
        if not self.vault.is_unlocked:
            self.notify("Unlock the vault before editing entries.")
            return
        entry_id = self._selected_entry_id()
        if not entry_id:
            self.notify("Select an entry first.")
            return
        current = next(e for e in self._visible_entries if e.entry_id == entry_id)
        dlg = _VaultEntryDialog(
            "Edit Credential",
            ssid=current.ssid,
            protocol=current.security_protocol,
            notes=current.notes,
            require_password=False,
            parent=self,
        )
        if dlg.exec() == QDialog.DialogCode.Accepted:
            try:
                self.vault.edit_entry(
                    entry_id,
                    dlg.ssid_edit.text(),
                    dlg.proto_combo.currentText(),
                    dlg.pass_edit.text() or None,
                    dlg.notes_edit.text(),
                )
                self.refresh_entries()
                self.notify("Credential updated and re-encrypted.")
            except VaultError as exc:
                self.notify(str(exc))

    def delete_selected(self) -> None:
        entry_id = self._selected_entry_id()
        if not entry_id:
            self.notify("Select an entry first.")
            return
        try:
            self.vault.delete_entry(entry_id)
            self.revealed_label.setText("Revealed Secret: [Hidden — Re-authenticate and select Reveal]")
            self.refresh_entries()
            self.notify("Credential entry deleted.")
        except VaultLockedError as exc:
            self.notify(str(exc))

    def reveal_selected(self) -> str | None:
        entry_id = self._selected_entry_id()
        if not entry_id:
            self.notify("Select an entry first.")
            return None
        try:
            secret = self.vault.reveal_password(entry_id)
            self.revealed_label.setText(f"Revealed Secret: {secret}")
            return secret
        except VaultError as exc:
            self._update_lock_badge()
            self.notify(str(exc))
            return None

    def copy_selected_to_clipboard(self) -> bool:
        entry_id = self._selected_entry_id()
        if not entry_id:
            self.notify("Select an entry first.")
            return False
        try:
            secret = self.vault.reveal_password(entry_id)
        except VaultError as exc:
            self._update_lock_badge()
            self.notify(str(exc))
            return False

        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(secret)
            self._copied_digest = hashlib.sha256(secret.encode("utf-8")).hexdigest()
            self._clip_timer.start(self.clipboard_clear_ms)
            self.notify(f"Copied securely. Clipboard will auto-clear in {self.clipboard_clear_ms // 1000}s.")
            return True
        return False

    def clear_clipboard_if_owned(self) -> None:
        clipboard = QApplication.clipboard()
        if clipboard is None or self._copied_digest is None:
            return
        current_digest = hashlib.sha256(clipboard.text().encode("utf-8")).hexdigest()
        if current_digest == self._copied_digest:
            clipboard.clear()
        self._copied_digest = None


class EducationLabScreen(BaseScreen):
    """Screen 11: Interactive Cybersecurity Education Lab (fictional networks only)."""

    def __init__(self, navigate, notify, parent=None) -> None:
        super().__init__(ScreenId.EDUCATION_LAB, navigate, notify, parent)

        tabs = QTabWidget()
        tabs.addTab(self._build_modules_tab(), "Modules A–H")
        tabs.addTab(self._build_fictional_lab_tab(), "Fictional Wi-Fi Lab")
        tabs.addTab(self._build_protocol_compare_tab(), "WPA2 vs WPA3 & Protocols")
        tabs.addTab(self._build_password_lab_tab(), "Password Strength Lab")
        self.body_layout.addWidget(tabs)
        self.finish_layout()

    def _build_modules_tab(self) -> QWidget:
        w = QWidget()
        layout = QHBoxLayout(w)
        self.module_list = QListWidget()
        self.module_list.setMaximumWidth(280)
        for mod in LEARNING_MODULES:
            self.module_list.addItem(f"{mod.code}. {mod.title}")
        self.module_list.currentRowChanged.connect(self._on_module_selected)

        detail_card = SentinelCard("Module Lesson")
        self.mod_title = QLabel("")
        self.mod_title.setObjectName("SectionHeading")
        self.mod_body = QLabel("")
        self.mod_body.setWordWrap(True)
        detail_card.card_layout.addWidget(self.mod_title)
        detail_card.card_layout.addWidget(self.mod_body)
        detail_card.card_layout.addStretch(1)

        layout.addWidget(self.module_list)
        layout.addWidget(detail_card, 1)
        self.module_list.setCurrentRow(0)
        return w

    def _on_module_selected(self, idx: int) -> None:
        if not (0 <= idx < len(LEARNING_MODULES)):
            return
        mod = LEARNING_MODULES[idx]
        self.mod_title.setText(f"Module {mod.code}: {mod.title}")
        concepts = "\n".join(f"• {c}" for c in mod.key_concepts)
        self.mod_body.setText(f"{mod.summary}\n\nKey Concepts:\n{concepts}\n\nDefensive Takeaway:\n✓ {mod.defensive_takeaway}")

    def _build_fictional_lab_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        card = SentinelCard(
            "Fictional Wi-Fi Laboratory (Synthetic Scenarios Only)",
            "Select a fictional network, inspect simulated vulnerabilities, and apply defensive fixes.",
        )
        self.lab_combo = QComboBox()
        for net in FICTIONAL_LAB_NETWORKS:
            self.lab_combo.addItem(f"{net.ssid} ({net.protocol})", net.lab_id)
        self.lab_combo.currentIndexChanged.connect(self._refresh_lab_scenario)

        self.lab_info = QLabel("")
        self.lab_info.setWordWrap(True)

        self.chk_wpa3 = QCheckBox("Upgrade encryption to WPA3-SAE")
        self.chk_wps = QCheckBox("Disable WPS PIN setup")
        self.chk_pmf = QCheckBox("Enable Protected Management Frames (802.11w)")
        self.chk_admin = QCheckBox("Rotate default router admin password")
        for chk in (self.chk_wpa3, self.chk_wps, self.chk_pmf, self.chk_admin):
            chk.stateChanged.connect(self._refresh_lab_scenario)

        self.sim_badge = RiskBadge("Medium")
        self.sim_result = QLabel("")
        self.sim_result.setWordWrap(True)

        card.card_layout.addWidget(self.lab_combo)
        card.card_layout.addWidget(self.lab_info)
        card.card_layout.addWidget(self.chk_wpa3)
        card.card_layout.addWidget(self.chk_wps)
        card.card_layout.addWidget(self.chk_pmf)
        card.card_layout.addWidget(self.chk_admin)
        card.card_layout.addWidget(self.sim_badge)
        card.card_layout.addWidget(self.sim_result)
        layout.addWidget(card)
        self._refresh_lab_scenario()
        return w

    def _refresh_lab_scenario(self) -> None:
        idx = self.lab_combo.currentIndex()
        if not (0 <= idx < len(FICTIONAL_LAB_NETWORKS)):
            return
        net = FICTIONAL_LAB_NETWORKS[idx]
        issues = ", ".join(net.issues) if net.issues else "None"
        self.lab_info.setText(
            f"Scenario: {net.scenario_brief}\n"
            f"Baseline Config: {net.protocol} / {net.cipher} | Base Score: {net.base_score}/100 ({net.risk_level})\n"
            f"Simulated Weaknesses: {issues}"
        )
        new_score, new_risk, notes = simulate_scenario_remediation(
            net,
            upgrade_to_wpa3=self.chk_wpa3.isChecked(),
            disable_wps=self.chk_wps.isChecked(),
            enable_pmf=self.chk_pmf.isChecked(),
            rotate_admin_pw=self.chk_admin.isChecked(),
        )
        self.sim_badge.set_level(new_risk)
        self.sim_result.setText(f"Simulated Hardened Score: {new_score}/100 ({new_risk})\n" + "\n".join(f"✓ {n}" for n in notes))

    def _build_protocol_compare_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        card = SentinelCard("Protocol Security Matrix", "Compare Wi-Fi authentication & cipher guarantees.")
        table = QTableWidget(len(PROTOCOL_COMPARISON_MATRIX), 6)
        table.setHorizontalHeaderLabels(
            ["Protocol", "Authentication", "Cipher", "Forward Secrecy", "Offline Resistance", "Guidance"]
        )
        table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        table.horizontalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Stretch)
        for r, row in enumerate(PROTOCOL_COMPARISON_MATRIX):
            vals = [row["protocol"], row["auth"], row["cipher"], row["forward_secrecy"], row["offline_resistance"], row["recommendation"]]
            for c, val in enumerate(vals):
                table.setItem(r, c, QTableWidgetItem(val))
        card.card_layout.addWidget(table)
        layout.addWidget(card)
        return w

    def _build_password_lab_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        card = SentinelCard(
            "Local Password-Strength Analyzer",
            "Evaluates test passphrases locally on-device (never saved, logged, or sent over the network).",
        )
        self.pw_lab_input = QLineEdit()
        self.pw_lab_input.setPlaceholderText("Type a sample passphrase to analyze entropy locally...")
        self.pw_lab_input.textChanged.connect(self._evaluate_local_password)
        self.pw_strength_bar = QProgressBar()
        self.pw_strength_bar.setRange(0, 100)
        self.pw_lab_report = QLabel("Enter a test passphrase above.")
        self.pw_lab_report.setWordWrap(True)

        card.card_layout.addWidget(self.pw_lab_input)
        card.card_layout.addWidget(self.pw_strength_bar)
        card.card_layout.addWidget(self.pw_lab_report)
        layout.addWidget(card)
        return w

    def _evaluate_local_password(self, text: str) -> None:
        rep = analyze_local_password_strength(text)
        self.pw_strength_bar.setValue(rep.score)
        weak_txt = "\n".join(f"⚠ {w}" for w in rep.weaknesses) if rep.weaknesses else "No structural weaknesses detected."
        imp_txt = "\n".join(f"✓ {i}" for i in rep.improvements)
        self.pw_lab_report.setText(
            f"Rating: {rep.rating} ({rep.score}/100) | Length: {rep.length} | Estimated Entropy: {rep.entropy_bits} bits\n\n"
            f"Risks:\n{weak_txt}\n\nHow to Improve:\n{imp_txt}"
        )


class SecurityReportsScreen(BaseScreen):
    """Screen 12: Downloadable PDF report generator (zero credentials)."""

    def __init__(self, navigate, notify, parent=None) -> None:
        super().__init__(ScreenId.SECURITY_REPORTS, navigate, notify, parent)
        self._networks: list[DiscoveredNetwork] = []
        self._latest_payload = build_windows_report_payload([])

        export_btn = QPushButton("Export PDF Report")
        export_btn.setObjectName("PrimaryButton")
        export_btn.clicked.connect(self._prompt_and_export_pdf)
        self.header_actions.addWidget(export_btn)

        card = SentinelCard(
            "PDF Security Report Generator",
            "Preview and export security assessment reports (zero passwords or credentials ever included).",
        )
        self.preview_box = QTextEdit()
        self.preview_box.setReadOnly(True)
        self.preview_box.setMinimumHeight(340)

        btn_row = QHBoxLayout()
        refresh_btn = QPushButton("Refresh Preview from Latest Scan")
        refresh_btn.setObjectName("SecondaryButton")
        refresh_btn.clicked.connect(self.refresh_preview)
        btn_row.addWidget(refresh_btn)

        card.card_layout.addWidget(self.preview_box)
        card.card_layout.addLayout(btn_row)
        self.body_layout.addWidget(card)
        self.finish_layout()
        self.refresh_preview()

    def set_scan_networks(self, networks: list[DiscoveredNetwork]) -> None:
        self._networks = list(networks)
        self.refresh_preview()

    def refresh_preview(self) -> None:
        self._latest_payload = build_windows_report_payload(self._networks)
        self.preview_box.setPlainText(render_report_text(self._latest_payload))

    def export_to_path(self, target_path: Path) -> Path:
        self.refresh_preview()
        return export_report_pdf(self._latest_payload, target_path)

    def _prompt_and_export_pdf(self) -> None:
        selected, _ = QFileDialog.getSaveFileName(
            self,
            "Save Security Report PDF",
            str(Path.home() / "wifi_sentinel_report.pdf"),
            "PDF Files (*.pdf)",
        )
        if not selected:
            return
        out = self.export_to_path(Path(selected))
        self.notify(f"Saved PDF security report to {out}")
