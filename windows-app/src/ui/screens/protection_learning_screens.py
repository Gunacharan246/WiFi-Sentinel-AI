"""Screens 9-12: Connection Manager, Password Vault, Education Lab, Security Reports."""

from __future__ import annotations

import hashlib

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
)

from core.navigation import ScreenId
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
