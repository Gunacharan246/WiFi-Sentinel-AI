"""Screens 13-16: Activity History, User Profile, Settings, About Project."""

from __future__ import annotations

from typing import Callable

from PySide6.QtWidgets import QComboBox, QHBoxLayout, QLabel, QPushButton, QTextEdit

from core.navigation import ScreenId
from core.theme import ThemeMode
from security.auth_manager import AuthManager
from ui.components.widgets import RiskBadge, SentinelCard
from ui.screens.base_screen import BaseScreen


class ActivityHistoryScreen(BaseScreen):
    """Screen 13: Security events & activity history."""

    def __init__(self, navigate, notify, auth_manager: AuthManager, parent=None) -> None:
        super().__init__(ScreenId.ACTIVITY_HISTORY, navigate, notify, parent)
        self.auth_manager = auth_manager

        refresh_btn = QPushButton("Refresh Audit Log")
        refresh_btn.setObjectName("PrimaryButton")
        refresh_btn.clicked.connect(self.refresh_events)
        self.header_actions.addWidget(refresh_btn)

        card = SentinelCard(
            "Audited Security Events",
            "Tracks authentication attempts, lockouts, auto-locks, and logouts without logging sensitive secrets.",
        )
        self.events_view = QTextEdit()
        self.events_view.setReadOnly(True)
        self.events_view.setMinimumHeight(260)
        card.card_layout.addWidget(self.events_view)
        self.body_layout.addWidget(card)
        self.finish_layout()
        self.refresh_events()

    def refresh_events(self) -> None:
        events = self.auth_manager.activity_log
        if not events:
            self.events_view.setPlainText("No security events recorded yet in this session.")
            return
        lines = [f"[{e['timestamp']}] {e['event_type']} ({e['status']}) {e['detail']}" for e in events]
        self.events_view.setPlainText("\n".join(lines))


class UserProfileScreen(BaseScreen):
    """Screen 14: User profile & authorized device status."""

    def __init__(
        self,
        navigate,
        notify,
        auth_manager: AuthManager,
        on_logout: Callable[[], None],
        parent=None,
    ) -> None:
        super().__init__(ScreenId.USER_PROFILE, navigate, notify, parent)
        self.auth_manager = auth_manager
        self._on_logout = on_logout

        card = SentinelCard("Analyst Profile & Authorized Devices", "Manage device authorization and active sessions.")
        self.user_label = QLabel("Active Session: Not signed in")
        self.device_label = QLabel(f"Authorized Device ID: {self.auth_manager.device_id} (Windows)")
        badge = RiskBadge("Low")
        badge.setText("● DEVICE AUTHORIZED")
        card.card_layout.addWidget(badge)
        card.card_layout.addWidget(self.user_label)
        card.card_layout.addWidget(self.device_label)

        logout_btn = QPushButton("Secure Logout")
        logout_btn.setObjectName("DangerButton")
        logout_btn.clicked.connect(self._on_logout)
        card.card_layout.addWidget(logout_btn)
        self.body_layout.addWidget(card)
        self.finish_layout()

    def set_username(self, username: str) -> None:
        self.user_label.setText(f"Active Session: {username}")


class SettingsScreen(BaseScreen):
    """Screen 15: Theme toggle, configurable session auto-lock timeout & privacy settings."""

    def __init__(
        self,
        navigate,
        notify,
        auth_manager: AuthManager,
        on_theme_change: Callable[[ThemeMode], None],
        parent=None,
    ) -> None:
        super().__init__(ScreenId.SETTINGS, navigate, notify, parent)
        self.auth_manager = auth_manager
        self._on_theme_change = on_theme_change

        theme_card = SentinelCard("Appearance & Cyber-Obsidian Theme", "Switch between Dark Navy and crisp Light modes.")
        btn_row = QHBoxLayout()
        dark_btn = QPushButton("Dark Cyber-Obsidian")
        dark_btn.setObjectName("PrimaryButton")
        dark_btn.clicked.connect(lambda: self._apply_theme("dark"))
        light_btn = QPushButton("Light Mode")
        light_btn.setObjectName("SecondaryButton")
        light_btn.clicked.connect(lambda: self._apply_theme("light"))
        btn_row.addWidget(dark_btn)
        btn_row.addWidget(light_btn)
        theme_card.card_layout.addLayout(btn_row)

        timeout_card = SentinelCard("Automatic Session Lock", "Configure inactivity timeout for workspace & vault locking.")
        self.timeout_combo = QComboBox()
        self.timeout_combo.addItem("1 minute", 1)
        self.timeout_combo.addItem("5 minutes (Recommended)", 5)
        self.timeout_combo.addItem("15 minutes", 15)
        self.timeout_combo.addItem("30 minutes", 30)
        self.timeout_combo.setCurrentIndex(1)
        self.timeout_combo.currentIndexChanged.connect(self._on_timeout_changed)
        timeout_card.card_layout.addWidget(self.timeout_combo)

        self.body_layout.addWidget(theme_card)
        self.body_layout.addWidget(timeout_card)
        self.finish_layout()

    def _on_timeout_changed(self) -> None:
        minutes = int(self.timeout_combo.currentData())
        self.auth_manager.set_idle_timeout_minutes(minutes)
        self.notify(f"Session auto-lock updated to {minutes} minute(s).")

    def _apply_theme(self, mode: ThemeMode) -> None:
        self._on_theme_change(mode)
        self.notify(f"Applied {mode} theme.")


class AboutProjectScreen(BaseScreen):
    """Screen 16: Project architecture, ethical boundaries, and stack info."""

    def __init__(self, navigate, notify, parent=None) -> None:
        super().__init__(ScreenId.ABOUT_PROJECT, navigate, notify, parent)
        card = SentinelCard(
            "WiFi Sentinel AI — Platform Specification",
            "Educational and ethical Wi-Fi cybersecurity platform built with Android (Kotlin/Compose), Windows (Python/PySide6), FastAPI, and scikit-learn.",
        )
        details = QLabel(
            "• Version: 1.0.0-alpha (Phase 3 Authentication & Security Guard)\n"
            "• Security Model: Argon2id + AES-256-GCM + OS Keystore/DPAPI + BiometricPrompt\n"
            "• Ethical Commitment: Zero cracking, zero handshake capture, zero unauthorized access."
        )
        details.setWordWrap(True)
        card.card_layout.addWidget(details)
        self.body_layout.addWidget(card)
        self.finish_layout()
