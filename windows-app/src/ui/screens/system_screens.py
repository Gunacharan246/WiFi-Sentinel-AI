"""Screens 13-16: Activity History, User Profile, Settings, About Project."""

from __future__ import annotations

from typing import Callable

from PySide6.QtWidgets import QComboBox, QHBoxLayout, QLabel, QPushButton

from core.navigation import ScreenId
from core.theme import ThemeMode
from ui.components.widgets import SentinelCard
from ui.screens.base_screen import BaseScreen


class ActivityHistoryScreen(BaseScreen):
    """Screen 13: Security events & activity history."""

    def __init__(self, navigate, notify, parent=None) -> None:
        super().__init__(ScreenId.ACTIVITY_HISTORY, navigate, notify, parent)
        card = SentinelCard(
            "Audited Security Events",
            "Tracks authentication attempts, session locks, scans, and report exports without logging sensitive secrets.",
        )
        card.card_layout.addWidget(QLabel("Events will stream from the FastAPI SecurityEvents audit log in Phase 11."))
        self.body_layout.addWidget(card)
        self.finish_layout()


class UserProfileScreen(BaseScreen):
    """Screen 14: User profile & authorized device status."""

    def __init__(self, navigate, notify, parent=None) -> None:
        super().__init__(ScreenId.USER_PROFILE, navigate, notify, parent)
        card = SentinelCard("Analyst Profile & Authorized Devices", "Manage device authorization and active sessions.")
        self.user_label = QLabel("Active Session: Local Analyst (Phase 2 UI Foundation)")
        card.card_layout.addWidget(self.user_label)
        logout_btn = QPushButton("Secure Logout")
        logout_btn.setObjectName("DangerButton")
        logout_btn.clicked.connect(lambda: self.navigate(ScreenId.LOGIN))
        card.card_layout.addWidget(logout_btn)
        self.body_layout.addWidget(card)
        self.finish_layout()

    def set_username(self, username: str) -> None:
        self.user_label.setText(f"Active Session: {username}")


class SettingsScreen(BaseScreen):
    """Screen 15: Theme toggle, session timeout & privacy settings."""

    def __init__(
        self,
        navigate,
        notify,
        on_theme_change: Callable[[ThemeMode], None],
        parent=None,
    ) -> None:
        super().__init__(ScreenId.SETTINGS, navigate, notify, parent)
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
        timeout_combo = QComboBox()
        timeout_combo.addItems(["1 minute", "5 minutes (Recommended)", "15 minutes", "30 minutes"])
        timeout_combo.setCurrentIndex(1)
        timeout_combo.currentTextChanged.connect(lambda val: self.notify(f"Session auto-lock set to {val}."))
        timeout_card.card_layout.addWidget(timeout_combo)

        self.body_layout.addWidget(theme_card)
        self.body_layout.addWidget(timeout_card)
        self.finish_layout()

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
            "• Version: 1.0.0-alpha (Phase 2 Foundation)\n"
            "• Security Model: Argon2id + AES-256-GCM + OS Keystore/DPAPI + BiometricPrompt\n"
            "• Ethical Commitment: Zero cracking, zero handshake capture, zero unauthorized access."
        )
        details.setWordWrap(True)
        card.card_layout.addWidget(details)
        self.body_layout.addWidget(card)
        self.finish_layout()
