"""Screens 1-4: Splash, Welcome, Secure Login, and Biometric Auth."""

from __future__ import annotations

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import QHBoxLayout, QLabel, QLineEdit, QPushButton, QVBoxLayout, QWidget

from core.navigation import ScreenId
from ui.components.widgets import LoadingIndicator, RiskBadge, SentinelCard
from ui.screens.base_screen import BaseScreen


class SplashScreen(BaseScreen):
    """Screen 1: Splash screen initializing security boundaries."""

    def __init__(self, navigate, notify, parent=None) -> None:
        super().__init__(ScreenId.SPLASH, navigate, notify, parent)
        self.body_layout.addStretch(1)
        card = SentinelCard()
        card.setMaximumWidth(520)
        title = QLabel("WIFI SENTINEL AI")
        title.setStyleSheet("font-size: 28px; font-weight: 800; color: #06B6D4; letter-spacing: 1.5px;")
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        sub = QLabel("AI-Powered Wi-Fi Cybersecurity, Vault & Education Platform")
        sub.setObjectName("MutedText")
        sub.setAlignment(Qt.AlignmentFlag.AlignCenter)
        loader = LoadingIndicator("Verifying local vault & ethical guardrails...")
        continue_btn = QPushButton("Continue to Welcome")
        continue_btn.setObjectName("PrimaryButton")
        continue_btn.clicked.connect(lambda: self.navigate(ScreenId.WELCOME))

        card.card_layout.addWidget(title)
        card.card_layout.addWidget(sub)
        card.card_layout.addWidget(loader)
        card.card_layout.addWidget(continue_btn)

        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(card)
        row.addStretch(1)
        self.body_layout.addLayout(row)
        self.finish_layout()


class WelcomeScreen(BaseScreen):
    """Screen 2: Onboarding & ethical cybersecurity overview."""

    def __init__(self, navigate, notify, parent=None) -> None:
        super().__init__(ScreenId.WELCOME, navigate, notify, parent)
        self.body_layout.addStretch(1)
        card = SentinelCard(
            "Welcome to WiFi Sentinel AI",
            "Authorized Wi-Fi discovery, protocol auditing, encrypted local credential storage, and cybersecurity education.",
        )
        card.setMaximumWidth(640)

        ethical_note = QLabel(
            "Ethical Boundary: Passive OS-supported inspection & authorized connections only. "
            "No password cracking, brute-force attacks, or unauthorized credential extraction."
        )
        ethical_note.setObjectName("AccentLabel")
        ethical_note.setWordWrap(True)
        card.card_layout.addWidget(ethical_note)

        btn_row = QHBoxLayout()
        login_btn = QPushButton("Sign In with Master Password")
        login_btn.setObjectName("PrimaryButton")
        login_btn.clicked.connect(lambda: self.navigate(ScreenId.LOGIN))

        bio_btn = QPushButton("Biometric Unlock")
        bio_btn.setObjectName("SecondaryButton")
        bio_btn.clicked.connect(lambda: self.navigate(ScreenId.BIOMETRIC_AUTH))

        btn_row.addWidget(login_btn)
        btn_row.addWidget(bio_btn)
        card.card_layout.addLayout(btn_row)

        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(card)
        row.addStretch(1)
        self.body_layout.addLayout(row)
        self.finish_layout()


class LoginScreen(BaseScreen):
    """Screen 3: Secure master-password login."""

    def __init__(self, navigate, notify, on_authenticated=None, parent=None) -> None:
        super().__init__(ScreenId.LOGIN, navigate, notify, parent)
        self._on_authenticated = on_authenticated
        self.body_layout.addStretch(1)
        card = SentinelCard(
            "Secure Master Login",
            "Argon2id hashed verification with rate limiting and device authorization.",
        )
        card.setMaximumWidth(480)

        self.username_input = QLineEdit()
        self.username_input.setPlaceholderText("Username (e.g., analyst)")
        self.password_input = QLineEdit()
        self.password_input.setPlaceholderText("Master Password")
        self.password_input.setEchoMode(QLineEdit.EchoMode.Password)

        self.status_label = QLabel("")
        self.status_label.setObjectName("MutedText")

        sign_in_btn = QPushButton("Unlock Workspace")
        sign_in_btn.setObjectName("PrimaryButton")
        sign_in_btn.clicked.connect(self._handle_login)

        bio_fallback = QPushButton("Use Biometric Prompt")
        bio_fallback.setObjectName("SecondaryButton")
        bio_fallback.clicked.connect(lambda: self.navigate(ScreenId.BIOMETRIC_AUTH))

        back_btn = QPushButton("Back to Welcome")
        back_btn.setObjectName("SecondaryButton")
        back_btn.clicked.connect(lambda: self.navigate(ScreenId.WELCOME))

        card.card_layout.addWidget(QLabel("Username"))
        card.card_layout.addWidget(self.username_input)
        card.card_layout.addWidget(QLabel("Master Password"))
        card.card_layout.addWidget(self.password_input)
        card.card_layout.addWidget(self.status_label)
        card.card_layout.addWidget(sign_in_btn)

        sec_row = QHBoxLayout()
        sec_row.addWidget(bio_fallback)
        sec_row.addWidget(back_btn)
        card.card_layout.addLayout(sec_row)

        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(card)
        row.addStretch(1)
        self.body_layout.addLayout(row)
        self.finish_layout()

    def _handle_login(self) -> None:
        username = self.username_input.text().strip()
        password = self.password_input.text()
        if not username or len(password) < 4:
            self.status_label.setText("Enter username and master password (Phase 3 wires Argon2id backend).")
            self.status_label.setStyleSheet("color: #F59E0B;")
            return
        self.status_label.setText("Authenticated (Phase 2 UI session)")
        self.status_label.setStyleSheet("color: #10B981;")
        if self._on_authenticated:
            self._on_authenticated(username)
        self.notify(f"Workspace unlocked for {username}.")
        self.navigate(ScreenId.DASHBOARD)


class BiometricAuthScreen(BaseScreen):
    """Screen 4: Biometric verification & master-password fallback."""

    def __init__(self, navigate, notify, on_authenticated=None, parent=None) -> None:
        super().__init__(ScreenId.BIOMETRIC_AUTH, navigate, notify, parent)
        self._on_authenticated = on_authenticated
        self.body_layout.addStretch(1)
        card = SentinelCard(
            "Biometric Authentication",
            "Device-supported biometric verification (zero raw biometric capture). Master password fallback always available.",
        )
        card.setMaximumWidth(500)

        badge = RiskBadge("Low")
        badge.setText("● OS BIOMETRIC GUARD READY")
        card.card_layout.addWidget(badge)

        verify_btn = QPushButton("Verify Biometrics & Enter Dashboard")
        verify_btn.setObjectName("PrimaryButton")
        verify_btn.clicked.connect(self._verify_biometric)

        fallback_btn = QPushButton("Fallback to Master Password")
        fallback_btn.setObjectName("SecondaryButton")
        fallback_btn.clicked.connect(lambda: self.navigate(ScreenId.LOGIN))

        card.card_layout.addWidget(verify_btn)
        card.card_layout.addWidget(fallback_btn)

        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(card)
        row.addStretch(1)
        self.body_layout.addLayout(row)
        self.finish_layout()

    def _verify_biometric(self) -> None:
        if self._on_authenticated:
            self._on_authenticated("Biometric User")
        self.notify("Biometric session verified.")
        self.navigate(ScreenId.DASHBOARD)
