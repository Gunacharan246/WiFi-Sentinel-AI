"""Screens 1-4: Splash, Welcome, Secure Login (Register/Login/Recovery), and Biometric Auth."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from core.navigation import ScreenId
from security.auth_manager import AuthManager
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
        loader = LoadingIndicator("Verifying Argon2id auth guard & ethical boundaries...")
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
        login_btn = QPushButton("Sign In / Create Master Account")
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
    """Screen 3: Argon2id Master Login, Account Creation & Password Recovery."""

    def __init__(
        self,
        navigate,
        notify,
        auth_manager: AuthManager,
        on_authenticated=None,
        parent=None,
    ) -> None:
        super().__init__(ScreenId.LOGIN, navigate, notify, parent)
        self.auth_manager = auth_manager
        self._on_authenticated = on_authenticated

        self.body_layout.addStretch(1)
        card = SentinelCard(
            "Multi-Layer Authentication",
            "Argon2id hashing, brute-force lockout, and offline recovery code support.",
        )
        card.setMaximumWidth(520)

        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_login_tab(), "Sign In")
        self.tabs.addTab(self._build_register_tab(), "Create Master Account")
        self.tabs.addTab(self._build_recover_tab(), "Recover Password")
        card.card_layout.addWidget(self.tabs)

        nav_row = QHBoxLayout()
        bio_btn = QPushButton("Use Biometric Unlock")
        bio_btn.setObjectName("SecondaryButton")
        bio_btn.clicked.connect(lambda: self.navigate(ScreenId.BIOMETRIC_AUTH))
        back_btn = QPushButton("Back to Welcome")
        back_btn.setObjectName("SecondaryButton")
        back_btn.clicked.connect(lambda: self.navigate(ScreenId.WELCOME))
        nav_row.addWidget(bio_btn)
        nav_row.addWidget(back_btn)
        card.card_layout.addLayout(nav_row)

        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(card)
        row.addStretch(1)
        self.body_layout.addLayout(row)
        self.finish_layout()

    def _build_login_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        self.login_user = QLineEdit()
        self.login_user.setPlaceholderText("Username")
        self.login_pass = QLineEdit()
        self.login_pass.setPlaceholderText("Master Password")
        self.login_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.login_status = QLabel("")
        self.login_status.setWordWrap(True)

        btn = QPushButton("Unlock Workspace")
        btn.setObjectName("PrimaryButton")
        btn.clicked.connect(self._handle_login)

        layout.addWidget(QLabel("Username"))
        layout.addWidget(self.login_user)
        layout.addWidget(QLabel("Master Password"))
        layout.addWidget(self.login_pass)
        layout.addWidget(self.login_status)
        layout.addWidget(btn)
        return w

    def _build_register_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        self.reg_user = QLineEdit()
        self.reg_user.setPlaceholderText("Choose username (min 3 chars)")
        self.reg_pass = QLineEdit()
        self.reg_pass.setPlaceholderText("Strong password (12+ chars, upper/lower/digit/symbol)")
        self.reg_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.reg_status = QLabel("")
        self.reg_status.setWordWrap(True)

        btn = QPushButton("Create Master Account")
        btn.setObjectName("PrimaryButton")
        btn.clicked.connect(self._handle_register)

        layout.addWidget(QLabel("Username"))
        layout.addWidget(self.reg_user)
        layout.addWidget(QLabel("Master Password"))
        layout.addWidget(self.reg_pass)
        layout.addWidget(self.reg_status)
        layout.addWidget(btn)
        return w

    def _build_recover_tab(self) -> QWidget:
        w = QWidget()
        layout = QVBoxLayout(w)
        self.rec_user = QLineEdit()
        self.rec_user.setPlaceholderText("Username")
        self.rec_code = QLineEdit()
        self.rec_code.setPlaceholderText("Recovery Code (WS-XXXX-XXXX)")
        self.rec_new_pass = QLineEdit()
        self.rec_new_pass.setPlaceholderText("New Strong Master Password")
        self.rec_new_pass.setEchoMode(QLineEdit.EchoMode.Password)
        self.rec_status = QLabel("")
        self.rec_status.setWordWrap(True)

        btn = QPushButton("Reset Master Password")
        btn.setObjectName("PrimaryButton")
        btn.clicked.connect(self._handle_recover)

        layout.addWidget(QLabel("Username"))
        layout.addWidget(self.rec_user)
        layout.addWidget(QLabel("One-Time Recovery Code"))
        layout.addWidget(self.rec_code)
        layout.addWidget(QLabel("New Master Password"))
        layout.addWidget(self.rec_new_pass)
        layout.addWidget(self.rec_status)
        layout.addWidget(btn)
        return w

    def _handle_register(self) -> None:
        ok, result = self.auth_manager.register(self.reg_user.text(), self.reg_pass.text())
        if not ok:
            self.reg_status.setText(result)
            self.reg_status.setStyleSheet("color: #EF4444;")
            return
        self.reg_pass.clear()
        self.reg_status.setText(f"Account created! Save your recovery code offline: {result}")
        self.reg_status.setStyleSheet("color: #10B981;")
        self.login_user.setText(self.reg_user.text().strip())
        self.notify("Master account registered with Argon2id.")

    def _handle_login(self) -> None:
        ok, msg = self.auth_manager.login(self.login_user.text(), self.login_pass.text())
        self.login_pass.clear()
        if not ok:
            self.login_status.setText(msg)
            self.login_status.setStyleSheet("color: #EF4444;")
            return
        self.login_status.setText("")
        user = self.auth_manager.current_user or self.login_user.text().strip()
        if self._on_authenticated:
            self._on_authenticated(user)
        self.notify(f"Workspace unlocked for {user}.")
        self.navigate(ScreenId.DASHBOARD)

    def _handle_recover(self) -> None:
        ok, result = self.auth_manager.recover_password(
            self.rec_user.text(), self.rec_code.text(), self.rec_new_pass.text()
        )
        self.rec_new_pass.clear()
        if not ok:
            self.rec_status.setText(result)
            self.rec_status.setStyleSheet("color: #EF4444;")
            return
        self.rec_status.setText(f"Password rotated! New recovery code: {result}")
        self.rec_status.setStyleSheet("color: #10B981;")
        self.notify("Master password recovered; previous sessions revoked.")


class BiometricAuthScreen(BaseScreen):
    """Screen 4: Device biometric verification with secure master-password fallback."""

    def __init__(
        self,
        navigate,
        notify,
        auth_manager: AuthManager,
        on_authenticated=None,
        parent=None,
    ) -> None:
        super().__init__(ScreenId.BIOMETRIC_AUTH, navigate, notify, parent)
        self.auth_manager = auth_manager
        self._on_authenticated = on_authenticated

        self.body_layout.addStretch(1)
        card = SentinelCard(
            "Biometric Authentication",
            "Device-supported biometric verification (zero raw biometric capture). Master password fallback always available.",
        )
        card.setMaximumWidth(500)

        self.status_badge = RiskBadge("Low")
        self.status_badge.setText("● BIOMETRIC PROMPT READY")
        self.feedback = QLabel("")
        self.feedback.setWordWrap(True)

        verify_btn = QPushButton("Verify Biometrics & Enter Dashboard")
        verify_btn.setObjectName("PrimaryButton")
        verify_btn.clicked.connect(self._verify_biometric)

        fallback_btn = QPushButton("Fallback to Master Password")
        fallback_btn.setObjectName("SecondaryButton")
        fallback_btn.clicked.connect(lambda: self.navigate(ScreenId.LOGIN))

        card.card_layout.addWidget(self.status_badge)
        card.card_layout.addWidget(self.feedback)
        card.card_layout.addWidget(verify_btn)
        card.card_layout.addWidget(fallback_btn)

        row = QHBoxLayout()
        row.addStretch(1)
        row.addWidget(card)
        row.addStretch(1)
        self.body_layout.addLayout(row)
        self.finish_layout()

    def _verify_biometric(self) -> None:
        ok, msg = self.auth_manager.authenticate_biometric()
        if not ok:
            self.status_badge.set_level("Medium")
            self.status_badge.setText("● FALLBACK REQUIRED")
            self.feedback.setText(msg)
            self.feedback.setStyleSheet("color: #F59E0B;")
            self.notify(msg)
            return
        self.feedback.setText("")
        user = self.auth_manager.current_user or "Analyst"
        if self._on_authenticated:
            self._on_authenticated(user)
        self.notify(msg)
        self.navigate(ScreenId.DASHBOARD)
