"""Main desktop window coordinating Cyber-Obsidian chrome, auth auto-lock, and all 16 screens."""

from __future__ import annotations

from PySide6.QtCore import QEvent, QTimer, Qt
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from core.navigation import SCREEN_MAP, SCREEN_REGISTRY, ScreenId
from core.theme import ThemeMode, build_stylesheet
from security.auth_manager import AuthManager
from security.vault import EncryptedPasswordVault
from ui.components.widgets import ToastBanner
from ui.screens.core_screens import (
    AiAnalysisScreen,
    DashboardScreen,
    NetworkDetailsScreen,
    WifiDiscoveryScreen,
)
from ui.screens.onboarding_auth_screens import (
    BiometricAuthScreen,
    LoginScreen,
    SplashScreen,
    WelcomeScreen,
)
from ui.screens.protection_learning_screens import (
    ConnectionManagerScreen,
    EducationLabScreen,
    PasswordVaultScreen,
    SecurityReportsScreen,
)
from ui.screens.system_screens import (
    AboutProjectScreen,
    ActivityHistoryScreen,
    SettingsScreen,
    UserProfileScreen,
)


class MainWindow(QMainWindow):
    """Primary PySide6 window housing all 16 WiFi Sentinel AI screens and auto-lock."""

    def __init__(
        self,
        start_screen: ScreenId = ScreenId.SPLASH,
        auth_manager: AuthManager | None = None,
        vault: EncryptedPasswordVault | None = None,
    ) -> None:
        super().__init__()
        self.setWindowTitle("WiFi Sentinel AI — Cybersecurity Platform")
        self.resize(1240, 800)
        self.setMinimumSize(960, 640)

        self.auth_manager = auth_manager or AuthManager()
        self.vault = vault or EncryptedPasswordVault()
        self._theme_mode: ThemeMode = "dark"
        self._nav_buttons: dict[ScreenId, QPushButton] = {}
        self._screens: dict[ScreenId, QWidget] = {}
        self._current_screen: ScreenId = start_screen

        root = QWidget()
        root.setObjectName("RootContainer")
        self.setCentralWidget(root)
        root_layout = QHBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        self.sidebar = self._build_sidebar()
        root_layout.addWidget(self.sidebar)

        right_col = QVBoxLayout()
        right_col.setContentsMargins(0, 0, 0, 0)
        right_col.setSpacing(0)

        self.top_bar = self._build_top_bar()
        right_col.addWidget(self.top_bar)

        self.toast = ToastBanner()
        right_col.addWidget(self.toast)

        self.stack = QStackedWidget()
        right_col.addWidget(self.stack, 1)

        self.footer = self._build_footer()
        right_col.addWidget(self.footer)

        root_layout.addLayout(right_col, 1)

        self._register_screens()
        self.apply_theme("dark")
        self.navigate_to(start_screen)

        self._idle_timer = QTimer(self)
        self._idle_timer.setInterval(5000)
        self._idle_timer.timeout.connect(self.enforce_session_timeout)
        self._idle_timer.start()
        self.installEventFilter(self)

    def eventFilter(self, watched, event) -> bool:  # type: ignore[override]
        if event.type() in (QEvent.Type.MouseButtonPress, QEvent.Type.KeyPress):
            self.auth_manager.record_activity()
        return super().eventFilter(watched, event)

    def enforce_session_timeout(self, now=None) -> bool:
        """Lock active session and vault if idle timeout has elapsed."""
        self.vault.check_auto_lock(now=now)
        if self.auth_manager.check_idle_timeout(now=now):
            self.password_vault_screen.lock_vault()
            self.show_toast("Session locked automatically due to inactivity.")
            self.navigate_to(ScreenId.LOGIN)
            return True
        return False

    def _build_sidebar(self) -> QFrame:
        sidebar = QFrame()
        sidebar.setObjectName("Sidebar")
        sidebar.setFixedWidth(248)
        layout = QVBoxLayout(sidebar)
        layout.setContentsMargins(12, 18, 12, 14)
        layout.setSpacing(4)

        brand = QLabel("⚡ WIFI SENTINEL AI")
        brand.setStyleSheet("font-size: 16px; font-weight: 800; color: #06B6D4; padding: 4px 10px 12px 10px;")
        layout.addWidget(brand)

        last_group = None
        for spec in SCREEN_REGISTRY:
            if not spec.show_in_sidebar:
                continue
            if spec.group != last_group:
                grp = QLabel(spec.group)
                grp.setObjectName("NavGroupLabel")
                layout.addWidget(grp)
                last_group = spec.group
            btn = QPushButton(spec.title)
            btn.setObjectName("NavItem")
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            btn.clicked.connect(lambda _=False, sid=spec.screen_id: self.navigate_to(sid))
            layout.addWidget(btn)
            self._nav_buttons[spec.screen_id] = btn

        layout.addStretch(1)
        return sidebar

    def _build_top_bar(self) -> QFrame:
        bar = QFrame()
        bar.setObjectName("TopBar")
        bar.setFixedHeight(58)
        layout = QHBoxLayout(bar)
        layout.setContentsMargins(24, 8, 24, 8)

        self.breadcrumb_label = QLabel("WiFi Sentinel AI")
        self.breadcrumb_label.setObjectName("SectionHeading")
        layout.addWidget(self.breadcrumb_label)
        layout.addStretch(1)

        self.theme_btn = QPushButton("Theme: Dark")
        self.theme_btn.setObjectName("SecondaryButton")
        self.theme_btn.clicked.connect(self.toggle_theme)
        layout.addWidget(self.theme_btn)

        lock_btn = QPushButton("Lock Session")
        lock_btn.setObjectName("SecondaryButton")
        lock_btn.clicked.connect(self.secure_logout)
        layout.addWidget(lock_btn)

        return bar

    def _build_footer(self) -> QFrame:
        footer = QFrame()
        footer.setObjectName("StatusFooter")
        footer.setFixedHeight(34)
        layout = QHBoxLayout(footer)
        layout.setContentsMargins(20, 4, 20, 4)
        lbl = QLabel("Ethical Defensive Mode • Argon2id Auth & Local AES-256-GCM Vault Boundary Active")
        lbl.setObjectName("MutedText")
        layout.addWidget(lbl)
        layout.addStretch(1)
        ver = QLabel("v1.0.0-alpha")
        ver.setObjectName("MutedText")
        layout.addWidget(ver)
        return footer

    def _register_screens(self) -> None:
        self.profile_screen = UserProfileScreen(
            self.navigate_to, self.show_toast, self.auth_manager, self.secure_logout
        )
        self.activity_screen = ActivityHistoryScreen(self.navigate_to, self.show_toast, self.auth_manager)
        self.dashboard_screen = DashboardScreen(
            self.navigate_to, self.show_toast, on_scan_requested=self.trigger_wifi_scan
        )
        self.network_details_screen = NetworkDetailsScreen(self.navigate_to, self.show_toast)
        self.ai_analysis_screen = AiAnalysisScreen(self.navigate_to, self.show_toast)
        self.connection_manager_screen = ConnectionManagerScreen(self.navigate_to, self.show_toast)
        self.password_vault_screen = PasswordVaultScreen(
            self.navigate_to, self.show_toast, self.auth_manager, self.vault
        )
        self.security_reports_screen = SecurityReportsScreen(self.navigate_to, self.show_toast)
        self.wifi_discovery_screen = WifiDiscoveryScreen(
            self.navigate_to,
            self.show_toast,
            on_network_selected=self.network_details_screen.display_network,
            on_connect_selected=self._prepare_connection,
            on_scan_completed=self._handle_scan_completed,
        )
        screens: dict[ScreenId, QWidget] = {
            ScreenId.SPLASH: SplashScreen(self.navigate_to, self.show_toast),
            ScreenId.WELCOME: WelcomeScreen(self.navigate_to, self.show_toast),
            ScreenId.LOGIN: LoginScreen(
                self.navigate_to, self.show_toast, self.auth_manager, self._on_authenticated
            ),
            ScreenId.BIOMETRIC_AUTH: BiometricAuthScreen(
                self.navigate_to, self.show_toast, self.auth_manager, self._on_authenticated
            ),
            ScreenId.DASHBOARD: self.dashboard_screen,
            ScreenId.WIFI_DISCOVERY: self.wifi_discovery_screen,
            ScreenId.NETWORK_DETAILS: self.network_details_screen,
            ScreenId.AI_ANALYSIS: self.ai_analysis_screen,
            ScreenId.CONNECTION_MANAGER: self.connection_manager_screen,
            ScreenId.PASSWORD_VAULT: self.password_vault_screen,
            ScreenId.EDUCATION_LAB: EducationLabScreen(self.navigate_to, self.show_toast),
            ScreenId.SECURITY_REPORTS: self.security_reports_screen,
            ScreenId.ACTIVITY_HISTORY: self.activity_screen,
            ScreenId.USER_PROFILE: self.profile_screen,
            ScreenId.SETTINGS: SettingsScreen(
                self.navigate_to, self.show_toast, self.auth_manager, self.apply_theme
            ),
            ScreenId.ABOUT_PROJECT: AboutProjectScreen(self.navigate_to, self.show_toast),
        }
        for sid, widget in screens.items():
            self._screens[sid] = widget
            self.stack.addWidget(widget)

    def _on_authenticated(self, username: str) -> None:
        self.profile_screen.set_username(username)
        self.activity_screen.refresh_events()
        self.dashboard_screen.set_recent_activity(self.auth_manager.activity_log)

    def _prepare_connection(self, net) -> None:
        self.connection_manager_screen.set_discovered_networks(
            self.wifi_discovery_screen._all_networks, selected_ssid=net.ssid
        )

    def _handle_scan_completed(self, bundle) -> None:
        self.dashboard_screen.update_from_scan(bundle)
        self.dashboard_screen.set_recent_activity(self.auth_manager.activity_log)
        self.ai_analysis_screen.update_comparison(bundle.networks)
        self.connection_manager_screen.set_discovered_networks(bundle.networks)
        self.security_reports_screen.set_scan_networks(bundle.networks)

    def trigger_wifi_scan(self) -> None:
        bundle = self.wifi_discovery_screen.run_scan()
        self.show_toast(bundle.status_message)

    def secure_logout(self) -> None:
        self.password_vault_screen.lock_vault()
        self.auth_manager.logout("SECURE_LOGOUT")
        self.profile_screen.set_username("Not signed in")
        self.activity_screen.refresh_events()
        self.show_toast("Session securely locked.")
        self.navigate_to(ScreenId.LOGIN)

    def show_toast(self, message: str) -> None:
        self.toast.show_message(message)

    def navigate_to(self, screen_id: ScreenId) -> None:
        self.auth_manager.record_activity()
        self._current_screen = screen_id
        widget = self._screens[screen_id]
        if screen_id == ScreenId.ACTIVITY_HISTORY:
            self.activity_screen.refresh_events()
        self.stack.setCurrentWidget(widget)

        spec = SCREEN_MAP[screen_id]
        self.sidebar.setVisible(spec.requires_chrome)
        self.top_bar.setVisible(spec.requires_chrome)
        self.footer.setVisible(spec.requires_chrome)
        self.breadcrumb_label.setText(f"{spec.group} / {spec.title}")

        for sid, btn in self._nav_buttons.items():
            btn.setProperty("active", sid == screen_id)
            btn.style().unpolish(btn)
            btn.style().polish(btn)

    @property
    def current_screen(self) -> ScreenId:
        return self._current_screen

    @property
    def theme_mode(self) -> ThemeMode:
        return self._theme_mode

    def apply_theme(self, mode: ThemeMode) -> None:
        self._theme_mode = mode
        self.setStyleSheet(build_stylesheet(mode))
        self.theme_btn.setText(f"Theme: {'Dark' if mode == 'dark' else 'Light'}")

    def toggle_theme(self) -> None:
        self.apply_theme("light" if self._theme_mode == "dark" else "dark")
