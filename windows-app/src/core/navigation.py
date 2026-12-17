"""Navigation registry and screen definitions for all 16 application screens."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class ScreenId(str, Enum):
    SPLASH = "splash"
    WELCOME = "welcome"
    LOGIN = "login"
    BIOMETRIC_AUTH = "biometric_auth"
    DASHBOARD = "dashboard"
    WIFI_DISCOVERY = "wifi_discovery"
    NETWORK_DETAILS = "network_details"
    AI_ANALYSIS = "ai_analysis"
    CONNECTION_MANAGER = "connection_manager"
    PASSWORD_VAULT = "password_vault"
    EDUCATION_LAB = "education_lab"
    SECURITY_REPORTS = "security_reports"
    ACTIVITY_HISTORY = "activity_history"
    USER_PROFILE = "user_profile"
    SETTINGS = "settings"
    ABOUT_PROJECT = "about_project"


@dataclass(frozen=True)
class ScreenSpec:
    screen_id: ScreenId
    title: str
    subtitle: str
    group: str
    show_in_sidebar: bool = True
    requires_chrome: bool = True


SCREEN_REGISTRY: tuple[ScreenSpec, ...] = (
    ScreenSpec(
        ScreenId.SPLASH,
        "Splash",
        "Initializing WiFi Sentinel AI security modules",
        "Onboarding",
        show_in_sidebar=False,
        requires_chrome=False,
    ),
    ScreenSpec(
        ScreenId.WELCOME,
        "Welcome",
        "Ethical AI-Powered Wi-Fi Cybersecurity Platform",
        "Onboarding",
        show_in_sidebar=False,
        requires_chrome=False,
    ),
    ScreenSpec(
        ScreenId.LOGIN,
        "Secure Login",
        "Master password authentication with brute-force protection",
        "Authentication",
        show_in_sidebar=False,
        requires_chrome=False,
    ),
    ScreenSpec(
        ScreenId.BIOMETRIC_AUTH,
        "Biometric Auth",
        "Device biometric verification with master password fallback",
        "Authentication",
        show_in_sidebar=False,
        requires_chrome=False,
    ),
    ScreenSpec(
        ScreenId.DASHBOARD,
        "Dashboard",
        "Real-time Wi-Fi posture, score overview, and AI advisories",
        "CORE",
    ),
    ScreenSpec(
        ScreenId.WIFI_DISCOVERY,
        "Wi-Fi Discovery",
        "OS-compliant nearby wireless network scanner & filter",
        "CORE",
    ),
    ScreenSpec(
        ScreenId.NETWORK_DETAILS,
        "Network Details",
        "Observed telemetry, protocol inspection & safety boundaries",
        "CORE",
    ),
    ScreenSpec(
        ScreenId.AI_ANALYSIS,
        "AI Security Analysis",
        "Synthetic-trained risk classification, anomaly & scoring engine",
        "INTELLIGENCE",
    ),
    ScreenSpec(
        ScreenId.CONNECTION_MANAGER,
        "Connection Manager",
        "Explicitly authorized Wi-Fi connection control",
        "PROTECTION",
    ),
    ScreenSpec(
        ScreenId.PASSWORD_VAULT,
        "Password Vault",
        "AES-256-GCM encrypted local credential storage",
        "PROTECTION",
    ),
    ScreenSpec(
        ScreenId.EDUCATION_LAB,
        "Education Lab",
        "Interactive cybersecurity learning & fictional Wi-Fi sandbox",
        "LEARNING",
    ),
    ScreenSpec(
        ScreenId.SECURITY_REPORTS,
        "Security Reports",
        "Downloadable PDF security assessments (zero credentials)",
        "REPORTING",
    ),
    ScreenSpec(
        ScreenId.ACTIVITY_HISTORY,
        "Activity History",
        "Audited security events, scans, and login attempts",
        "REPORTING",
    ),
    ScreenSpec(
        ScreenId.USER_PROFILE,
        "User Profile",
        "Account identity, authorized devices & session status",
        "SYSTEM",
    ),
    ScreenSpec(
        ScreenId.SETTINGS,
        "Settings",
        "Theme, session auto-lock timeout & privacy controls",
        "SYSTEM",
    ),
    ScreenSpec(
        ScreenId.ABOUT_PROJECT,
        "About Project",
        "Architecture, ethical boundaries & platform specifications",
        "SYSTEM",
    ),
)

SCREEN_MAP: dict[ScreenId, ScreenSpec] = {spec.screen_id: spec for spec in SCREEN_REGISTRY}
