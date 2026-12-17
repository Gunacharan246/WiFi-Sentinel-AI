"""Cyber-Obsidian design system loader and Qt QSS generator."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

ThemeMode = Literal["dark", "light"]

_DEFAULT_TOKENS = {
    "themes": {
        "dark": {
            "background": "#060B18",
            "surface": "#0C1529",
            "surfaceElevated": "#111E38",
            "surfaceHighlight": "#172747",
            "border": "#1E3259",
            "borderSubtle": "#14223D",
            "primary": "#2563EB",
            "primaryHover": "#3B82F6",
            "primaryPressed": "#1D4ED8",
            "onPrimary": "#F8FAFC",
            "accent": "#06B6D4",
            "accentMuted": "#0E7490",
            "onAccent": "#04101C",
            "textPrimary": "#F1F5F9",
            "textSecondary": "#94A3B8",
            "textMuted": "#64748B",
        },
        "light": {
            "background": "#F1F5F9",
            "surface": "#FFFFFF",
            "surfaceElevated": "#F8FAFC",
            "surfaceHighlight": "#E2E8F0",
            "border": "#CBD5E1",
            "borderSubtle": "#E2E8F0",
            "primary": "#1D4ED8",
            "primaryHover": "#2563EB",
            "primaryPressed": "#1E40AF",
            "onPrimary": "#FFFFFF",
            "accent": "#0891B2",
            "accentMuted": "#CFFAFE",
            "onAccent": "#FFFFFF",
            "textPrimary": "#0F172A",
            "textSecondary": "#475569",
            "textMuted": "#64748B",
        },
    },
    "semantic": {
        "risk": {
            "low": {"color": "#10B981", "bgDark": "#064E3B", "bgLight": "#D1FAE5"},
            "medium": {"color": "#F59E0B", "bgDark": "#78350F", "bgLight": "#FEF3C7"},
            "high": {"color": "#F97316", "bgDark": "#7C2D12", "bgLight": "#FFEDD5"},
            "critical": {"color": "#EF4444", "bgDark": "#7F1D1D", "bgLight": "#FEE2E2"},
        },
        "status": {
            "success": "#10B981",
            "warning": "#F59E0B",
            "error": "#EF4444",
            "info": "#06B6D4",
        },
    },
}


@dataclass(frozen=True)
class ThemePalette:
    mode: ThemeMode
    background: str
    surface: str
    surface_elevated: str
    surface_highlight: str
    border: str
    border_subtle: str
    primary: str
    primary_hover: str
    primary_pressed: str
    on_primary: str
    accent: str
    accent_muted: str
    on_accent: str
    text_primary: str
    text_secondary: str
    text_muted: str
    risk_low: str
    risk_medium: str
    risk_high: str
    risk_critical: str


def _load_tokens() -> dict:
    tokens_path = Path(__file__).resolve().parents[3] / "design-system" / "design-tokens.json"
    if tokens_path.exists():
        try:
            return json.loads(tokens_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            pass
    return _DEFAULT_TOKENS


def get_palette(mode: ThemeMode = "dark") -> ThemePalette:
    """Return strongly typed palette tokens for dark or light mode."""
    tokens = _load_tokens()
    theme = tokens["themes"][mode]
    risk = tokens["semantic"]["risk"]
    return ThemePalette(
        mode=mode,
        background=theme["background"],
        surface=theme["surface"],
        surface_elevated=theme["surfaceElevated"],
        surface_highlight=theme["surfaceHighlight"],
        border=theme["border"],
        border_subtle=theme["borderSubtle"],
        primary=theme["primary"],
        primary_hover=theme["primaryHover"],
        primary_pressed=theme["primaryPressed"],
        on_primary=theme["onPrimary"],
        accent=theme["accent"],
        accent_muted=theme["accentMuted"],
        on_accent=theme["onAccent"],
        text_primary=theme["textPrimary"],
        text_secondary=theme["textSecondary"],
        text_muted=theme["textMuted"],
        risk_low=risk["low"]["color"],
        risk_medium=risk["medium"]["color"],
        risk_high=risk["high"]["color"],
        risk_critical=risk["critical"]["color"],
    )


def build_stylesheet(mode: ThemeMode = "dark") -> str:
    """Generate the global Qt stylesheet implementing Cyber-Obsidian UI."""
    p = get_palette(mode)
    return f"""
    QMainWindow, QWidget#RootContainer {{
        background-color: {p.background};
        color: {p.text_primary};
        font-family: 'Segoe UI', 'Inter', sans-serif;
        font-size: 13px;
    }}
    QFrame#Sidebar {{
        background-color: {p.surface};
        border-right: 1px solid {p.border};
    }}
    QFrame#TopBar {{
        background-color: {p.surface};
        border-bottom: 1px solid {p.border};
    }}
    QFrame#StatusFooter {{
        background-color: {p.surface};
        border-top: 1px solid {p.border_subtle};
    }}
    QFrame#SentinelCard {{
        background-color: {p.surface_elevated};
        border: 1px solid {p.border};
        border-radius: 14px;
    }}
    QFrame#ErrorBanner {{
        background-color: {p.surface_elevated};
        border: 1px solid {p.risk_critical};
        border-radius: 12px;
    }}
    QFrame#ToastBanner {{
        background-color: {p.surface_highlight};
        border: 1px solid {p.accent};
        border-radius: 10px;
    }}
    QLabel {{
        color: {p.text_primary};
        background: transparent;
    }}
    QLabel#PageTitle {{
        font-size: 22px;
        font-weight: 700;
        color: {p.text_primary};
    }}
    QLabel#PageSubtitle {{
        font-size: 13px;
        color: {p.text_secondary};
    }}
    QLabel#SectionHeading {{
        font-size: 15px;
        font-weight: 600;
        color: {p.text_primary};
    }}
    QLabel#MutedText {{
        color: {p.text_secondary};
    }}
    QLabel#AccentLabel {{
        color: {p.accent};
        font-weight: 600;
    }}
    QLabel#NavGroupLabel {{
        color: {p.text_muted};
        font-size: 11px;
        font-weight: 700;
        letter-spacing: 0.8px;
        padding: 8px 12px 4px 12px;
    }}
    QPushButton#NavItem {{
        text-align: left;
        padding: 9px 12px;
        border-radius: 9px;
        border: 1px solid transparent;
        background-color: transparent;
        color: {p.text_secondary};
        font-weight: 500;
    }}
    QPushButton#NavItem:hover {{
        background-color: {p.surface_highlight};
        color: {p.text_primary};
    }}
    QPushButton#NavItem[active="true"] {{
        background-color: {p.surface_highlight};
        border: 1px solid {p.primary};
        color: {p.accent};
        font-weight: 600;
    }}
    QPushButton#PrimaryButton {{
        background-color: {p.primary};
        color: {p.on_primary};
        border: none;
        border-radius: 10px;
        padding: 10px 18px;
        font-weight: 600;
    }}
    QPushButton#PrimaryButton:hover {{
        background-color: {p.primary_hover};
    }}
    QPushButton#PrimaryButton:pressed {{
        background-color: {p.primary_pressed};
    }}
    QPushButton#SecondaryButton {{
        background-color: {p.surface_highlight};
        color: {p.text_primary};
        border: 1px solid {p.border};
        border-radius: 10px;
        padding: 9px 16px;
        font-weight: 600;
    }}
    QPushButton#SecondaryButton:hover {{
        border-color: {p.accent};
        color: {p.accent};
    }}
    QPushButton#DangerButton {{
        background-color: {p.risk_critical};
        color: #FFFFFF;
        border: none;
        border-radius: 10px;
        padding: 9px 16px;
        font-weight: 600;
    }}
    QLineEdit, QComboBox, QTextEdit {{
        background-color: {p.surface};
        color: {p.text_primary};
        border: 1px solid {p.border};
        border-radius: 9px;
        padding: 8px 12px;
        selection-background-color: {p.primary};
    }}
    QLineEdit:focus, QComboBox:focus, QTextEdit:focus {{
        border-color: {p.accent};
    }}
    QScrollArea {{
        border: none;
        background: transparent;
    }}
    QScrollArea > QWidget > QWidget {{
        background: transparent;
    }}
    QProgressBar {{
        background-color: {p.surface};
        border: 1px solid {p.border};
        border-radius: 6px;
        text-align: center;
        color: {p.text_primary};
        height: 12px;
    }}
    QProgressBar::chunk {{
        background-color: {p.accent};
        border-radius: 5px;
    }}
    QTableWidget, QListWidget {{
        background-color: {p.surface};
        alternate-background-color: {p.surface_elevated};
        color: {p.text_primary};
        border: 1px solid {p.border};
        border-radius: 10px;
        gridline-color: {p.border_subtle};
    }}
    QTableWidget::item:selected, QListWidget::item:selected {{
        background-color: {p.primary};
        color: {p.on_primary};
    }}
    QHeaderView::section, QTableCornerButton::section {{
        background-color: {p.surface_highlight};
        color: {p.text_primary};
        border: none;
        border-bottom: 1px solid {p.border};
        padding: 8px;
        font-weight: 600;
    }}
    QTabWidget::pane {{
        border: 1px solid {p.border};
        border-radius: 10px;
        background-color: {p.surface};
        padding: 8px;
    }}
    QTabBar::tab {{
        background-color: {p.surface};
        color: {p.text_secondary};
        border: 1px solid {p.border};
        border-bottom: none;
        border-top-left-radius: 8px;
        border-top-right-radius: 8px;
        padding: 8px 16px;
        margin-right: 4px;
    }}
    QTabBar::tab:selected {{
        background-color: {p.surface_highlight};
        color: {p.accent};
        font-weight: 600;
    }}
    QCheckBox {{
        color: {p.text_primary};
        spacing: 8px;
    }}
    QScrollBar:vertical {{
        background: {p.background};
        width: 10px;
        border-radius: 5px;
    }}
    QScrollBar::handle:vertical {{
        background: {p.border};
        border-radius: 5px;
        min-height: 24px;
    }}
    """
