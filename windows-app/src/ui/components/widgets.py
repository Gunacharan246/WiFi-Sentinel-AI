"""Commercial-grade reusable Cyber-Obsidian PySide6 components."""

from __future__ import annotations

from PySide6.QtCore import Qt, QRectF, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPen
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
    QWidget,
)


RISK_COLORS = {
    "Low": ("#10B981", "#064E3B"),
    "Medium": ("#F59E0B", "#78350F"),
    "High": ("#F97316", "#7C2D12"),
    "Critical": ("#EF4444", "#7F1D1D"),
}


class SentinelCard(QFrame):
    """Elevated surface container with Cyber-Obsidian border."""

    def __init__(self, title: str = "", subtitle: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("SentinelCard")
        self.card_layout = QVBoxLayout(self)
        self.card_layout.setContentsMargins(18, 16, 18, 16)
        self.card_layout.setSpacing(10)

        if title:
            title_lbl = QLabel(title)
            title_lbl.setObjectName("SectionHeading")
            self.card_layout.addWidget(title_lbl)
        if subtitle:
            sub_lbl = QLabel(subtitle)
            sub_lbl.setObjectName("MutedText")
            sub_lbl.setWordWrap(True)
            self.card_layout.addWidget(sub_lbl)


class RiskBadge(QLabel):
    """Pill badge displaying Low / Medium / High / Critical risk levels."""

    def __init__(self, level: str = "Low", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.set_level(level)

    def set_level(self, level: str) -> None:
        normalized = level if level in RISK_COLORS else "Medium"
        fg, bg = RISK_COLORS[normalized]
        self.setText(f"● {normalized.upper()}")
        self.setStyleSheet(
            f"background-color: {bg}; color: {fg}; border: 1px solid {fg}; "
            "border-radius: 999px; padding: 3px 10px; font-size: 11px; font-weight: 700;"
        )


class SecurityScoreGauge(QWidget):
    """Custom-painted circular security score gauge (0-100)."""

    def __init__(self, score: int = 84, label: str = "POSTURE SCORE", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._score = max(0, min(100, score))
        self._label = label
        self.setMinimumSize(148, 148)
        self.setMaximumSize(168, 168)

    @property
    def score(self) -> int:
        return self._score

    def set_score(self, value: int) -> None:
        self._score = max(0, min(100, value))
        self.update()

    def _score_color(self) -> QColor:
        if self._score >= 80:
            return QColor("#10B981")
        if self._score >= 60:
            return QColor("#F59E0B")
        if self._score >= 35:
            return QColor("#F97316")
        return QColor("#EF4444")

    def paintEvent(self, event) -> None:  # type: ignore[override]
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)

        rect = QRectF(14, 14, self.width() - 28, self.height() - 28)
        track_pen = QPen(QColor("#1E3259"), 11, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        painter.setPen(track_pen)
        painter.drawArc(rect, 0, 360 * 16)

        arc_pen = QPen(self._score_color(), 11, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap)
        painter.setPen(arc_pen)
        span_angle = int(-(self._score / 100.0) * 360 * 16)
        painter.drawArc(rect, 90 * 16, span_angle)

        painter.setPen(QColor("#F1F5F9") if self.palette().window().color().lightness() < 128 else QColor("#0F172A"))
        painter.setFont(QFont("Segoe UI", 24, QFont.Weight.Bold))
        painter.drawText(rect.adjusted(0, -10, 0, 0), Qt.AlignmentFlag.AlignCenter, str(self._score))

        painter.setPen(QColor("#94A3B8"))
        painter.setFont(QFont("Segoe UI", 8, QFont.Weight.DemiBold))
        painter.drawText(rect.adjusted(0, 34, 0, 0), Qt.AlignmentFlag.AlignCenter, self._label)


class StatTile(SentinelCard):
    """Compact KPI metric card for dashboards."""

    def __init__(self, title: str, value: str, detail: str, accent: str = "#06B6D4", parent: QWidget | None = None) -> None:
        super().__init__(parent=parent)
        lbl_title = QLabel(title)
        lbl_title.setObjectName("MutedText")
        lbl_value = QLabel(value)
        lbl_value.setStyleSheet(f"font-size: 26px; font-weight: 700; color: {accent};")
        lbl_detail = QLabel(detail)
        lbl_detail.setObjectName("MutedText")
        lbl_detail.setWordWrap(True)
        self.card_layout.addWidget(lbl_title)
        self.card_layout.addWidget(lbl_value)
        self.card_layout.addWidget(lbl_detail)
        self.value_label = lbl_value


class LoadingIndicator(QFrame):
    """Indeterminate progress bar with descriptive status label."""

    def __init__(self, message: str = "Analyzing telemetry...", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 4, 0, 4)
        layout.setSpacing(6)
        self.label = QLabel(message)
        self.label.setObjectName("AccentLabel")
        self.bar = QProgressBar()
        self.bar.setRange(0, 0)
        layout.addWidget(self.label)
        layout.addWidget(self.bar)


class ErrorStateWidget(QFrame):
    """Explicit error state card with retry signal."""

    retry_requested = Signal()

    def __init__(self, title: str, detail: str, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("ErrorBanner")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(16, 12, 16, 12)
        text_col = QVBoxLayout()
        lbl_title = QLabel(f"⚠ {title}")
        lbl_title.setStyleSheet("color: #EF4444; font-weight: 700;")
        lbl_detail = QLabel(detail)
        lbl_detail.setObjectName("MutedText")
        lbl_detail.setWordWrap(True)
        text_col.addWidget(lbl_title)
        text_col.addWidget(lbl_detail)

        retry_btn = QPushButton("Retry")
        retry_btn.setObjectName("SecondaryButton")
        retry_btn.clicked.connect(self.retry_requested.emit)

        layout.addLayout(text_col, 1)
        layout.addWidget(retry_btn)


class ToastBanner(QFrame):
    """Non-blocking notification banner that auto-hides."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("ToastBanner")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 10, 14, 10)
        self.message_label = QLabel("")
        self.close_btn = QPushButton("Dismiss")
        self.close_btn.setObjectName("SecondaryButton")
        self.close_btn.clicked.connect(self.hide)
        layout.addWidget(self.message_label, 1)
        layout.addWidget(self.close_btn)
        self.hide()

        self._timer = QTimer(self)
        self._timer.setSingleShot(True)
        self._timer.timeout.connect(self.hide)

    def show_message(self, text: str, duration_ms: int = 3500) -> None:
        self.message_label.setText(text)
        self.show()
        self._timer.start(duration_ms)


class ProtocolDistributionChart(QWidget):
    """Custom-painted interactive horizontal bar chart for discovered Wi-Fi protocols."""

    COLORS = {
        "WPA3": "#10B981",
        "WPA2": "#06B6D4",
        "WPA": "#F59E0B",
        "WEP": "#F97316",
        "Open": "#EF4444",
    }

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._counts: dict[str, int] = {"WPA3": 0, "WPA2": 0, "WPA": 0, "WEP": 0, "Open": 0}
        self.setMinimumHeight(165)

    def set_counts(self, counts: dict[str, int]) -> None:
        for k in self._counts:
            self._counts[k] = max(0, int(counts.get(k, 0)))
        self.update()

    def paintEvent(self, event) -> None:  # type: ignore[override]
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        max_val = max(1, max(self._counts.values()))
        row_h = max(24, (self.height() - 16) // len(self._counts))
        bar_area_x = 76
        bar_max_w = max(40, self.width() - bar_area_x - 46)

        painter.setFont(QFont("Segoe UI", 9, QFont.Weight.DemiBold))
        for idx, (proto, cnt) in enumerate(self._counts.items()):
            y = 10 + idx * row_h
            painter.setPen(QColor("#94A3B8"))
            painter.drawText(QRectF(4, y, 64, row_h - 4), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight, proto)

            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(QColor("#14223D"))
            painter.drawRoundedRect(QRectF(bar_area_x, y + 4, bar_max_w, row_h - 10), 5, 5)

            fill_w = (cnt / max_val) * bar_max_w if cnt > 0 else 0
            if fill_w > 0:
                painter.setBrush(QColor(self.COLORS.get(proto, "#2563EB")))
                painter.drawRoundedRect(QRectF(bar_area_x, y + 4, max(8.0, fill_w), row_h - 10), 5, 5)

            painter.setPen(QColor("#F1F5F9") if self.palette().window().color().lightness() < 128 else QColor("#0F172A"))
            painter.drawText(QRectF(bar_area_x + bar_max_w + 8, y, 36, row_h - 4), Qt.AlignmentFlag.AlignVCenter, str(cnt))
