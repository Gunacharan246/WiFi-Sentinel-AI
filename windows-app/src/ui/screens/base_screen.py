"""Base screen layout providing scrollable responsive Cyber-Obsidian canvas."""

from __future__ import annotations

from typing import Callable

from PySide6.QtWidgets import QHBoxLayout, QLabel, QScrollArea, QVBoxLayout, QWidget

from core.navigation import SCREEN_MAP, ScreenId


class BaseScreen(QWidget):
    """Base screen with consistent page header and scrollable content body."""

    def __init__(
        self,
        screen_id: ScreenId,
        navigate: Callable[[ScreenId], None],
        notify: Callable[[str], None],
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.screen_id = screen_id
        self.navigate = navigate
        self.notify = notify
        spec = SCREEN_MAP[screen_id]

        outer = QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        container = QWidget()
        self.body_layout = QVBoxLayout(container)
        self.body_layout.setContentsMargins(28, 24, 28, 28)
        self.body_layout.setSpacing(18)

        if spec.requires_chrome:
            header_row = QHBoxLayout()
            title_col = QVBoxLayout()
            title_col.setSpacing(4)
            title_lbl = QLabel(spec.title)
            title_lbl.setObjectName("PageTitle")
            sub_lbl = QLabel(spec.subtitle)
            sub_lbl.setObjectName("PageSubtitle")
            title_col.addWidget(title_lbl)
            title_col.addWidget(sub_lbl)
            header_row.addLayout(title_col, 1)
            self.header_actions = QHBoxLayout()
            header_row.addLayout(self.header_actions)
            self.body_layout.addLayout(header_row)

        scroll.setWidget(container)
        outer.addWidget(scroll)

    def finish_layout(self) -> None:
        self.body_layout.addStretch(1)
