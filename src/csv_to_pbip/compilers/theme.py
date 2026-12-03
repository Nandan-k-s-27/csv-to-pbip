"""Accessible Power BI theme definition with WCAG AA contrast ratios."""

from __future__ import annotations

from typing import Any


def _relative_luminance(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    rgb = [int(h[i : i + 2], 16) / 255.0 for i in (0, 2, 4)]
    lin = [c / 12.92 if c <= 0.03928 else ((c + 0.055) / 1.055) ** 2.4 for c in rgb]
    return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2]


def contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    """Compute WCAG 2.1 contrast ratio between two hex colors."""
    l1 = _relative_luminance(fg_hex)
    l2 = _relative_luminance(bg_hex)
    lighter, darker = max(l1, l2), min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)


ACCESSIBLE_PALETTE = [
    "#1B365D",  # Deep Navy (contrast > 11:1 on white)
    "#005A9E",  # Accessible Blue (contrast > 6.5:1 on white)
    "#006B5C",  # Deep Teal (contrast > 6.2:1 on white)
    "#B32D00",  # Accessible Vermilion (contrast > 5.8:1 on white)
    "#5C2D91",  # Deep Purple (contrast > 8.5:1 on white)
    "#107C10",  # Forest Green (contrast > 5.1:1 on white)
]


def build_accessible_theme(name: str = "CsvToPbipAccessible") -> dict[str, Any]:
    """Build a Power BI custom theme dictionary with WCAG AA compliant colors."""
    return {
        "name": name,
        "dataColors": ACCESSIBLE_PALETTE,
        "background": "#FFFFFF",
        "foreground": "#1F2937",
        "tableAccent": "#1B365D",
        "textClasses": {
            "callout": {"fontFace": "Segoe UI", "fontSize": 24, "color": "#1B365D"},
            "title": {"fontFace": "Segoe UI Semibold", "fontSize": 13, "color": "#111827"},
            "header": {"fontFace": "Segoe UI Semibold", "fontSize": 11, "color": "#1F2937"},
            "label": {"fontFace": "Segoe UI", "fontSize": 10, "color": "#374151"},
        },
    }
