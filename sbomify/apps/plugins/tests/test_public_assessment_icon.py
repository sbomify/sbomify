"""The public assessment icon binds its own tooltip and carries its own name.

Alpine runs a directive only inside an ``x-data`` scope. The public product page
renders these icons with no scope around them, so a tooltip that counted on its
caller for one never bound, and a visitor hovering a green check learned nothing.
The icon opens its own scope, which holds for every page that includes it.
"""

from __future__ import annotations

from datetime import UTC, datetime
from html.parser import HTMLParser
from typing import Any

import pytest
from django.template.loader import render_to_string

TEMPLATE = "plugins/components/public_assessment_icon.html.j2"
CHECKED = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)


class _Icon(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.badge: dict[str, str | None] = {}
        self.glyph: dict[str, str | None] = {}

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag == "span" and not self.badge:
            self.badge = dict(attrs)
        elif tag == "i":
            self.glyph = dict(attrs)


def _render(**assessment: Any) -> _Icon:
    icon = _Icon()
    icon.feed(render_to_string(TEMPLATE, {"assessment": assessment}))
    return icon


@pytest.mark.parametrize("category", ["compliance", "license", "attestation"])
def test_the_icon_opens_its_own_alpine_scope(category: str) -> None:
    icon = _render(display_name="Example Standard", category=category)

    assert "x-tooltip" in icon.badge
    assert "x-data" in icon.badge


@pytest.mark.parametrize(
    ("category", "warning_count", "expected"),
    [
        ("compliance", 0, "Example Standard (2021): All checks passed 1 Dec 2026"),
        ("compliance", 2, "Example Standard (2021): No failed checks 1 Dec 2026"),
        ("license", 0, "Example Standard (2021): All checks passed 1 Dec 2026"),
        ("attestation", 0, "Example Standard (2021): Attestation verified 1 Dec 2026"),
    ],
)
def test_the_icon_is_named_by_its_tooltip_text(category: str, warning_count: int, expected: str) -> None:
    icon = _render(
        display_name="example-plugin",
        standard_name="Example Standard",
        standard_version="2021",
        category=category,
        warning_count=warning_count,
        completed_at=CHECKED,
    )

    assert icon.badge.get("role") == "img"
    assert icon.badge.get("aria-label") == expected
    assert icon.glyph.get("aria-hidden") == "true"


def test_the_tooltip_shows_the_accessible_name_so_the_two_cannot_drift() -> None:
    icon = _render(display_name="Example Standard", category="compliance")

    assert icon.badge.get("x-tooltip") == "$el.getAttribute('aria-label')"


def test_a_name_with_quotes_survives_as_text() -> None:
    icon = _render(display_name='O\'Brien "strict" profile', category="compliance")

    assert icon.badge.get("aria-label") == 'O\'Brien "strict" profile: All checks passed'
