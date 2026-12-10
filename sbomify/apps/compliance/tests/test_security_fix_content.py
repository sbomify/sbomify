"""A bare URL stashed by the autolink pass must never be restored inside an attribute."""

from __future__ import annotations

import re

import pytest

from sbomify.apps.compliance.views._public_helpers import markdown_to_html

_TAG_RE = re.compile(r"<(a|img)\b([^>]*)>")
_ATTR_RE = re.compile(r'\s([\w:-]+)="[^"]*"')


def _attribute_names(rendered: str) -> list[set[str]]:
    """Attribute names of every generated ``<a>`` / ``<img>``; junk between attributes fails."""
    names = []
    for match in _TAG_RE.finditer(rendered):
        body = match.group(2)
        assert _ATTR_RE.sub("", body).strip() == "", f"stray markup in tag: {match.group(0)}"
        names.append(set(_ATTR_RE.findall(body)))
    return names


@pytest.mark.parametrize(
    "payload",
    [
        # F-833d0de411 / X-83279e2581: bare URL inside a link target.
        "[a](https://x/ https://y/autofocus/onfocus=alert(document.domain)//)",
        # X-84c30ff27f: bare URL inside an image target.
        "![a](https://x.invalid/i.png https://y/onerror=alert(1)//)",
        # X-b0076d2ad9: bare URL inside image alt text.
        "![a https://y/onerror=alert(1)//](https://x.invalid/i.png)",
        # A code span inside a link target must not land there as markup either.
        '[a](https://x/ `q"onfocus=alert(1)`)',
    ],
)
def test_autolink_in_attribute_does_not_break_out(payload: str) -> None:
    rendered = markdown_to_html(payload)

    assert "\x00" not in rendered
    for names in _attribute_names(rendered):
        assert names <= {"href", "rel", "class", "src", "alt"}
        assert not any(name.startswith("on") or name == "autofocus" for name in names)


def test_link_target_holding_a_bare_url_keeps_it_as_text() -> None:
    rendered = markdown_to_html("[a](https://x/ https://y/z)")

    assert rendered.count("<a ") == 1
    assert 'href="https://x/ https://y/z"' in rendered


def test_image_alt_holding_a_bare_url_keeps_it_as_text() -> None:
    rendered = markdown_to_html("![see https://y/z](https://x.example/i.png)")

    assert "<a " not in rendered
    assert 'alt="see https://y/z"' in rendered


def test_ordinary_links_images_and_autolinks_are_unchanged() -> None:
    rendered = markdown_to_html(
        "see https://a.example/x and [l](https://b.example/?a=1&b=2) ![s](https://c.example/i.png)"
    )

    assert '<a href="https://a.example/x"' in rendered
    assert '<a href="https://b.example/?a=1&amp;b=2"' in rendered
    assert '<img src="https://c.example/i.png" alt="s"' in rendered
