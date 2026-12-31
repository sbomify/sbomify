"""The Markdown renderer writes every attribute its markup carries.

Templates mark the renderer's output safe, so an attribute it did not write is
script injection. These tests parse the output and read each element's
attribute list, which is what a browser acts on.
"""

from __future__ import annotations

from html.parser import HTMLParser
from itertools import product

import pytest

from sbomify.apps.compliance.views._public_helpers import markdown_to_html

_LINK_REL = "nofollow ugc noopener noreferrer"
_LINK_CLASS = "text-primary hover:underline"
_IMAGE_CLASS = "inline-block max-h-24"

# The attributes each element may carry, in the order the renderer writes them.
_ATTRIBUTES = {"a": ["href", "rel", "class"], "img": ["src", "alt", "class"]}

Element = tuple[str, list[tuple[str, str | None]]]


class _Elements(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.elements: list[Element] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        self.elements.append((tag, attrs))


def _elements(markdown: str) -> list[Element]:
    parser = _Elements()
    parser.feed(markdown_to_html(markdown))
    parser.close()
    return parser.elements


def _only(markdown: str, tag: str) -> dict[str, str | None]:
    """The attributes of the one ``tag`` element the Markdown renders."""
    (attrs,) = [attrs for name, attrs in _elements(markdown) if name == tag]
    return dict(attrs)


def _assert_only_written_attributes(markdown: str) -> None:
    # A placeholder left in the output is a span that was never put back.
    assert "\x00" not in markdown_to_html(markdown), markdown
    for tag, attrs in _elements(markdown):
        assert [name for name, _ in attrs] == _ATTRIBUTES.get(tag, []), markdown


@pytest.mark.parametrize(
    "markdown",
    [
        "![ http://x.invalid/onerror=alert(document.domain)//](http://y.invalid/i.png)",
        "![x](http://y.invalid/i.png http://x.invalid/onerror=alert(1)//)",
        "[x](http://y.invalid/ http://x.invalid/onmouseover=alert(1)//)",
        "![a [b](http://y.invalid/i.png) c](http://z.invalid/onerror=alert//)",
        "![`a`](http://y.invalid/i.png) [x](http://y.invalid/`a`)",
    ],
)
def test_text_inside_an_attribute_cannot_add_attributes(markdown: str):
    _assert_only_written_attributes(markdown)


def test_a_bare_url_in_alt_text_stays_text():
    image = _only("![ http://x.invalid/onerror=alert(document.domain)//](http://y.invalid/i.png)", "img")

    assert image == {
        "src": "http://y.invalid/i.png",
        "alt": " http://x.invalid/onerror=alert(document.domain)//",
        "class": _IMAGE_CLASS,
    }


def test_a_bare_url_in_a_link_target_stays_part_of_the_target():
    link = _only("[x](http://y.invalid/ http://x.invalid/onmouseover=alert(1)//)", "a")

    assert link == {
        "href": "http://y.invalid/ http://x.invalid/onmouseover=alert(1)//",
        "rel": _LINK_REL,
        "class": _LINK_CLASS,
    }


def test_link_syntax_inside_alt_text_does_not_reach_into_the_image():
    elements = _elements("![a [b](http://y.invalid/i.png) c](http://z.invalid/onerror=alert//)")

    assert [tag for tag, _ in elements] == ["p", "img"]
    assert dict(elements[1][1])["alt"] == "a [b"


def test_a_code_span_inside_an_attribute_reads_as_typed():
    assert _only("![`a`](http://y.invalid/i.png)", "img")["alt"] == "`a`"
    assert _only("![x](http://y.invalid/i.png`a`)", "img")["src"] == "http://y.invalid/i.png`a`"
    assert _only("[x](http://y.invalid/`a`)", "a")["href"] == "http://y.invalid/`a`"


@pytest.mark.parametrize(
    "markdown",
    [
        "\x000\x00",
        "`a` \x000\x00",
        "![\x000\x00](http://y.invalid/i.png) `a`",
        "[x](http://y.invalid/\x007\x00)",
    ],
)
def test_a_typed_placeholder_is_text(markdown: str):
    """NUL is replaced on the way in, so typed text never names a stashed span."""
    _assert_only_written_attributes(markdown)
    assert markdown_to_html(markdown).count("\ufffd") == markdown.count("\x00")


def test_every_combination_of_link_syntax_keeps_its_attributes():
    """Four tokens deep: enough to nest a link in an image and a bare URL in either."""
    tokens = [
        "![",
        "[",
        "]",
        "](http://y.invalid/onerror=1//)",
        " http://x.invalid/onerror=1// ",
        "(",
        ")",
        "`",
        "*",
        '"',
        "a",
    ]
    for parts in product(tokens, repeat=4):
        _assert_only_written_attributes("".join(parts))


def test_ordinary_links_and_images_are_unchanged():
    assert _only("[docs](https://example.com/a?b=1&c=2)", "a") == {
        "href": "https://example.com/a?b=1&c=2",
        "rel": _LINK_REL,
        "class": _LINK_CLASS,
    }
    assert _only("![logo](https://example.com/logo.png)", "img") == {
        "src": "https://example.com/logo.png",
        "alt": "logo",
        "class": _IMAGE_CLASS,
    }
    assert _only("See https://example.com/x.", "a")["href"] == "https://example.com/x"


def test_link_text_keeps_its_own_markup():
    assert "<code>pip</code></a>" in markdown_to_html("[`pip`](https://example.com)")
    assert "<strong>bold</strong></a>" in markdown_to_html("[**bold**](https://example.com)")
    # A bare URL as link text is the text of that link, not a second link.
    assert _only("[see https://example.com now](https://example.org)", "a")["href"] == "https://example.org"


def test_an_image_inside_link_text_is_a_linked_image():
    elements = _elements("[![logo](https://example.com/logo.png)](https://example.com)")

    assert [tag for tag, _ in elements] == ["p", "a", "img"]


def test_emphasis_markers_in_a_target_leave_the_target_alone():
    html = markdown_to_html("[a](https://example.com/*) and *b*")

    assert _only("[a](https://example.com/*) and *b*", "a")["href"] == "https://example.com/*"
    assert "<em>b</em>" in html
