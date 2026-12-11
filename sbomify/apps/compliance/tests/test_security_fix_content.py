"""A bare URL stashed by the autolink pass must never be restored inside an attribute."""

from __future__ import annotations

import re
import time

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
        # Link syntax in a code span inside image alt text: the link pass ran
        # over the finished ``<img>`` and closed ``alt`` with the anchor's quotes.
        "![`[x](https://a/ onerror=location=origin// )`](https://img.example/image.png)",
        "![`[x](https://a/ onerror=alert(1)//)` and more](https://img.example/i.png)",
        "![**`[x](https://a/ onfocus=alert(1) autofocus//)`**](https://img.example/i.png)",
        # A literal slot marker in the source must not pull a stashed anchor
        # into the image's alt attribute.
        "https://y/onerror=alert(1)// ![`\x001\x00`](https://img.example/image.png)",
        "https://y/onerror=alert(1)// ![\x000\x00](https://img.example/image.png)",
        "`c` https://y/onerror=alert(1)// [x](https://a/\x001\x00)",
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


def test_image_alt_keeps_link_and_emphasis_syntax_as_text() -> None:
    rendered = markdown_to_html("![`[x](https://a/ q)` **b**](https://img.example/i.png)")

    assert "<a " not in rendered
    assert "<strong>" not in rendered
    assert 'alt="`[x](https://a/ q)` **b**"' in rendered


def test_link_href_is_not_rewritten_by_emphasis() -> None:
    rendered = markdown_to_html("[a](https://x.example/*b*/c*)")

    assert 'href="https://x.example/*b*/c*"' in rendered
    assert "<em>" not in rendered


def test_linked_image_renders_the_image_inside_the_link() -> None:
    rendered = markdown_to_html("[![s](https://c.example/i.png)](https://d.example/)")

    assert '<a href="https://d.example/"' in rendered
    assert '<img src="https://c.example/i.png" alt="s"' in rendered


@pytest.mark.parametrize(
    "line",
    [
        "[l{i}](https://e.example/{i})",
        # A bare URL as link text goes through the autolink lookup in the link pass.
        "[https://e.example/{i}](https://f.example/{i}) https://g.example/{i}",
    ],
)
def test_link_heavy_paragraph_renders_in_linear_time(line: str) -> None:
    # Every link stashes its href. Restoring the stash slot by slot rescanned
    # the paragraph once per slot, and the link pass looped over every bare URL
    # once per link: 8,000 links took about five seconds. 20,000 would take
    # over half a minute that way and takes a fraction of a second in one pass.
    count = 20_000
    paragraph = " ".join(line.format(i=i) for i in range(count))

    started = time.perf_counter()
    rendered = markdown_to_html(paragraph)
    elapsed = time.perf_counter() - started

    assert elapsed < 3, f"{count} links took {elapsed:.1f}s"
    assert "\x00" not in rendered
    assert f'href="https://e.example/{count - 1}"' in rendered or f'href="https://f.example/{count - 1}"' in rendered


def test_single_pass_restore_keeps_nested_slots() -> None:
    # Slots inside link text, a linked image and a code span all come back.
    rendered = markdown_to_html(
        "[`c` and https://q.example/](https://d.example/) [![s](https://c.example/i.png)](https://e.example/) `k`"
    )

    assert "\x00" not in rendered
    assert '<a href="https://d.example/"' in rendered
    assert "<code>c</code> and https://q.example/</a>" in rendered
    assert '<a href="https://e.example/" rel="nofollow ugc noopener noreferrer" class="text-primary hover:underline">' in rendered
    assert '<img src="https://c.example/i.png" alt="s"' in rendered
    assert rendered.endswith("<code>k</code></p>")
