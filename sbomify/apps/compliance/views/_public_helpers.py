"""Shared helpers for the public trust-center views.

The VDP and DoC public views both need to (a) fetch a generated
document blob from S3 and (b) render its markdown body to safe HTML.
Keeping these helpers underscore-private inside ``vdp_public.py``
forced the DoC view to import private symbols from a sibling
view module — Copilot flagged this on PR #934. Centralise here so
the helpers have a single, intentional home and either view can
import them without reaching into the other.
"""

from __future__ import annotations

import html
import logging
import re
from collections.abc import Callable
from typing import Any
from urllib.parse import urlparse

from sbomify.apps.compliance.models import CRAAssessment, CRAGeneratedDocument

logger = logging.getLogger(__name__)


_SAFE_URL_SCHEMES = frozenset(("http", "https", "mailto"))

# Image data URLs from the signature pad are the only ``data:`` scheme
# we render. Any other ``data:`` (text/html, javascript:, …) would be
# an XSS vector if the markdown renderer accepted it, so we keep the
# image handler separate from the link handler and only accept this
# exact prefix.
_SAFE_IMAGE_DATA_URL_PREFIX = "data:image/png;base64,"


def sanitize_url(url: str) -> str:
    """Only allow safe URL schemes to prevent javascript:/data: XSS.

    A URL ``urlparse`` cannot read, such as an unbalanced IPv6 bracket,
    is unsafe too: raising here would fail the whole page.
    """
    try:
        parsed = urlparse(url)
    except ValueError:
        return "#"
    if parsed.scheme not in _SAFE_URL_SCHEMES:
        return "#"
    return url


def _safe_image_url(url: str) -> str | None:
    """Allow http(s) or our scoped ``data:image/png;base64`` payload.

    Returns ``None`` if the URL is not allowable so the caller can drop
    the image rather than emitting a broken ``<img>`` with a sanitized
    placeholder.
    """
    if url.startswith(_SAFE_IMAGE_DATA_URL_PREFIX):
        return url
    try:
        parsed = urlparse(url)
    except ValueError:
        return None
    if parsed.scheme in ("http", "https"):
        return url
    return None


_LIST_ITEM_RE = re.compile(r"^( *)([-*+]|\d{1,9}[.)])\s+(.*)$")
_FENCE_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})")
_LINK_REL = "nofollow ugc noopener noreferrer"
# A cell boundary: a pipe not escaped as ``\|``.
_CELL_SPLIT_RE = re.compile(r"(?<!\\)\|")
_DELIMITER_CELL_RE = re.compile(r":?-{3,}:?")


def _cells(line: str) -> list[str]:
    """A pipe-table row's cells, the optional outer pipes dropped and an escaped pipe read as one."""
    row = line.strip()
    if row.startswith("|"):
        row = row[1:]
    if row.endswith("|") and not row.endswith("\\|"):
        row = row[:-1]
    return [cell.strip().replace("\\|", "|") for cell in _CELL_SPLIT_RE.split(row)]


def _is_delimiter_row(line: str) -> bool:
    return "|" in line and all(_DELIMITER_CELL_RE.fullmatch(cell) for cell in _cells(line))


def _table_html(header: list[str], rows: list[list[str]]) -> str:
    """A GitHub-style pipe table. Every row takes the header's width, cut or filled.

    A short row is filled by one cell spanning the missing columns, not one
    empty cell each: padding cell by cell lets a wide header and many one-pipe
    rows render a number of cells quadratic in the input. Column alignment is
    not carried: cells read left-aligned.
    """
    width = len(header)

    def row_html(cells: list[str], tag: str) -> str:
        cells = cells[:width]
        html_cells = "".join(f"<{tag}>{inline_markup(cell)}</{tag}>" for cell in cells)
        if missing := width - len(cells):
            span = f' colspan="{missing}"' if missing > 1 else ""
            html_cells += f"<{tag}{span}></{tag}>"
        return f"<tr>{html_cells}</tr>"

    body = f"<tbody>{''.join(row_html(row, 'td') for row in rows)}</tbody>" if rows else ""
    # The wrapper scrolls: a <table> cannot, and a wide one would push a phone's page sideways.
    return f'<div class="markdown-table"><table><thead>{row_html(header, "th")}</thead>{body}</table></div>'


def markdown_to_html(text: str) -> str:
    """Convert Markdown to HTML.

    Handles headings, paragraphs, bold, italic, links, bare URLs, inline
    code, fenced code blocks, thematic breaks, pipe tables, and bulleted
    and numbered lists, nested by indentation. Intentionally a subset: the wizard
    preview uses ``marked.js`` for the full CommonMark surface, and the
    public pages only need what generated documents and advisory text
    actually use. Consecutive lines join into one paragraph, as in
    CommonMark, so hard-wrapped text reads as prose rather than a stack
    of one-line paragraphs.
    """
    escaped = html.escape(text)
    result: list[str] = []
    paragraph: list[str] = []
    # Whether the open paragraph is quoted (``> ...`` lines).
    quoted = False
    # Open lists, innermost last, as (indent, tag). An item's ``<li>`` stays
    # open until the next item at its level, so a nested list lands inside it.
    lists: list[tuple[int, str]] = []
    fence: str | None = None
    fence_lines: list[str] = []
    previous_blank = False

    def flush_paragraph() -> None:
        if paragraph:
            body = f"<p>{inline_markup(' '.join(paragraph))}</p>"
            result.append(f"<blockquote>{body}</blockquote>" if quoted else body)
            paragraph.clear()

    def close_list() -> None:
        _, tag = lists.pop()
        result[-1] += "</li>"
        result.append(f"</{tag}>")

    def close_lists() -> None:
        while lists:
            close_list()

    lines = escaped.split("\n")
    index = 0
    while index < len(lines):
        raw_line = lines[index]
        index += 1
        line = raw_line.replace("\t", "    ").rstrip()
        stripped = line.strip()

        if fence is not None:
            if stripped.startswith(fence):
                result.append(f"<pre><code>{chr(10).join(fence_lines)}</code></pre>")
                fence, fence_lines = None, []
                previous_blank = False
            else:
                fence_lines.append(line)
            continue

        if m := _FENCE_RE.match(line):
            flush_paragraph()
            close_lists()
            fence = m.group(1)
            continue

        if not stripped:
            flush_paragraph()
            previous_blank = True
            continue

        # Thematic break. CommonMark accepts ``---``, ``***`` and ``___``;
        # the DoC template uses ``***`` for the closing rule because
        # ``---`` would be ambiguous with a setext heading underline
        # when it follows a paragraph. Checked before list items, which
        # ``***`` would otherwise also match.
        if re.fullmatch(r"-{3,}|\*{3,}|_{3,}", stripped):
            flush_paragraph()
            close_lists()
            result.append("<hr>")
            previous_blank = False
            continue

        if m := re.match(r"^(#{1,6})\s+(.+)$", stripped):
            flush_paragraph()
            close_lists()
            level = len(m.group(1))
            result.append(f"<h{level}>{inline_markup(m.group(2))}</h{level}>")
            previous_blank = False
            continue

        # A pipe table: a header row starting with a pipe, then a delimiter
        # row. Body rows run until a line with no pipe in it.
        if stripped.startswith("|") and index < len(lines) and _is_delimiter_row(lines[index]):
            flush_paragraph()
            close_lists()
            rows: list[list[str]] = []
            index += 1
            while index < len(lines) and "|" in lines[index] and lines[index].strip():
                rows.append(_cells(lines[index]))
                index += 1
            result.append(_table_html(_cells(stripped), rows))
            previous_blank = False
            continue

        if m := _LIST_ITEM_RE.match(line):
            flush_paragraph()
            indent = len(m.group(1))
            marker = m.group(2)
            tag = "ul" if marker in "-*+" else "ol"
            while lists and lists[-1][0] > indent:
                close_list()
            if lists and lists[-1][0] == indent:
                if lists[-1][1] == tag:
                    result[-1] += "</li>"
                else:
                    close_list()
            if not lists or lists[-1][0] < indent:
                start = int(marker[:-1]) if tag == "ol" else 1
                result.append(f'<{tag} start="{start}">' if start != 1 else f"<{tag}>")
                lists.append((indent, tag))
            result.append(f"<li>{inline_markup(m.group(3))}")
            previous_blank = False
            continue

        # Text under an open list item continues it: straight after the item,
        # or after a blank line when indented under it. Anything else ends
        # the lists and starts a paragraph.
        if lists and (not previous_blank or len(line) - len(line.lstrip()) > lists[-1][0]):
            result[-1] += f" {inline_markup(stripped)}"
            previous_blank = False
            continue

        close_lists()
        # ``html.escape`` has already turned the quote marker into ``&gt;``.
        is_quote = stripped.startswith("&gt;")
        if is_quote != quoted:
            flush_paragraph()
            quoted = is_quote
        paragraph.append(stripped.removeprefix("&gt;").strip() if is_quote else stripped)
        previous_blank = False

    if fence is not None:
        result.append(f"<pre><code>{chr(10).join(fence_lines)}</code></pre>")
    flush_paragraph()
    close_lists()

    return "\n".join(result)


def _trim_autolink(url: str) -> str:
    """Drop trailing punctuation a sentence put after a bare URL.

    A closing parenthesis stays when the URL opened one itself, as
    Wikipedia-style links do.
    """
    excess = url.count(")") - url.count("(")
    end = len(url)
    while end:
        last = url[end - 1]
        if url.endswith(("&quot;", "&#x27;"), 0, end):
            end -= 6
        elif last in ".,;:!?'":
            end -= 1
        elif last == ")" and excess > 0:
            excess -= 1
            end -= 1
        else:
            break
    return url[:end]


_SLOT = re.compile(r"\x00[0-9]+\x00")


def _replace_links(text: str, opener: str, render: Callable[[str, str], str]) -> str:
    """Scan each label once, including when its closing bracket is missing."""
    parts = []
    cursor = copied = 0
    while (start := text.find(opener, cursor)) != -1:
        label = start + len(opener)
        close = text.find("]", label)
        if close == -1:
            break
        # Every opener inside this label shares the same closing bracket.
        cursor = close + 1
        if (close == label and opener == "[") or not text.startswith("(", cursor):
            continue
        target = cursor + 1
        end = text.find(")", target)
        if end == -1:
            break
        if end == target:
            continue
        parts.append(text[copied:start])
        parts.append(render(text[label:close], text[target:end]))
        copied = cursor = end + 1
    parts.append(text[copied:])
    return "".join(parts)


def inline_markup(text: str) -> str:
    """Convert inline Markdown: bold, italic, links, bare URLs, code spans.

    URLs are sanitized to only allow http, https, and mailto schemes.
    Every link carries ``rel="nofollow ugc noopener noreferrer"``: the
    text is written by users and shown on public, indexed pages.

    Code spans and bare URLs are stashed with NUL-byte sentinels *before*
    the other inline passes run, so markdown metacharacters inside
    backticks or a URL — glob ``*``, link syntax, asterisks meant as
    literal text — survive the bold/italic/link regexes verbatim. This
    matches Markdown's "code spans win over other inline constructs"
    precedence.
    """
    # Reserve NUL for internal placeholders, never for user-supplied references.
    text = text.replace("\x00", "\ufffd")
    stash: dict[str, str] = {}
    # Bare URLs by stash slot, so a link whose text holds one shows it as text
    # rather than nesting one anchor inside another.
    autolinks: dict[str, str] = {}
    # Every slot's source text. A slot that lands in an attribute value (an
    # image's alt or src, a link's href) is put back as this plain text, never
    # as its stored markup: that markup's quotes would close the attribute.
    plain: dict[str, str] = {}

    def _put(value: str, source: str) -> str:
        slot = f"\x00{len(stash)}\x00"
        stash[slot] = value
        plain[slot] = source
        return slot

    def _as_text(value: str) -> str:
        """``value`` with every stash slot replaced by its plain source text."""
        return _SLOT.sub(lambda m: plain.get(m[0], ""), value)

    # Stash code spans first so their contents are not re-parsed.
    text = re.sub(r"`([^`]+)`", lambda m: _put(f"<code>{m.group(1)}</code>", m.group(0)), text)

    # Bare URLs. One that is a link or image target ``](url)``, opens link
    # text ``[url``, or sits inside a word or path is left for the passes
    # below.
    def _autolink(m: re.Match[str]) -> str:
        url = _trim_autolink(m.group(0))
        trailing = m.group(0)[len(url) :]
        href = html.escape(sanitize_url(html.unescape(url)), quote=True)
        slot = _put(f'<a href="{href}" rel="{_LINK_REL}" class="text-primary hover:underline">{url}</a>', url)
        autolinks[slot] = url
        return slot + trailing

    text = re.sub(r"(?<![\w/\[=\"])(?<!\]\()https?://[^\s<>\[\]\x00]+", _autolink, text)

    # Images: ![alt](url) — must run BEFORE links because both share
    # the ``[...](...)`` shape. The DoC uses this to embed the
    # signature PNG as a ``data:image/png;base64`` URL.
    #
    # Both ``_safe_image`` and ``_safe_link`` defensively HTML-escape
    # the alt / link text and the URL before emitting an ``<img>`` /
    # ``<a>`` tag. ``markdown_to_html`` already runs ``html.escape``
    # on the input, so for that callsite this is idempotent — but
    # ``inline_markup`` is exported (test suite + future callers
    # could pass raw markdown), and an attribute-context attacker
    # could otherwise break out via a literal ``"`` or ``>``.
    def _safe_image(label: str, target: str) -> str:
        alt = html.escape(_as_text(label), quote=True)
        url = _safe_image_url(_as_text(target))
        if url is None:
            # Drop the image entirely rather than emitting a broken
            # ``<img>``; the alt text becomes ordinary inline copy.
            return alt
        # The finished tag is stashed, so the link, bold and italic passes
        # below never see its attribute values. Otherwise a code span in the
        # alt, put back as its source text, could hold link syntax that the
        # link pass turns into an ``<a>`` whose quotes close ``alt``.
        tag = f'<img src="{html.escape(url, quote=True)}" alt="{alt}" class="inline-block max-h-24">'
        return _put(tag, alt)

    text = _replace_links(text, "![", _safe_image)

    # Links: [text](url) — sanitize URL scheme + escape attributes.
    #
    # Link text and URL are unescaped before they are escaped, so text that
    # ``markdown_to_html`` already escaped is not escaped twice: a query
    # string's ``&`` would otherwise reach the ``href`` as ``&amp;amp;`` and
    # the link would point somewhere else.
    def _safe_link(label: str, target: str) -> str:
        label = _SLOT.sub(lambda m: autolinks.get(m[0], m[0]), label)
        link_text = html.escape(html.unescape(label), quote=True)
        url = html.escape(sanitize_url(html.unescape(_as_text(target))), quote=True)
        # The href is stashed so the bold and italic passes cannot add tags
        # inside it; the link text stays in place for them.
        url = _put(url, url)
        return f'<a href="{url}" rel="{_LINK_REL}" class="text-primary hover:underline">{link_text}</a>'

    text = _replace_links(text, "[", _safe_link)
    # Bold: **text**
    text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
    # Italic: *text*
    text = re.sub(r"\*([^*]+)\*", r"<em>\1</em>", text)

    # One pass over the text, not one per slot: that rescanned the whole draft
    # for every span. A stashed value can hold slots of its own, which are
    # restored with it.
    def _restore(m: re.Match[str]) -> str:
        return _SLOT.sub(_restore, stash[m[0]])

    return _SLOT.sub(_restore, text)


def get_document_content(product: Any, document_kind: str, *, fresh_only: bool = False) -> str | None:
    """Get rendered document content for a product's CRA assessment.

    When ``fresh_only=True`` the lookup also requires
    ``is_stale=False`` — set this for documents whose authoritative
    status matters publicly (DoC, etc.). The default keeps existing
    callers (VDP) on the original behaviour.
    """
    try:
        assessment = CRAAssessment.objects.get(product=product)
    except CRAAssessment.DoesNotExist:
        return None

    docs = CRAGeneratedDocument.objects.filter(
        assessment=assessment,
        document_kind=document_kind,
    )
    if fresh_only:
        docs = docs.filter(is_stale=False)
    doc = docs.first()

    if not doc:
        return None

    return fetch_doc_from_s3(doc)


# Matches the entire ``- **Place:** …`` bullet so we can drop it from
# the public render. The trailing newline is optional so a Place bullet
# at end-of-file (e.g. an S3 blob that was trimmed before storage) is
# still removed; otherwise the sensitive value would leak whenever it
# happens to be the final line. The PDF and bundle export hold the
# original markdown — only the public trust-center view fetches it
# through this helper. CRA Annex V Section 8 still requires Place to be
# present in the authoritative DoC; the auditor / notified body sees
# the unredacted value via the export ZIP.
_DOC_PLACE_LINE_RE = re.compile(r"^- \*\*Place:\*\* .+(?:\n|$)", re.MULTILINE)


def remove_signature_place_for_public(markdown: str) -> str:
    """Strip the Place bullet entirely from the DoC markdown for public display.

    Earlier iterations rendered ``Place: _Redacted_`` but that's noise
    — readers learn nothing useful from a placeholder. Dropping the
    bullet outright keeps the public DoC focused on the data we DO
    want to surface (Date, Name, Function, Signature). The stored
    markdown is the regulator-facing source of truth and is not
    modified.
    """
    return _DOC_PLACE_LINE_RE.sub("", markdown)


def fetch_doc_from_s3(doc: CRAGeneratedDocument) -> str | None:
    """Fetch document content from S3 and return as string."""
    try:
        from sbomify.apps.core.object_store import StorageClient

        s3 = StorageClient("DOCUMENTS")
        data = s3.get_document_data(doc.storage_key)
        return data.decode("utf-8") if data else None
    except Exception:
        logger.exception("Failed to fetch document %s from S3", doc.storage_key)
        return None
