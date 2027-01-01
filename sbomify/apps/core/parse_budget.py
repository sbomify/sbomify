"""How much memory a JSON or XML document takes once parsed, read from its bytes alone.

Kept apart from the MCP limits that use it so that a caller outside MCP, such as
the fix prompt reading a stored SBOM, can bound a parse without loading the MCP
SDK, whose models pydantic builds at import time.
"""

from __future__ import annotations

import re

PARSE_MEMORY_FACTOR = 8
"""How many times the byte ceiling a document may take once parsed.

Real SBOMs take two to four times their size as Python objects, so one at the
ceiling fits. A document built of tiny objects takes up to thirty times, and
that is what this refuses."""


def parsed_size_estimate(raw: bytes) -> int:
    """An upper bound on what ``json.loads(raw)`` holds in memory, read from the text alone.

    Each object or array costs up to about 256 bytes once parsed, each further
    member about 64, and text about twice its length. Measured against the SBOM
    fixtures and against arrays of empty objects, arrays, zeros and strings,
    every one came in under it. A brace or comma inside a string only makes it
    higher. Three byte counts, so a document is sized without being parsed.
    """
    containers = raw.count(b"{") + raw.count(b"[")
    return 2 * len(raw) + 256 * containers + 64 * raw.count(b",")


def within_parse_budget(raw: bytes, ceiling: int) -> bool:
    """Whether ``raw`` is under ``ceiling`` bytes and parses into no more than ``PARSE_MEMORY_FACTOR`` times it."""
    return len(raw) <= ceiling and parsed_size_estimate(raw) <= PARSE_MEMORY_FACTOR * ceiling


def holds_more_values_than(parsed: object, most: int) -> bool:
    """Whether parsed JSON holds more than ``most`` values, counting every list item and object member.

    For input that is validated against a schema item by item: each value
    that fails costs several hundred bytes of error, whatever the answer says.
    Stops counting once past ``most``.
    """
    stack, seen = [parsed], 0
    while stack and seen <= most:
        value = stack.pop()
        seen += 1
        if isinstance(value, dict):
            stack.extend(value.values())
        elif isinstance(value, list):
            stack.extend(value)
    return seen > most


XML_NODE_BYTES = 384
"""What one XML tag or attribute is charged once parsed.

Twice the most measured, 192 bytes, for an element with one attribute. That
holds where names repeat, which ``parse_vex_bytes`` sees to: it refuses a DTD,
a long namespace URI and more distinct names than a schema has, the three
things that make a node cost more than this without showing in a count."""


def opens_as_json(raw: bytes) -> bool:
    """Whether ``raw`` starts as a JSON object or array, which no XML parser will read."""
    return raw[:64].removeprefix(b"\xef\xbb\xbf").lstrip()[:1] in (b"{", b"[")


def xml_nodes(raw: bytes) -> int:
    """Tags and attributes in ``raw``, by the ``<`` and ``=`` every encoding an XML parser reads keeps as bytes.

    A closing tag makes no node, so its ``<`` is not counted where the
    encoding leaves ``</`` together. Real documents close most of their
    elements, and counting those twice refused them at half the size.
    """
    return raw.count(b"<") - raw.count(b"</") + raw.count(b"=")


def within_document_budget(raw: bytes, ceiling: int) -> bool:
    """``within_parse_budget`` for a document that may be XML.

    A body that does not open as JSON can reach an XML parser, where the JSON
    estimate sees nothing: there are no braces or commas to count. It is also
    charged ``XML_NODE_BYTES`` a tag or attribute, and its text at four bytes
    a character, which is what one character outside the Basic Multilingual
    Plane makes a whole string take.
    """
    if not within_parse_budget(raw, ceiling):
        return False
    return opens_as_json(raw) or 4 * len(raw) + XML_NODE_BYTES * xml_nodes(raw) <= PARSE_MEMORY_FACTOR * ceiling


_FOUR_BYTES = re.compile(rb"[\xf0-\xf4]")
_FOUR_BYTES_ESCAPED = re.compile(rb"\\u[dD][89abAB]")
_TWO_BYTES_ESCAPED = re.compile(rb"\\u(?!00)")


class WorkingMemory:
    """The most that reading a document takes at once, added up from its bytes as they come by.

    For sharing memory out between documents that were all accepted. Unlike
    ``parsed_size_estimate``, which decides what is refused, it also counts
    the bytes themselves, a string for each name in an object, and what a
    wide character costs. ``json.loads`` first makes one string of the whole
    document, and a single emoji makes that string take four bytes a character,
    and any string it stands in too. Written as an escape it only does the
    latter, but the string is then put together from pieces, which takes more.
    """

    def __init__(self, raw: bytes = b"") -> None:
        self.length = 0
        self._as_json = self._as_xml = 0
        self._opens_as_json = False
        self._wide_document = self._wide_strings = 0  # further bytes for each of the document's
        self.add(raw)

    def add(self, chunk: bytes) -> None:
        if not self.length:
            self._opens_as_json = opens_as_json(chunk)
        self.length += len(chunk)
        self._as_json += parsed_size_estimate(chunk) + 64 * chunk.count(b":")
        if not self._opens_as_json:
            self._as_xml += 4 * len(chunk) + XML_NODE_BYTES * xml_nodes(chunk)
        if not chunk.isascii():
            self._wide_document = max(self._wide_document, 4 if _FOUR_BYTES.search(chunk) else 2)
            self._wide_strings = max(self._wide_strings, self._wide_document - 1)
        if _TWO_BYTES_ESCAPED.search(chunk):
            self._wide_strings = max(self._wide_strings, 6 if _FOUR_BYTES_ESCAPED.search(chunk) else 3)

    @property
    def total(self) -> int:
        wide = self.length * (self._wide_document + self._wide_strings)
        return self.length + max(self._as_json + wide, self._as_xml)


TOO_MANY_PARTS = "This document has too many small values to process."


def over_budget_detail(raw: bytes, ceiling: int) -> str:
    """What the sender of a document ``within_document_budget`` refused is told.

    XML is refused far below the byte limit, so its answer names the count
    that decides and the way round it.
    """
    if opens_as_json(raw):
        return TOO_MANY_PARTS
    allowed = max(0, PARSE_MEMORY_FACTOR * ceiling - 4 * len(raw)) // XML_NODE_BYTES
    return (
        f"This XML document has {xml_nodes(raw):,} tags and attributes. "
        f"About {allowed:,} is the most one of its size can have. Send it as JSON instead."
    )
