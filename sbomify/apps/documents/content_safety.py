"""Helpers to serve user-uploaded document bytes without enabling stored XSS.

A document's content and its ``content_type`` are attacker-controlled: the
browser-supplied MIME type is stored verbatim at upload time. Serving such
content inline with a script-capable type lets an attacker who controls a
public/gated component execute JavaScript on the sbomify origin.

We therefore only ever render a small allowlist of inert content types inline;
everything else is forced to download as an attachment, and every response
carries ``X-Content-Type-Options: nosniff`` so browsers cannot sniff a download
back into active content.
"""

from __future__ import annotations

import mimetypes
import re

from django.http import HttpResponseBase
from django.utils.http import content_disposition_header

# Content types browsers render but that cannot execute script. Deliberately
# excludes text/html, image/svg+xml and application/xhtml+xml (all can carry
# script) and anything not on the list is served as an attachment instead.
INLINE_SAFE_CONTENT_TYPES = frozenset(
    {
        "application/pdf",
        "image/png",
        "image/jpeg",
        "image/gif",
        "image/webp",
        "text/plain",
    }
)

_ATTACHMENT_CONTENT_TYPE = "application/octet-stream"

# No file name needs one, and a line feed at the end of a name is quoted as
# written by content_disposition_header, a value Django then refuses to send.
_CONTROL_CHARACTERS = re.compile(r"[\x00-\x1f\x7f]")


def _normalize_content_type(content_type: str | None) -> str:
    return (content_type or "").split(";", 1)[0].strip().lower()


def apply_safe_download_headers(
    response: HttpResponseBase,
    *,
    content_type: str | None,
    filename: str | None,
    inline: bool,
) -> HttpResponseBase:
    """Set safe Content-Type / Content-Disposition / nosniff headers on ``response``.

    ``inline`` is honoured only for inert content types; every other type is
    served as an attachment regardless of what the caller requested.
    """
    normalized = _normalize_content_type(content_type)
    inert = normalized in INLINE_SAFE_CONTENT_TYPES
    serve_inline = inline and inert

    # A type that can carry script is never echoed back, attachment or not: a
    # client or proxy that drops Content-Disposition would otherwise render it.
    response["Content-Type"] = normalized if inert else _ATTACHMENT_CONTENT_TYPE
    if serve_inline:
        # Allow same-origin iframe embedding (e.g. NDA preview) for inline views.
        response["X-Frame-Options"] = "SAMEORIGIN"
    else:
        # Should a browser render the bytes after all, it does so without script
        # and outside the sbomify origin. Inline views go without: a sandboxed
        # document cannot load the browser's PDF viewer, and they are inert types.
        response["Content-Security-Policy"] = "sandbox"

    name = _CONTROL_CHARACTERS.sub("", filename or "") or "download"
    if not inert and normalized != _ATTACHMENT_CONTENT_TYPE and not mimetypes.guess_file_type(name)[0]:
        # A stored name has no extension, and the type a browser used to pick
        # one is no longer sent. The uploader chooses the name as well, so the
        # extension for the type they declared gives them nothing new.
        name += mimetypes.guess_extension(normalized) or ""

    # Never string formatting. A name outside Latin-1 makes Django MIME-encode
    # the whole header value, and a browser no longer reads that as attachment.
    disposition = content_disposition_header(not serve_inline, name)
    response["Content-Disposition"] = disposition or "attachment"
    response["X-Content-Type-Options"] = "nosniff"
    return response
