"""Refuse the null character in what a caller sends to an API.

PostgreSQL stores it in no text column and looks nothing up by it, so every
field and every id gets the same answer: a 422 before the view runs.

A file is not text. An upload reads its own body and does not pass through here.
"""

from __future__ import annotations

from typing import Any

from django.http import HttpRequest, HttpResponse
from ninja import NinjaAPI
from ninja.errors import ValidationError
from ninja.parser import Parser


def _refused(*loc: str) -> ValidationError:
    return ValidationError([{"type": "null_character", "loc": loc, "msg": "Text must not contain a null character"}])


def _in_json(data: Any) -> bool:
    """Whether any key or text value of parsed JSON has the character."""
    stack = [data]
    while stack:
        value = stack.pop()
        if isinstance(value, str):
            if "\0" in value:
                return True
        elif isinstance(value, dict):
            stack += value.keys()
            stack += value.values()
        elif isinstance(value, list):
            stack += value
    return False


class _NullRefusingParser(Parser):
    """The API's own parser, with the check on what it read."""

    def __init__(self, parser: Parser) -> None:
        self._parser = parser

    def parse_body(self, request: HttpRequest) -> Any:
        data = self._parser.parse_body(request)
        # JSON can only write the character as this escape, so a body without it
        # is not walked. In UTF-16 and UTF-32 zero bytes stand between the letters.
        if b"\\u0000" in request.body.replace(b"\0", b"") and _in_json(data):
            raise _refused("body")
        return data


class NullRefusingAPI(NinjaAPI):
    """A NinjaAPI that takes no null character in a path, a query or a JSON body."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.parser = _NullRefusingParser(self.parser)

    def create_temporal_response(self, request: HttpRequest) -> HttpResponse:
        """Check the URL here: ninja calls this once the caller is let in, before it reads any input."""
        match = request.resolver_match
        for name, value in (match.kwargs if match else {}).items():
            if "\0" in str(value):
                raise _refused("path", name)
        for name, values in request.GET.lists():
            if "\0" in "".join([name, *values]):
                raise _refused("query", name)
        return super().create_temporal_response(request)

    def on_exception(self, request: HttpRequest, exc: Any) -> HttpResponse:
        """Answer with the parser's own refusal, where ninja would say "Cannot parse request body"."""
        if isinstance(exc.__cause__, ValidationError):
            exc = exc.__cause__
        return super().on_exception(request, exc)
