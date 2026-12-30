"""The gzip middleware inflates a request body only for a bearer token we signed.

A compressed body without one gets 401 before it is inflated, and an inflated
body stays within the ceiling an uncompressed body gets.
"""

from __future__ import annotations

import gzip
import json
import os
import time
import tracemalloc
from types import SimpleNamespace

import jwt
import pytest
from django.conf import settings
from django.core.exceptions import RequestDataTooBig
from django.core.files.uploadedfile import SimpleUploadedFile
from django.http import HttpRequest, HttpResponse
from django.test import RequestFactory, override_settings
from django.test.client import BOUNDARY, MULTIPART_CONTENT, encode_multipart

from sbomify.apps.access_tokens.utils import TOKEN_TYPE_OIDC, create_personal_access_token
from sbomify.apps.core.middleware import MAX_GZIP_MEMBERS, GzipRequestDecompressionMiddleware
from sbomify.apps.core.request_body import read_body

BODY = b'{"bomFormat": "CycloneDX"}'


def _compressed_request(authorization: str | None) -> HttpRequest:
    request = HttpRequest()
    request._body = gzip.compress(BODY)
    request.META["HTTP_CONTENT_ENCODING"] = "gzip"
    if authorization is not None:
        request.META["HTTP_AUTHORIZATION"] = authorization
    return request


def _run(request: HttpRequest) -> tuple[HttpResponse, list[HttpRequest]]:
    reached: list[HttpRequest] = []

    def view(r: HttpRequest) -> HttpResponse:
        reached.append(r)
        return HttpResponse("ok")

    return GzipRequestDecompressionMiddleware(view)(request), reached


@pytest.mark.parametrize(
    "authorization",
    [
        None,
        "Bearer not-a-token",
        "Bearer " + jwt.encode({"sub": "1"}, "a-key-that-is-not-ours-and-long-enough", algorithm="HS256"),
    ],
    ids=["no token", "garbage", "signed elsewhere"],
)
def test_a_compressed_body_without_a_signed_token_is_not_inflated(authorization):
    response, reached = _run(_compressed_request(authorization))

    assert response.status_code == 401
    assert reached == []


def test_the_refusal_is_the_json_every_api_401_carries():
    response, _ = _run(_compressed_request(None))

    assert response["Content-Type"] == "application/json"
    assert json.loads(response.content) == {
        "detail": "A compressed request body needs a valid API token",
        "error_code": "UNAUTHORIZED",
    }


@pytest.mark.parametrize(
    "expires_in, audience",
    [(-60, settings.JWT_AUDIENCE), (600, "another-service")],
    ids=["expired", "another audience"],
)
def test_an_oidc_token_out_of_date_or_for_another_audience_inflates_nothing(expires_in, audience):
    claims = {
        "iss": settings.JWT_ISSUER,
        "sub": "1",
        "token_type": TOKEN_TYPE_OIDC,
        "exp": int(time.time()) + expires_in,
        "aud": audience,
    }
    token = jwt.encode(claims, settings.SECRET_KEY, algorithm=settings.JWT_ALGORITHM)

    response, reached = _run(_compressed_request(f"Bearer {token}"))

    assert response.status_code == 401
    assert reached == []


@pytest.mark.parametrize("scheme", ["Token", "Basic"])
def test_a_signed_token_under_another_scheme_inflates_nothing(scheme):
    token = create_personal_access_token(SimpleNamespace(pk=1))

    response, reached = _run(_compressed_request(f"{scheme} {token}"))

    assert response.status_code == 401
    assert reached == []


@override_settings(GZIP_REQUEST_MAX_SIZE=len(BODY) - 1)
def test_a_compressed_body_without_a_token_is_refused_before_it_is_inflated():
    response, reached = _run(_compressed_request(None))

    assert response.status_code == 401  # inflating first would stop at the ceiling with 400
    assert reached == []


def test_a_body_without_a_token_is_refused_before_it_is_read_as_gzip():
    request = _compressed_request(None)
    request._body = b"not gzip at all"

    response, reached = _run(request)

    assert response.status_code == 401  # reading it first would fail on the gzip header with 400
    assert reached == []


@pytest.mark.parametrize("scheme", ["Bearer", "bearer"])
def test_a_compressed_body_with_a_signed_token_is_inflated(scheme):
    token = create_personal_access_token(SimpleNamespace(pk=1))
    request = _compressed_request(f"{scheme} {token}")

    response, reached = _run(request)

    assert response.status_code == 200
    assert reached[0].body == BODY


def test_a_compressed_body_with_an_in_date_oidc_token_is_inflated():
    token = create_personal_access_token(
        SimpleNamespace(pk=1), expires_at=time.time() + 600, token_type=TOKEN_TYPE_OIDC
    )

    response, reached = _run(_compressed_request(f"Bearer {token}"))

    assert response.status_code == 200
    assert reached[0].body == BODY


def test_a_compressed_body_inflates_no_further_than_an_uncompressed_artifact_may_weigh():
    assert settings.GZIP_REQUEST_MAX_SIZE <= settings.ARTIFACT_MAX_UPLOAD_SIZE


def _inflated_request() -> HttpRequest:
    token = create_personal_access_token(SimpleNamespace(pk=1))
    _, reached = _run(_compressed_request(f"Bearer {token}"))
    return reached[0]


@override_settings(DATA_UPLOAD_MAX_MEMORY_SIZE=len(BODY) - 1)
def test_an_inflated_body_is_held_to_the_ceiling_of_whatever_reads_it():
    """Compression is not a way past the ceiling a JSON route's body is held to."""
    with pytest.raises(RequestDataTooBig):
        _inflated_request().body


@override_settings(DATA_UPLOAD_MAX_MEMORY_SIZE=len(BODY) - 1)
def test_an_upload_route_reads_an_inflated_body_with_its_own_limit():
    assert read_body(_inflated_request(), len(BODY)) == BODY
    assert read_body(_inflated_request(), len(BODY) - 1) is None


def _traced(call):
    tracemalloc.start()
    try:
        return call(), tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()


def _large_request(payload: bytes) -> HttpRequest:
    request = _compressed_request(f"Bearer {create_personal_access_token(SimpleNamespace(pk=1))}")
    request._body = gzip.compress(payload)
    return request


def test_a_body_is_not_inflated_into_memory_until_something_reads_it():
    """The middleware runs ahead of routing and auth, on every path."""
    inflated = 8 * 1024 * 1024
    request = _large_request(bytes(inflated))

    (response, reached), peak = _traced(lambda: _run(request))

    assert response.status_code == 200
    assert reached[0].META["CONTENT_LENGTH"] == str(inflated)
    assert peak < 1024 * 1024


@pytest.mark.parametrize("payload", [bytes(8 * 1024 * 1024), os.urandom(8 * 1024 * 1024)], ids=["dense", "random"])
def test_an_inflated_body_is_held_in_memory_once(payload):
    _, reached = _run(_large_request(payload))

    body, peak = _traced(lambda: read_body(reached[0], len(payload)))

    assert body == payload
    assert peak < len(payload) * 5 // 4


def test_a_damaged_body_is_refused_as_invalid():
    request = _large_request(b"a body long enough to be worth compressing " * 40)
    request._body = request._body[:20] + bytes(20) + request._body[40:]

    response, reached = _run(request)

    assert (response.status_code, response.content) == (400, b"Invalid gzip data in request body")
    assert reached == []


def _members(count: int, content: bytes = b"") -> HttpRequest:
    request = _large_request(b"")
    request._body = gzip.compress(content) * count
    return request


def test_a_body_of_many_empty_members_is_refused_without_reading_them_all():
    """Each inflates to nothing, so the size limit alone never stops them."""
    request = _members(50_000)
    started = time.process_time()

    response, reached = _run(request)

    assert (response.status_code, response.content) == (
        400,
        b"Compressed request body has more than 1,000 gzip members",
    )
    assert reached == []
    assert time.process_time() - started < 1  # GzipFile needs about 4 seconds


def test_a_body_joined_from_several_members_arrives_whole():
    """What joining compressed files gives, with the zeros the format allows after a member."""
    for request in (_members(MAX_GZIP_MEMBERS, BODY), _members(3, BODY + bytes(200_000))):
        expected = gzip.decompress(request._body)
        request._body += bytes(100_000)

        _, reached = _run(request)

        assert read_body(reached[0], len(expected)) == expected


@pytest.mark.parametrize("tail", [b"x", b"\0\0not gzip", gzip.compress(BODY)[:-1]], ids=["byte", "text", "cut"])
def test_what_follows_a_member_has_to_be_another_whole_one(tail):
    request = _members(1, BODY)
    request._body += tail

    response, reached = _run(request)

    assert (response.status_code, response.content) == (400, b"Invalid gzip data in request body")
    assert reached == []


def test_a_compressed_form_with_a_file_still_arrives_whole():
    """The multipart parser stops at the stated length, so that has to be the inflated one."""
    token = create_personal_access_token(SimpleNamespace(pk=1))
    form = encode_multipart(BOUNDARY, {"note": "n", "file": SimpleUploadedFile("a.bin", BODY * 5000)})
    seen = {}

    def view(r: HttpRequest) -> HttpResponse:
        seen.update(note=r.POST["note"], file=r.FILES["file"].read())
        return HttpResponse("ok")

    request = RequestFactory().generic(
        "POST",
        "/",
        gzip.compress(form),
        content_type=MULTIPART_CONTENT,
        HTTP_CONTENT_ENCODING="gzip",
        HTTP_AUTHORIZATION=f"Bearer {token}",
    )
    response = GzipRequestDecompressionMiddleware(view)(request)

    assert response.status_code == 200
    assert seen == {"note": "n", "file": BODY * 5000}
