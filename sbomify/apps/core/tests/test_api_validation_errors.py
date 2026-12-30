"""A payload that fails its schema gets a short 422, and costs little to refuse.

django-ninja validates a payload before the view runs and by default answers
with every error. One invalid list item can be several errors, and an enum
error spells out every allowed value twice: 2 KB of invalid licences came
back as 24 MB, for any signed-in caller and any component id, real or not.
"""

from __future__ import annotations

import json

import pytest
from django.conf import settings
from ninja import NinjaAPI
from ninja.parser import Parser
from pydantic import ValidationError

from sbomify.apis import api, api_v2
from sbomify.apps.core.tests.shared_fixtures import get_api_headers
from sbomify.apps.sboms.schemas import MAX_METADATA_LIST_ITEMS, ComponentMetaDataPatch, SupplierSchema

BOUNDED = 8192


def _patch_metadata(client, token, body: bytes, version: str = "v1"):
    """The component need not exist: the payload is validated before the view looks for it."""
    return client.patch(
        f"/api/{version}/components/doesnotexist1/metadata",
        data=body,
        content_type="application/json",
        **get_api_headers(token),
    )


@pytest.mark.django_db
@pytest.mark.parametrize("version", ["v1", "v2"])
def test_many_invalid_items_are_answered_with_their_count(authenticated_api_client, version):
    client, token = authenticated_api_client
    body = json.dumps({"licenses": [1] * 400}).encode()

    response = _patch_metadata(client, token, body, version)

    assert response.status_code == 422
    assert len(response.content) < BOUNDED, f"{len(body)} bytes in, {len(response.content)} bytes out"
    assert response.json()["detail"] == [{"type": "too_many_errors", "loc": [], "msg": "1200 validation errors"}]


@pytest.mark.django_db
def test_a_few_invalid_items_are_listed_without_the_values_they_could_have_been(authenticated_api_client):
    client, token = authenticated_api_client

    response = _patch_metadata(client, token, json.dumps({"licenses": [1] * 5}).encode())

    assert response.status_code == 422
    assert len(response.content) < BOUNDED
    detail = response.json()["detail"]
    assert len(detail) == 11 and detail[-1] == {"type": "more_errors", "loc": [], "msg": "and 5 more"}
    assert detail[0]["loc"][:3] == ["body", "metadata", "licenses"]
    assert all(set(error) == {"type", "loc", "msg"} and len(error["msg"]) <= 300 for error in detail)


@pytest.mark.django_db
@pytest.mark.parametrize("version", ["v1", "v2"])
@pytest.mark.parametrize(
    ("path", "body", "error_type"),
    [
        ("/products/doesnotexist1", {"name": "a" * 300}, "string_too_long"),
        ("/products/doesnotexist1/identifiers", {"identifiers": [{"identifier_type": "nope", "value": "1"}]}, "enum"),
    ],
)
def test_an_ordinary_validation_error_is_ninjas_own_with_its_context(
    authenticated_api_client, mocker, version, path, body, error_type
):
    """v1 is frozen, and a client may read ``ctx``: the limit a string broke, the values an enum takes."""
    client, token = authenticated_api_client
    ninjas_own = mocker.spy(NinjaAPI, "validation_error_from_error_contexts")

    response = client.put(
        f"/api/{version}{path}", data=json.dumps(body), content_type="application/json", **get_api_headers(token)
    )

    assert response.status_code == 422
    assert next(error for error in response.json()["detail"] if error["type"] == error_type)["ctx"]
    assert response.json()["detail"] == json.loads(json.dumps(ninjas_own.spy_return.errors))


@pytest.mark.django_db
@pytest.mark.parametrize("field", ["licenses", "authors"])
def test_a_list_over_its_length_is_one_error_and_its_items_are_not_validated(authenticated_api_client, field):
    client, token = authenticated_api_client
    body = json.dumps({field: [1] * (MAX_METADATA_LIST_ITEMS + 1)}).encode()

    response = _patch_metadata(client, token, body)

    assert response.status_code == 422
    (error,) = response.json()["detail"]
    assert error["type"] == "too_long"


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("path", "body", "said"),
    [
        ("/api/v1/components/doesnotexist1/metadata", {"supplier": {"contacts": [1] * 501}}, "contacts should have at"),
        ("/api/v1/components/doesnotexist1/metadata", {"supplier": {"url": [1] * 501}}, "url should have at most"),
        ("/api/v1/workspaces/nokey/contact-profiles/noprofile", {"entities": [1] * 501}, "List should have at most"),
    ],
)
def test_the_other_lists_measured_to_cost_most_have_a_length_too(authenticated_api_client, path, body, said):
    """One error for the list, and none for the items in it: they are not validated."""
    client, token = authenticated_api_client

    response = client.patch(path, data=json.dumps(body), content_type="application/json", **get_api_headers(token))

    assert response.status_code == 422
    (error,) = response.json()["detail"]
    assert said in error["msg"] and "500" in error["msg"]


def test_a_supplier_stored_longer_than_a_request_may_send_is_still_read():
    """A response is built from the same schema, and a contact profile's entity has no such length."""
    contacts = [{"name": "A person"}] * (MAX_METADATA_LIST_ITEMS + 1)
    urls = ["https://example.com"] * (MAX_METADATA_LIST_ITEMS + 1)

    stored = SupplierSchema.model_validate({"contacts": contacts, "url": urls})

    assert len(stored.contacts) == len(stored.url) == MAX_METADATA_LIST_ITEMS + 1
    with pytest.raises(ValidationError):
        ComponentMetaDataPatch.model_validate({"supplier": {"contacts": contacts}})


def test_the_longest_list_a_request_may_carry_validates():
    ComponentMetaDataPatch.model_validate({"licenses": ["MIT"] * MAX_METADATA_LIST_ITEMS})


@pytest.mark.django_db
def test_a_body_of_tiny_values_is_refused_before_it_is_parsed(authenticated_api_client, mocker):
    """Inside the byte ceiling, but hundreds of thousands of values: an error apiece if they fail a schema."""
    client, token = authenticated_api_client
    parse = mocker.spy(json, "loads")
    body = b'{"authors":[' + b"1," * 250_000 + b"1]}"
    assert len(body) < settings.DATA_UPLOAD_MAX_MEMORY_SIZE // 5

    response = _patch_metadata(client, token, body)

    assert response.status_code == 400
    assert response.json()["detail"].startswith("This request holds too many small values")
    assert response.json()["error_code"] == "BAD_REQUEST"
    assert all(len(call.args[0]) < 1024 for call in parse.call_args_list), "the body was parsed"


@pytest.mark.django_db
def test_a_dense_but_real_call_is_inside_the_budget(authenticated_api_client):
    """Four thousand triage decisions with every field set: the largest call the budget was sized against."""
    client, token = authenticated_api_client
    decision = {
        "vuln_id": "CVE-2026-00001",
        "purl": "pkg:pypi/example@1.0.0",
        "state": "not_affected",
        "justification": "code_not_reachable",
        "detail": "x" * 300,
        "aliases": ["GHSA-aaaa-bbbb-cccc"],
        "anchor_purl": "pkg:pypi/example@1.0.0",
        "accepted_until": None,
        "risk_owner": None,
    }
    body = json.dumps({"decisions": [decision] * 4000}).encode()

    response = client.post(
        "/api/v1/vulnerability-scanning/components/doesnotexist1/triage",
        data=body,
        content_type="application/json",
        **get_api_headers(token),
    )

    assert response.status_code == 404, response.content[:200]


def test_both_api_versions_parse_bodies_through_the_budget():
    assert type(api.parser) is not Parser and type(api.parser) is type(api_v2.parser)
