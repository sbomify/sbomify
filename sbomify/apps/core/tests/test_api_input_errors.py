"""What the API answers to input the database, a date or an address parser cannot take."""

from __future__ import annotations

import json
from typing import Any

import pytest
from django.test import Client

from sbomify.apis import api, api_v2
from sbomify.apps.controls.models import Control, ControlCatalog, ControlEvidence
from sbomify.apps.core.models import Component, Product, Release
from sbomify.apps.core.tests.shared_fixtures import get_api_headers
from sbomify.apps.tea.mappers import TEA_API_VERSION

pytestmark = pytest.mark.django_db

NULL_IN_URL = [
    "components/{component}/sboms?version=%00",
    "components/%00",
    "exports/findings.csv?artifact_id=%00",
    "release-diff?from_release_id=x&to_release_id=%00",
    "workspaces/{workspace}/suppliers?search=a%00b",
    "advisories/?search=%00",
]
NULL_IN_BODY = [
    ("components/{component}/cle/support-definitions", {"support_id": "s", "description": "a\0b"}),
    ("releases/{release}/cle/support-definitions", {"support_id": "s", "description": "a\0b"}),
    ("products/{product}/links", {"link_type": "website", "title": "a\0b", "url": "https://example.com"}),
]


@pytest.fixture
def call(authenticated_api_client, team_with_business_plan):
    """Send a request to either version, with the ids of one product, component and release filled in."""
    client, token = authenticated_api_client
    product = Product.objects.create(name="product", team=team_with_business_plan)
    component = Component.objects.create(name="component", team=team_with_business_plan)
    release = Release.objects.create(name="1.0", product=product)
    ids = {
        "workspace": team_with_business_plan.key,
        "product": product.pk,
        "component": component.pk,
        "release": release.pk,
    }

    def send(method: str, path: str, body: Any = None, *, version: str = "v2", raw: bytes | None = None) -> Any:
        return client.generic(
            method,
            f"/api/{version}/{path.format(**ids)}",
            json.dumps(body) if raw is None else raw,
            content_type="application/json",
            **get_api_headers(token),
        )

    return send


class TestNullCharacter:
    @pytest.mark.parametrize("version", ["v1", "v2"])
    @pytest.mark.parametrize("path", NULL_IN_URL)
    def test_it_is_refused_in_a_url(self, call, path, version):
        response = call("GET", path, version=version)

        assert response.status_code == 422, response.content
        body = response.json()
        assert body["error_code"] == "VALIDATION_ERROR"
        assert body["detail"][0]["msg"] == "Text must not contain a null character"

    @pytest.mark.parametrize("version", ["v1", "v2"])
    @pytest.mark.parametrize("path,body", NULL_IN_BODY)
    def test_it_is_refused_in_a_json_body(self, call, path, body, version):
        response = call("POST", path, body, version=version)

        assert response.status_code == 422, response.content
        assert response.json()["detail"][0]["loc"] == ["body"]

    @pytest.mark.parametrize("metadata", [{"k": ["a\0"]}, {"a\0": 1}], ids=["list item", "key"])
    def test_it_is_refused_at_any_depth_of_a_json_body(self, call, metadata):
        response = call("PATCH", "components/{component}", {"metadata": metadata})

        assert response.status_code == 422, response.content
        assert response.json()["detail"][0]["loc"] == ["body"]

    @pytest.mark.parametrize("encoding", ["utf-16", "utf-32"])
    def test_it_is_refused_in_every_encoding_json_is_read_in(self, call, encoding):
        path, body = NULL_IN_BODY[-1]

        response = call("POST", path, raw=json.dumps(body).encode(encoding))

        assert response.status_code == 422, response.content

    def test_the_answer_names_the_parameter(self, call):
        in_path = call("GET", "components/%00")
        in_query = call("GET", "advisories/?page=1&search=a&search=%00&search=b")

        assert in_path.json()["detail"][0]["loc"] == ["path", "component_id"]
        assert in_query.json()["detail"][0]["loc"] == ["query", "search"]

    def test_the_tea_api_refuses_it_in_its_own_error_body(self, call):
        response = Client().get(f"/tea/v{TEA_API_VERSION}/products?workspace_key=%00")

        assert response.status_code == 400
        assert response.json() == {
            "error": "INVALID_REQUEST",
            "message": "workspace_key: Text must not contain a null character",
        }

    def test_a_file_keeps_every_byte(self, call, mocker):
        store = mocker.MagicMock()
        mocker.patch("sbomify.apps.core.object_store._create_store", return_value=store)
        component = Component.objects.get(name="component")
        component.component_type = Component.ComponentType.DOCUMENT
        component.save()
        content = b"\0\\u0000\xff"

        response = call("POST", "documents/?component_id={component}&name=file&version=1", raw=content)

        assert response.status_code == 201, response.content
        assert content in store.put_object.call_args.args

    def test_text_that_spells_the_escape_is_kept(self, call):
        title = "a \\u0000 in C"

        response = call(
            "POST", "products/{product}/links", {"link_type": "website", "title": title, "url": "https://example.com"}
        )

        assert response.status_code == 201, response.content
        assert response.json()["title"] == title

    def test_a_body_that_is_not_json_is_still_a_400(self, call):
        response = call("POST", "products/{product}/links", raw=b'{"title": "\\u0000"')

        assert response.status_code == 400, response.content
        assert response.json()["detail"].startswith("Cannot parse request body")

    def test_a_caller_with_no_credentials_is_told_that_first(self, team_with_business_plan):
        response = Client().get(f"/api/v2/workspaces/{team_with_business_plan.key}/suppliers?search=%00")

        assert response.status_code == 401


class TestNumberBounds:
    @pytest.mark.parametrize("report", ["vulnerability-trends", "vulnerability-heatmap"])
    def test_days(self, call, report):
        path = f"vulnerability-scanning/workspaces/{{workspace}}/{report}?days="

        assert [call("GET", f"{path}{days}").status_code for days in (-76370485, -1, 10**6, 10**30)] == [422] * 4
        assert [call("GET", f"{path}{days}").status_code for days in (0, 30, 100_000)] == [200] * 3

    @pytest.mark.parametrize("owner", ["products/{product}", "components/{component}", "releases/{release}"])
    @pytest.mark.parametrize("listing", ["events", "support-definitions"])
    def test_page_offset(self, call, owner, listing):
        path = f"{owner}/cle/{listing}?pageOffset="

        assert [call("GET", f"{path}{offset}").status_code for offset in (-1, 2**31, 2**63, 10**30)] == [422] * 4
        assert call("GET", f"{path}{2**31 - 1}").json() == []

    @pytest.mark.parametrize("target", [api, api_v2], ids=["v1", "v2"])
    def test_every_day_and_offset_parameter_has_both_bounds(self, target):
        unbounded = [
            (path, parameter["name"])
            for path, item in target.get_openapi_schema()["paths"].items()
            for operation in item.values()
            for parameter in operation.get("parameters", [])
            if parameter["name"] in ("days", "pageOffset") and not {"minimum", "maximum"} <= parameter["schema"].keys()
        ]

        assert unbounded == []


class TestReleaseUpdate:
    def test_a_null_name_is_refused(self, call):
        response = call("PATCH", "releases/{release}", {"name": None})

        assert response.status_code == 400, response.content
        assert response.json()["error_code"] == "VALIDATION_ERROR"
        assert Release.objects.filter(name="1.0").exists()


class TestCycloneDXMetadata:
    COMPONENT = {
        "type": "library",
        "name": "app",
        "version": "1",
        "bom-ref": "app",
        "mime-type": "text/plain",
        "components": [{"type": "library", "name": "part", "version": "2"}],
    }

    @pytest.mark.parametrize("spec_version", ["1.3", "1.4", "1.5", "1.6", "1.7"])
    def test_v2_returns_the_component_that_v1_returns(self, call, spec_version):
        metadata = {"component": self.COMPONENT}

        v1 = call("POST", f"sboms/artifact/cyclonedx/{spec_version}/{{component}}/metadata", metadata, version="v1")
        v2 = call("POST", f"artifacts/cyclonedx/{spec_version}/{{component}}/metadata", metadata)

        assert (v1.status_code, v2.status_code) == (200, 200), v2.content
        assert v1.json() == v2.json() == metadata

    @pytest.mark.parametrize("spec_version", ["1.4", "1.5", "1.6", "1.7"])
    def test_a_stored_contact_that_cannot_be_written_is_named(self, call, spec_version):
        component = Component.objects.get(name="component")
        component.supplier_contacts.create(name="Jane", email="not an address")

        response = call("POST", f"artifacts/cyclonedx/{spec_version}/{{component}}/metadata", {})

        assert response.status_code == 400, response.content
        assert "supplier.contact.0.email" in response.json()["detail"]

    def test_a_stored_lifecycle_phase_that_cannot_be_written_is_a_400(self, call):
        Component.objects.filter(name="component").update(lifecycle_phase="unknown")

        response = call("POST", "artifacts/cyclonedx/1.6/{component}/metadata", {})

        assert response.status_code == 400, response.content

    @pytest.mark.parametrize(
        "spec_version,status", [("1.3", 200), ("1.4", 200), ("1.5", 200), ("1.6", 400), ("1.7", 400)]
    )
    def test_a_version_is_held_to_the_length_its_cyclonedx_version_allows(self, call, spec_version, status):
        version = "1" * 1025

        response = call(
            "POST",
            f"artifacts/cyclonedx/{spec_version}/{{component}}/metadata?sbom_version={version}",
            {"component": {"name": "app", "type": "application"}},
        )

        assert response.status_code == status, response.content
        if status == 200:
            assert response.json()["component"]["version"] == version
        else:
            assert "component.version" in response.json()["detail"]

    def test_valid_metadata_is_still_enriched(self, call):
        component = Component.objects.get(name="component")
        component.supplier_contacts.create(name="Jane", email="jane@example.com")

        response = call("POST", "artifacts/cyclonedx/1.6/{component}/metadata", {})

        assert response.status_code == 200, response.content
        assert response.json()["supplier"]["contact"] == [{"name": "Jane", "email": "jane@example.com"}]


class TestServerAddress:
    @pytest.mark.parametrize("server", ["x]", "[x", "https://[x/tea/v1.0.0", "https://x]/tea/v1.0.0"])
    def test_one_that_cannot_be_parsed_is_a_400(self, call, server):
        uuid = "00000000-0000-4000-8000-000000000000"

        for path in ("products", f"product-releases/{uuid}/components"):
            response = call("GET", f"tea-subscriptions/browse/{path}?server={server}")

            assert response.status_code == 400, response.content
            assert response.json()["detail"] == "That is not a server address."


class TestCatalogImport:
    @pytest.mark.parametrize(
        "catalog",
        [
            [],
            {"metadata": {"title": "a\0b"}, "groups": [{"controls": [{"id": "1"}]}]},
            {"metadata": {"title": "t"}, "groups": [{"controls": [{"id": "1", "title": "a\0b"}]}]},
            {"metadata": {"title": "t"}, "groups": [{"title": "\ud800", "controls": [{"id": "1"}]}]},
            {"metadata": {"title": 5}, "groups": [{"controls": [{"id": "1"}]}]},
            {"metadata": {"title": "t" * 256}, "groups": [{"controls": [{"id": "1"}]}]},
            {"metadata": {"title": "t"}, "groups": ["text"]},
            {
                "metadata": {"title": "t"},
                "groups": [{"controls": [{"id": "1", "parts": [{"name": "statement", "prose": None}]}]}],
            },
        ],
        ids=[
            "catalog",
            "null character",
            "null character in a control",
            "half a character",
            "title type",
            "title length",
            "group type",
            "description type",
        ],
    )
    def test_a_file_that_is_not_a_catalog_is_a_400(self, call, catalog):
        response = call("POST", "controls/catalogs/import-oscal/", {"catalog": catalog})

        assert response.status_code == 400, response.content
        assert response.json()["detail"] == "This is not a valid OSCAL catalog."
        assert not ControlCatalog.objects.exists()


class TestControlEvidence:
    @pytest.mark.parametrize("field,limit", [("title", 255), ("url", 200), ("document_id", 20)])
    def test_a_value_is_held_to_the_length_of_its_column(self, call, team_with_business_plan, field, limit):
        catalog = ControlCatalog.objects.create(team=team_with_business_plan, name="catalog", version="1")
        control = Control.objects.create(catalog=catalog, control_id="1", title="control")
        path = f"controls/controls/{control.pk}/evidence/"
        body = {"evidence_type": "note", "title": "note"}

        too_long = call("POST", path, body | {field: "x" * (limit + 1)})
        assert too_long.status_code == 422, too_long.content
        assert too_long.json()["detail"][0]["loc"][-1] == field
        assert not ControlEvidence.objects.exists()

        longest = call("POST", path, body | {field: "x" * limit})
        assert longest.status_code == 201, longest.content
