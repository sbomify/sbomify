"""What a release or product download gives: which output formats, which file, and what a failing store changes."""

# ruff: noqa: F811  (an imported fixture is used by its name)

import json
from types import SimpleNamespace

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
from django.db import OperationalError

from sbomify.apps.core.models import Component, Product, Release, ReleaseArtifact
from sbomify.apps.core.tests.s3_fixtures import s3_sboms_mock  # noqa: F401
from sbomify.apps.core.tests.shared_fixtures import team_with_business_plan  # noqa: F401
from sbomify.apps.documents.models import Document
from sbomify.apps.sboms.models import SBOM, ProductIdentifier, ProductLink
from sbomify.apps.sboms.utils import (
    compute_release_aggregate_fingerprint,
    create_product_external_references,
    get_product_sbom_package,
    get_release_sbom_package,
    select_sbom_by_format,
    validate_api_endpoint,
)


def _store_error(code: str) -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": "no"}}, "GetObject")


def _aggregates(s3) -> list[str]:
    return [key for key in s3.uploaded_files if key.startswith("aggregates/")]


@pytest.fixture
def product(team_with_business_plan):
    return Product.objects.create(name="Gateway", team=team_with_business_plan, is_public=True)


@pytest.fixture
def add_member(product, s3_sboms_mock):
    """Put a public component with one stored CycloneDX SBOM into a release."""

    def add(release: Release, name: str, **subject: object) -> SBOM:
        component = Component.objects.create(name=name, team=product.team, visibility=Component.Visibility.PUBLIC)
        document = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {"component": {"name": name, **subject}},
        }
        s3_sboms_mock.uploaded_files[f"{name}.json"] = json.dumps(document).encode()
        sbom = SBOM.objects.create(
            name=name, component=component, format="cyclonedx", version="1", sbom_filename=f"{name}.json"
        )
        ReleaseArtifact.objects.create(release=release, sbom=sbom)
        return sbom

    return add


@pytest.fixture
def release(product, add_member):
    release = Release.objects.create(product=product, name="v1")
    add_member(release, "engine", type="library", version="2.0")
    return release


@pytest.mark.django_db
class TestOutputFormat:
    @pytest.mark.parametrize(
        ("output_format", "version", "message"),
        [
            ("swid", None, "Unsupported format: swid"),
            ("", None, "Unsupported format"),
            ("cyclonedx", "1.2", "Unsupported version 1.2 for cyclonedx"),
            ("spdx", "1.6", "Unsupported version 1.6 for spdx"),
        ],
    )
    def test_an_unknown_format_or_version_is_refused_and_writes_nothing(
        self, output_format, version, message, release, s3_sboms_mock, tmp_path
    ):
        with pytest.raises(ValueError, match=message):
            get_release_sbom_package(release, tmp_path, output_format=output_format, version=version)

        assert list(tmp_path.iterdir()) == []
        assert s3_sboms_mock.get_calls == []

    @pytest.mark.parametrize(
        ("output_format", "version", "file_name", "field", "value"),
        [
            ("CycloneDX", None, "Gateway.cdx.json", "specVersion", "1.6"),
            ("cyclonedx", "1.7", "Gateway.cdx.json", "specVersion", "1.7"),
            ("SPDX", None, "Gateway.spdx.json", "spdxVersion", "SPDX-2.3"),
        ],
    )
    def test_a_product_download_is_named_after_the_product(
        self, output_format, version, file_name, field, value, product, add_member, tmp_path
    ):
        add_member(Release.get_or_create_latest_release(product), "engine", type="library", version="2.0")

        path = get_product_sbom_package(product, tmp_path, output_format=output_format, version=version)

        assert path == tmp_path / file_name
        assert list(tmp_path.glob("*.json")) == [path]
        body = path.read_text()
        assert json.loads(body)[field] == value
        assert "engine" in body


@pytest.mark.django_db
class TestMembers:
    @pytest.mark.parametrize("version", ["2.0", 2, 2.5, {"major": 2}], ids=["text", "integer", "number", "object"])
    def test_a_member_stays_in_the_list_whatever_its_version_is(self, version, product, add_member, tmp_path):
        release = Release.objects.create(product=product, name="v1")
        add_member(release, "engine", type="firmware", version=version)

        built = json.loads(get_release_sbom_package(release, tmp_path).read_text())

        (component,) = built["components"]
        assert (component["name"], component["type"]) == ("v1/engine", "firmware")
        assert isinstance(component["version"], str)
        assert "2" in component["version"]

    def test_a_member_without_a_version_or_known_type_is_a_library(self, product, add_member, tmp_path):
        release = Release.objects.create(product=product, name="v1")
        add_member(release, "engine", type="spaceship")

        built = json.loads(get_release_sbom_package(release, tmp_path).read_text())

        (component,) = built["components"]
        assert component["type"] == "library"
        assert "version" not in component

    def test_a_member_keeps_a_plain_link_when_its_link_cannot_be_made(self, release, mocker, tmp_path):
        """The plain address asks for the same access, so falling back to it opens nothing."""
        mocker.patch("sbomify.apps.sboms.utils.get_download_url_for_sbom", side_effect=RuntimeError("no signer"))
        sbom = release.artifacts.get().sbom

        built = json.loads(get_release_sbom_package(release, tmp_path).read_text())

        (reference,) = built["components"][0]["externalReferences"]
        assert reference["url"].endswith(f"/api/v1/sboms/{sbom.id}/download")


@pytest.mark.django_db
class TestStoreFailures:
    """The stored aggregate saves work. Losing it must not cost the reader the download."""

    @pytest.mark.parametrize(
        "error",
        [_store_error("AccessDenied"), EndpointConnectionError(endpoint_url="http://storage.test")],
        ids=["refused", "no connection"],
    )
    def test_an_unreadable_stored_aggregate_is_built_again(self, error, release, s3_sboms_mock, mocker, tmp_path):
        mocker.patch.object(s3_sboms_mock, "get_cached_aggregate", side_effect=error)

        built = json.loads(get_release_sbom_package(release, tmp_path).read_text())

        assert [component["name"] for component in built["components"]] == ["v1/engine"]
        assert "engine.json" in s3_sboms_mock.get_calls

    def test_a_missing_bucket_is_an_error_and_not_an_empty_download(self, release, s3_sboms_mock, mocker, tmp_path):
        mocker.patch.object(s3_sboms_mock, "get_cached_aggregate", side_effect=_store_error("NoSuchBucket"))

        with pytest.raises(ClientError, match="NoSuchBucket"):
            get_release_sbom_package(release, tmp_path)

        assert list(tmp_path.iterdir()) == []

    def test_a_download_is_served_when_it_cannot_be_stored(self, release, s3_sboms_mock, mocker, tmp_path):
        s3_sboms_mock.uploaded_files["aggregates/other"] = b"{}"
        mocker.patch.object(s3_sboms_mock, "put_cached_aggregate", side_effect=_store_error("AccessDenied"))
        delete = mocker.spy(s3_sboms_mock, "delete_cached_aggregate")

        built = json.loads(get_release_sbom_package(release, tmp_path).read_text())

        assert [component["name"] for component in built["components"]] == ["v1/engine"]
        assert _aggregates(s3_sboms_mock) == ["aggregates/other"]
        assert delete.call_count == 0


@pytest.mark.django_db
class TestFingerprint:
    """The key of the stored aggregate follows everything the aggregate shows, and nothing else."""

    def test_an_identifier_or_a_link_of_the_product_changes_the_key(self, product, release):
        keys = [compute_release_aggregate_fingerprint(release)]
        identifier = ProductIdentifier.objects.create(product=product, identifier_type="gtin_13", value="4006381333931")
        keys.append(compute_release_aggregate_fingerprint(release))
        link = ProductLink.objects.create(
            product=product, link_type="support", title="Help", url="https://example.com/help"
        )
        keys.append(compute_release_aggregate_fingerprint(release))
        link.url = "https://example.com/support"
        link.save()
        keys.append(compute_release_aggregate_fingerprint(release))

        assert len(set(keys)) == 4

        link.delete()
        identifier.delete()
        assert compute_release_aggregate_fingerprint(release) == keys[0]

    def test_text_that_moves_from_one_field_to_the_next_changes_the_key(self, product, release):
        link = ProductLink.objects.create(
            product=product, link_type="support", title="ab", url="https://x.test", description="c"
        )
        before = compute_release_aggregate_fingerprint(release)
        link.title, link.url = "abhttps:", "//x.test"
        link.save()

        assert compute_release_aggregate_fingerprint(release) != before


@pytest.mark.django_db
def test_product_links_and_documents_keep_their_kind_in_cyclonedx(product):
    for kind in ("repository", "security", "release_notes", "download"):
        ProductLink.objects.create(product=product, link_type=kind, title=kind, url=f"https://example.com/{kind}")
    component = Component.objects.create(
        name="papers", team=product.team, visibility=Component.Visibility.PUBLIC, component_type="document"
    )
    component.products.add(product)
    document = Document.objects.create(
        name="Pentest", component=component, document_type="pentest-report", description="Yearly test"
    )

    references = create_product_external_references(product)

    found = {reference.url.rsplit("/", 1)[-1]: reference.type.value for reference in references[:-1]}
    assert found == {
        "repository": "vcs",
        "security": "security-contact",
        "release_notes": "release-notes",
        "download": "distribution",
    }
    assert references[-1].type.value == "pentest-report"
    assert references[-1].comment == "Yearly test"
    assert str(document.uuid) in references[-1].url


@pytest.mark.django_db
class TestDownloadAddress:
    def test_only_an_sbom_with_a_file_has_an_address(self, release):
        sbom = release.artifacts.get().sbom
        assert validate_api_endpoint(sbom.id) is True

        Component.objects.filter(id=sbom.component_id).update(visibility=Component.Visibility.PRIVATE)
        assert validate_api_endpoint(sbom.id) is True

        SBOM.objects.filter(id=sbom.id).update(sbom_filename="")
        assert validate_api_endpoint(sbom.id) is False
        assert validate_api_endpoint("NoSuchSbom00") is False

    def test_a_database_that_does_not_answer_does_not_take_the_address_away(self, release, mocker):
        mocker.patch.object(SBOM.objects, "select_related", side_effect=OperationalError("connection refused"))

        assert validate_api_endpoint(release.artifacts.get().sbom_id) is True


class TestChoiceBetweenSboms:
    @staticmethod
    def _row(row_id: str, format_: str, created_at: int | None = None) -> SimpleNamespace:
        return SimpleNamespace(id=row_id, format=format_, created_at=created_at)

    def test_rows_without_a_date_lose_to_a_dated_one(self):
        rows = [self._row("z", "spdx"), self._row("a", "spdx", 1), self._row("b", "spdx", 2), self._row("c", "spdx")]

        assert select_sbom_by_format(rows, "SPDX").id == "b"
        assert select_sbom_by_format(rows, "cyclonedx").id == "b"

    @pytest.mark.parametrize("preferred", ["spdx", "cyclonedx"])
    def test_the_choice_is_stable_when_no_row_has_a_date(self, preferred):
        rows = [self._row("a", "SPDX"), self._row("c", "SPDX"), self._row("b", "SPDX")]

        assert select_sbom_by_format(rows, preferred).id == "c"
        assert select_sbom_by_format(rows[::-1], preferred).id == "c"
