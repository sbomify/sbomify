"""An upload is read to its own limit, and a document that fails validation gets a short answer.

``request.body`` is held to a ceiling sized for JSON calls, far below an SBOM.
The upload routes read their body with ``SBOM_MAX_UPLOAD_SIZE`` instead, refuse
a document that would parse into many times its size, and report a rejected one
by its error count and first few errors: pydantic's own rendering of every
error with its input turned a 60 KB document into 4.2 MB of response.
"""

from __future__ import annotations

import json
import pathlib

import pytest
from django.conf import settings
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client
from django.urls import reverse
from pydantic import BaseModel, TypeAdapter, ValidationError
from pytest_mock import MockerFixture

from sbomify.apps.access_tokens.models import AccessToken
from sbomify.apps.access_tokens.utils import create_personal_access_token
from sbomify.apps.core import parse_budget
from sbomify.apps.core.models import Component
from sbomify.apps.core.tests.fixtures import sample_user  # noqa: F401
from sbomify.apps.sboms import apis
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.sboms.sbom_format_schemas import spdx
from sbomify.apps.sboms.schemas import get_supported_cyclonedx_versions, validate_cyclonedx_sbom, validation_summary
from sbomify.apps.sboms.tests.fixtures import sample_access_token, sample_component  # noqa: F401
from sbomify.apps.sboms.tests.test_apis import get_api_headers
from sbomify.apps.vulnerability_scanning import vex_formats
from sbomify.apps.vulnerability_scanning.tests.test_triage import CDX_XML_VEX

# Over the ceiling request.body is held to, so only a route's own limit lets it in.
UPLOAD_LIMIT = settings.DATA_UPLOAD_MAX_MEMORY_SIZE + 512 * 1024

TEST_DATA = pathlib.Path(__file__).parent.resolve() / "test_data"

INVALID_ENTRIES = 20_000
BOUNDED = 4096


def _cyclonedx_of(size: int) -> bytes:
    """A valid CycloneDX document of exactly ``size`` bytes."""
    document = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "padded", "version": "1.0", "description": ""}},
    }
    padding = size - len(json.dumps(document).encode())
    document["metadata"]["component"]["description"] = "x" * padding
    body = json.dumps(document).encode()
    assert len(body) == size
    return body


def _post(route: str, component: Component, token: AccessToken, body: bytes, content_type: str = "application/json"):
    return Client().post(
        reverse(f"api-1:{route}", kwargs={"component_id": component.id}),
        data=body,
        content_type=content_type,
        **get_api_headers(token),
    )


@pytest.fixture
def storage(mocker: MockerFixture) -> None:
    mocker.patch("boto3.resource")
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_data_as_file")


@pytest.mark.django_db
@pytest.mark.parametrize("content_type", ["application/json", "application/x-www-form-urlencoded"])
def test_an_upload_of_exactly_the_configured_maximum_is_accepted(
    content_type: str,
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    storage: None,
    mocker: MockerFixture,
):
    """Under either label: ``curl --data-binary`` sends the form one unless told otherwise."""
    mocker.patch.object(apis, "SBOM_MAX_UPLOAD_SIZE", UPLOAD_LIMIT)
    SBOM.objects.all().delete()

    body = _cyclonedx_of(UPLOAD_LIMIT)
    response = _post("sbom_upload_cyclonedx", sample_component, sample_access_token, body, content_type)

    assert response.status_code == 201, response.content[:300]
    assert SBOM.objects.count() == 1


@pytest.mark.django_db
@pytest.mark.parametrize("route", ["sbom_upload_cyclonedx", "sbom_upload_spdx", "vex_artifact_upload"])
def test_an_upload_one_byte_over_the_maximum_is_told_the_limit(
    route: str,
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,
):
    mocker.patch.object(apis, "SBOM_MAX_UPLOAD_SIZE", UPLOAD_LIMIT)
    parse = mocker.spy(json, "loads")

    response = _post(route, sample_component, sample_access_token, _cyclonedx_of(UPLOAD_LIMIT + 1))

    assert response.status_code == 400
    assert response.json()["detail"] == f"Document exceeds the {UPLOAD_LIMIT // (1024 * 1024)}MB limit"
    assert all(len(call.args[0]) < 1024 for call in parse.call_args_list), "the oversize body was parsed"


def _invalid_cyclonedx() -> bytes:
    return json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "components": [0] * INVALID_ENTRIES}).encode()


def _invalid_spdx() -> bytes:
    document = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": "invalid",
        "documentNamespace": "https://example.com/invalid",
        "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: test"]},
        "packages": [0] * INVALID_ENTRIES,
    }
    return json.dumps(document).encode()


@pytest.mark.django_db
@pytest.mark.parametrize(
    "route, body",
    [("sbom_upload_cyclonedx", _invalid_cyclonedx()), ("sbom_upload_spdx", _invalid_spdx())],
    ids=["cyclonedx", "spdx"],
)
def test_an_invalid_upload_gets_a_small_bounded_error(
    route: str,
    body: bytes,
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
):
    response = _post(route, sample_component, sample_access_token, body)

    assert response.status_code == 400
    assert len(response.content) < BOUNDED, f"{len(body)} bytes in, {len(response.content)} bytes out"
    assert "validation errors" in response.json()["detail"]


@pytest.mark.django_db
@pytest.mark.parametrize("body", [_invalid_cyclonedx(), _invalid_spdx()], ids=["cyclonedx", "spdx"])
def test_an_invalid_file_upload_gets_a_small_bounded_error(
    body: bytes,
    sample_user,  # noqa: F811
    sample_component: Component,  # noqa: F811
):
    client = Client()
    client.force_login(sample_user)

    response = client.post(
        reverse("api-1:sbom_upload_file", kwargs={"component_id": sample_component.id}),
        data={"sbom_file": SimpleUploadedFile("invalid.json", body, content_type="application/json")},
    )

    assert response.status_code == 400
    assert len(response.content) < BOUNDED, f"{len(body)} bytes in, {len(response.content)} bytes out"
    assert "validation errors" in response.json()["detail"]


@pytest.mark.django_db
@pytest.mark.parametrize("route", ["sbom_upload_cyclonedx", "sbom_upload_spdx", "vex_artifact_upload"])
def test_a_document_of_tiny_values_is_refused_before_it_is_parsed(
    route: str,
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,
):
    """Inside the byte limit, but an object per three bytes: parsed, it is many times the limit."""
    mocker.patch.object(apis, "SBOM_MAX_UPLOAD_SIZE", 64 * 1024)
    parse = mocker.spy(json, "loads")
    body = b"[" + b"[]," * 20_000 + b"[]]"

    response = _post(route, sample_component, sample_access_token, body)

    assert response.status_code == 400
    assert response.json()["detail"] == "This document has too many small values to process."
    assert all(len(call.args[0]) < 1024 for call in parse.call_args_list), "the document was parsed"


def test_dense_scanner_output_of_exactly_the_size_limit_fits_the_parse_budget(mocker: MockerFixture):
    """Trivy's CycloneDX is the densest real output in the fixtures, and it must not read as tiny values."""
    document = json.loads((TEST_DATA / "sbomify_trivy.cdx.json").read_text(encoding="utf-8"))
    body = json.dumps(document, separators=(",", ":")).encode()
    mocker.patch.object(apis, "SBOM_MAX_UPLOAD_SIZE", len(body))

    assert apis.fits_parse_budget(body)


def _xml_of_tiny_elements(elements: int, encoding: str = "utf-8") -> bytes:
    text = '<bom xmlns="http://cyclonedx.org/schema/bom/1.6">' + '<a b="1"/>' * elements + "</bom>"
    return text.encode(encoding)


def _xml_of_one_element_with_many_attributes(attributes: int) -> bytes:
    named = " ".join(f'a{i}="1"' for i in range(attributes))
    return f'<bom xmlns="http://cyclonedx.org/schema/bom/1.6"><a {named}/></bom>'.encode()


def test_xml_of_one_element_with_many_attributes_does_not_fit_the_parse_budget(mocker: MockerFixture):
    """Three tags and thousands of attributes: counting tags alone charges it almost nothing."""
    mocker.patch.object(apis, "SBOM_MAX_UPLOAD_SIZE", 64 * 1024)
    body = _xml_of_one_element_with_many_attributes(5_000)
    assert len(body) <= 64 * 1024 and body.count(b"<") == 3

    assert not apis.fits_parse_budget(body)


def test_an_xml_document_with_a_dtd_is_not_parsed():
    """A DTD can give every element default attributes, hundreds of bytes for a four-byte tag."""
    defaults = " ".join(f'd{i} CDATA "1"' for i in range(50))
    body = (
        f'<!DOCTYPE bom [<!ATTLIST a {defaults}>]><bom xmlns="http://cyclonedx.org/schema/bom/1.6">'
        + "<a/>" * 100
        + "</bom>"
    ).encode()

    assert vex_formats.parse_vex_bytes(body) is None
    assert vex_formats.parse_vex_bytes(body.split(b"]>", 1)[1]) is not None


def test_an_xml_document_with_a_long_namespace_uri_is_not_parsed():
    """The parser copies a namespace URI into every distinct tag and attribute name under it."""

    def document(uri_length: int) -> bytes:
        uri = "http://example.com/" + "n" * (uri_length - len("http://example.com/"))
        names = "".join(f'<p:t{i} p:a{i}="1"/>' for i in range(50))
        return f'<bom xmlns="http://cyclonedx.org/schema/bom/1.6" xmlns:p="{uri}">{names}</bom>'.encode()

    assert vex_formats.parse_vex_bytes(document(129)) is None
    assert vex_formats.parse_vex_bytes(document(128)) is not None


def test_a_long_namespace_uri_is_refused_before_the_namespace_aware_parse(mocker: MockerFixture):
    """That parser expands the names of a whole start tag before any handler of its can object."""
    uri = "http://example.com/" + "n" * 1000
    attributes = " ".join(f'p:a{i}="1"' for i in range(100))
    body = f'<bom xmlns="http://cyclonedx.org/schema/bom/1.6" xmlns:p="{uri}" {attributes}/>'.encode()
    namespace_aware_parse = mocker.spy(vex_formats.SafeElementTree, "fromstring")

    assert vex_formats.parse_vex_bytes(body) is None
    namespace_aware_parse.assert_not_called()


def test_a_namespace_uri_outside_ascii_is_not_parsed():
    """A wide character in the URI would make every name under it that wide."""
    body = '<bom xmlns="http://cyclonedx.org/schema/bom/1.6" xmlns:p="http://example.com/\u4e00"><p:a/></bom>'

    assert vex_formats.parse_vex_bytes(body.encode()) is None


def test_a_real_xml_vex_fits_the_parse_budget(mocker: MockerFixture):
    mocker.patch.object(apis, "SBOM_MAX_UPLOAD_SIZE", 1024 * 1024)

    assert apis.fits_parse_budget(CDX_XML_VEX)


@pytest.mark.parametrize("encoding", ["utf-8", "utf-16"])
def test_xml_of_tiny_elements_does_not_fit_the_parse_budget(encoding: str, mocker: MockerFixture):
    """The JSON estimate counts braces and commas, and XML has neither. Parsed, a tag takes hundreds of bytes."""
    mocker.patch.object(apis, "SBOM_MAX_UPLOAD_SIZE", 64 * 1024)
    body = _xml_of_tiny_elements(2_500, encoding)
    assert len(body) <= 64 * 1024

    assert not apis.fits_parse_budget(body)


@pytest.mark.django_db
def test_an_xml_vex_of_tiny_elements_is_refused_before_it_is_parsed(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,
):
    mocker.patch.object(apis, "SBOM_MAX_UPLOAD_SIZE", 64 * 1024)
    parse = mocker.spy(vex_formats, "parse_vex_bytes")

    body = _xml_of_tiny_elements(2_500)
    response = _post("vex_artifact_upload", sample_component, sample_access_token, body, "application/xml")

    assert response.status_code == 400
    assert response.json()["detail"] == (
        "This XML document has 5,002 tags and attributes. "
        "About 1,445 is the most one of its size can have. Send it as JSON instead."
    )
    parse.assert_not_called()


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("head", "told"),
    [
        ("<!DOCTYPE bom>", "Invalid VEX: XML with a DOCTYPE declaration, which is not accepted"),
        ("", "Invalid VEX: XML that declares more than 16 namespaces, which is not accepted"),
        ('<?xml version="1.0" encoding="Shift_JIS"?>', "Invalid VEX: XML in an encoding that is not supported"),
        ('<?xml version="1.0" encoding="x-no-such"?>', "Invalid VEX: XML in an encoding that is not supported"),
    ],
)
def test_an_xml_vex_refused_for_what_it_declares_is_told_what_that_was(
    sample_access_token: AccessToken,  # noqa: F811
    sample_component: Component,  # noqa: F811
    head: str,
    told: str,
):
    """It is well formed and may otherwise be a good VEX, so "not XML" sends its owner looking in the wrong place."""
    prefixes = "" if head else " ".join(f'xmlns:p{i}="urn:example:{i}"' for i in range(20))
    body = f'{head}<bom xmlns="http://cyclonedx.org/schema/bom/1.6" {prefixes}><vulnerabilities/></bom>'.encode()

    response = _post("vex_artifact_upload", sample_component, sample_access_token, body, "application/xml")

    assert response.status_code == 400
    assert response.json()["detail"] == told


def test_a_document_that_is_not_xml_at_all_keeps_the_plain_refusal():
    assert vex_formats.unreadable_reason(b"hello") == "not a JSON or CycloneDX XML document"
    assert vex_formats.unreadable_reason(b"<bom><unclosed></bom>") == "XML that is not well formed"


def test_a_closing_tag_is_not_charged_as_a_node():
    """It makes none. Counted, real XML that closes its elements was refused at half the size it need be."""
    assert parse_budget.xml_nodes(b'<a b="1"><c></c></a>') == 3


def _pretty_xml_vex(size: int) -> bytes:
    """A pretty-printed CycloneDX XML VEX of about ``size`` bytes, written the way a serializer writes one."""
    statement = """    <vulnerability bom-ref="vuln-{i}">
      <id>CVE-2026-{i}</id>
      <source>
        <name>NVD</name>
        <url>https://nvd.nist.gov/vuln/detail/CVE-2026-{i}</url>
      </source>
      <analysis>
        <state>not_affected</state>
        <justification>code_not_reachable</justification>
        <detail>The affected function is never called from this component.</detail>
      </analysis>
      <affects>
        <target>
          <ref>pkg:npm/example@{i}</ref>
        </target>
      </affects>
    </vulnerability>
"""
    head = '<?xml version="1.0" encoding="UTF-8"?>\n<bom xmlns="http://cyclonedx.org/schema/bom/1.6">\n'
    count = size // len(statement.format(i=100000))
    statements = "".join(statement.format(i=100000 + i) for i in range(count))
    return f"{head}  <vulnerabilities>\n{statements}  </vulnerabilities>\n</bom>\n".encode()


def test_a_pretty_printed_xml_vex_of_two_thirds_of_the_size_limit_fits(mocker: MockerFixture):
    """XML is charged by the node, so its room is a share of the byte limit. This pins that share."""
    limit = 1024 * 1024
    mocker.patch.object(apis, "SBOM_MAX_UPLOAD_SIZE", limit)

    two_thirds, whole = _pretty_xml_vex(2 * limit // 3), _pretty_xml_vex(limit)

    assert vex_formats.parse_vex_bytes(two_thirds) is not None
    assert apis.fits_parse_budget(two_thirds)
    assert not apis.fits_parse_budget(whole)
    assert "Send it as JSON instead." in apis.over_budget_detail(whole)


def test_an_xml_document_with_more_names_than_a_schema_has_is_not_parsed():
    """Every distinct name is a string of its own once parsed; the budget charges a node as a repeat."""

    def document(names: int) -> bytes:
        elements = "".join(f"<t{i}/>" for i in range(names - 1))
        return f'<bom xmlns="http://cyclonedx.org/schema/bom/1.6">{elements}</bom>'.encode()

    assert vex_formats.parse_vex_bytes(document(1000)) is not None
    assert vex_formats.parse_vex_bytes(document(1001)) is None


def test_an_xml_document_that_keeps_redeclaring_a_prefix_is_not_parsed():
    """One name under a new namespace each time is a new name each time, with the same spelling."""

    def document(declarations: int) -> bytes:
        elements = "".join(f'<p:a xmlns:p="http://example.com/{i}"/>' for i in range(declarations - 1))
        return f'<bom xmlns="http://cyclonedx.org/schema/bom/1.6">{elements}</bom>'.encode()

    assert vex_formats.parse_vex_bytes(document(16)) is not None
    assert vex_formats.parse_vex_bytes(document(17)) is None


@pytest.mark.django_db
@pytest.mark.parametrize("route", ["sbom_upload_cyclonedx", "sbom_upload_spdx", "vex_artifact_upload"])
def test_a_caller_who_may_not_upload_here_is_refused_before_the_body_is_read(
    route: str,
    guest_user,
    sample_component: Component,  # noqa: F811
    mocker: MockerFixture,
):
    """A valid token is not enough to have an artifact-sized body read into memory."""
    stranger = AccessToken(user=guest_user, encoded_token=create_personal_access_token(guest_user))
    stranger.save()
    read = mocker.spy(apis, "read_body")

    response = _post(route, sample_component, stranger, _invalid_cyclonedx())

    assert response.status_code == 403
    read.assert_not_called()


class _Row(BaseModel):
    values: list[int]


def _error_for(count: int) -> ValidationError:
    with pytest.raises(ValidationError) as caught:
        _Row(values=["x"] * count)
    return caught.value


def test_the_summary_names_the_count_and_the_first_few_errors():
    summary = validation_summary(_error_for(12))

    assert summary.startswith("12 validation errors: values.0: Input should be a valid integer")
    assert summary.endswith("; and 7 more")
    assert "input_value" not in summary


def test_past_a_thousand_errors_only_the_count_is_reported():
    """``errors()`` builds a dict per error, so listing a few of very many still costs all of them."""
    assert validation_summary(_error_for(1001)) == "1001 validation errors"


def test_a_message_that_quotes_the_document_is_clamped():
    assert len(validation_summary(ValueError("Unsupported version: " + "9" * 100_000))) == 2000


class TestAWrongLicenseIdIsCheapToRefuse:
    """pydantic names every member of an enum in its error, and the SPDX license list has over 700."""

    @pytest.mark.parametrize("spec_version", get_supported_cyclonedx_versions())
    def test_the_error_does_not_carry_the_license_list(self, spec_version: str) -> None:
        component = {"type": "library", "name": "a", "version": "1", "licenses": [{"license": {"id": 1}}] * 50}
        document = {"bomFormat": "CycloneDX", "specVersion": spec_version, "version": 1, "components": [component]}

        try:
            validate_cyclonedx_sbom(document)
        except ValidationError as error:
            assert max(len(str(entry)) for entry in error.errors(include_url=False)) < 500

    def test_one_wrong_id_is_named_in_a_line(self) -> None:
        with pytest.raises(ValidationError) as refused:
            TypeAdapter(spdx.Schema).validate_python("not-a-license")

        (entry,) = refused.value.errors(include_url=False)
        assert entry == {
            "type": "spdx_license_id",
            "loc": (),
            "msg": "Input should be a known SPDX license id",
            "input": "not-a-license",
        }

    def test_a_known_id_and_the_published_schema_are_untouched(self) -> None:
        adapter = TypeAdapter(spdx.Schema)

        assert adapter.validate_python("MIT") is spdx.Schema.MIT
        assert adapter.json_schema() == {
            "enum": [member.value for member in spdx.Schema],
            "title": "Schema",
            "type": "string",
        }
