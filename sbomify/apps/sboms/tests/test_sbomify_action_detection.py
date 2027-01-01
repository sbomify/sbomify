"""Which stored SBOMs count as made by sbomify-action, for the formats and shapes the older tests leave out."""

# ruff: noqa: F811  (an imported fixture is used by its name)

import json

import pytest
from django.core.cache import cache

from sbomify.apps.core.tests.s3_fixtures import s3_sboms_mock  # noqa: F401
from sbomify.apps.sboms.utils import sbom_was_generated_by_sbomify_action


@pytest.fixture(autouse=True)
def _own_cache():
    cache.clear()
    yield
    cache.clear()


def _spdx3(created_using: object, *tools: dict) -> dict:
    return {
        "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
        "@graph": [
            {"type": "CreationInfo", "@id": "_:creation", "specVersion": "3.0.1", "createdUsing": created_using},
            *tools,
        ],
    }


ACTION = {"type": "Tool", "spdxId": "https://example.com/tool/action", "name": "sbomify-action-1.2.3"}
OTHER = {"type": "Tool", "spdxId": "https://example.com/tool/other", "name": "syft-1.20.0"}


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("format_", "document", "expected"),
    [
        pytest.param("spdx", _spdx3([ACTION["spdxId"]], ACTION), True, id="SPDX 3 made by the action"),
        pytest.param("spdx", _spdx3(ACTION["spdxId"], ACTION), True, id="SPDX 3 with a single reference"),
        pytest.param("spdx", _spdx3([OTHER["spdxId"], ACTION["spdxId"]], OTHER, ACTION), True, id="SPDX 3, two tools"),
        pytest.param("spdx", _spdx3([OTHER["spdxId"]], OTHER), False, id="SPDX 3 made by another tool"),
        pytest.param("spdx", _spdx3([OTHER["spdxId"]], OTHER, ACTION), False, id="SPDX 3, the action is not in use"),
        pytest.param(
            "spdx",
            _spdx3([{"type": "Tool", "name": 7}, ACTION["spdxId"]], ACTION),
            True,
            id="SPDX 3, the action after a tool whose name is a number",
        ),
        pytest.param("spdx", {"@graph": None, "spdxVersion": "SPDX-3.0"}, False, id="SPDX 3 without a graph"),
        pytest.param(
            "spdx",
            {"spdxVersion": "SPDX-2.3", "creationInfo": {"creators": ["Tool: sbomify-action"]}},
            True,
            id="SPDX 2, no version",
        ),
        pytest.param(
            "spdx",
            {"spdxVersion": "SPDX-2.3", "creationInfo": {"creators": ["Organization: sbomify-action-1.0"]}},
            False,
            id="SPDX 2, an organization of that name",
        ),
        pytest.param(
            "cyclonedx",
            {"metadata": {"tools": [{"name": 7}, {"name": "sbomify-action"}]}},
            True,
            id="CycloneDX, the action after a tool whose name is a number",
        ),
    ],
)
def test_the_tool_that_made_the_document_decides(format_, document, expected, sample_sbom, s3_sboms_mock):
    sample_sbom.format = format_
    s3_sboms_mock.uploaded_files[sample_sbom.sbom_filename] = json.dumps(document).encode()

    assert sbom_was_generated_by_sbomify_action(sample_sbom) is expected


@pytest.mark.django_db
def test_a_document_with_an_odd_tool_id_is_not_read_again_after_a_minute(sample_sbom, s3_sboms_mock, mocker):
    """The stored document never changes, so the answer for it stays, also when its graph is malformed."""
    clock = mocker.patch("time.time", return_value=1_000_000.0)
    sample_sbom.format = "spdx"
    document = _spdx3([OTHER["spdxId"]], {"type": "Tool", "spdxId": ["a", "b"], "name": "syft"})
    s3_sboms_mock.uploaded_files[sample_sbom.sbom_filename] = json.dumps(document).encode()

    assert sbom_was_generated_by_sbomify_action(sample_sbom) is False
    clock.return_value += 61
    assert sbom_was_generated_by_sbomify_action(sample_sbom) is False

    assert s3_sboms_mock.get_calls == [sample_sbom.sbom_filename]


@pytest.mark.django_db
def test_an_empty_file_is_read_again_after_a_minute(sample_sbom, s3_sboms_mock, mocker):
    """The answer for a file that could not be read must not stay for the day a real answer stays."""
    clock = mocker.patch("time.time", return_value=1_000_000.0)
    sample_sbom.format = "cyclonedx"
    s3_sboms_mock.uploaded_files[sample_sbom.sbom_filename] = b""
    assert sbom_was_generated_by_sbomify_action(sample_sbom) is False

    s3_sboms_mock.uploaded_files[sample_sbom.sbom_filename] = b'{"metadata": {"tools": [{"name": "sbomify-action"}]}}'
    clock.return_value += 61

    assert sbom_was_generated_by_sbomify_action(sample_sbom) is True
