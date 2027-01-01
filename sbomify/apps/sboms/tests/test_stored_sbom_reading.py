"""What a reader of a stored SBOM gets: the document, its exact bytes, or an error that names the kind of failure."""

# ruff: noqa: F811  (an imported fixture is used by its name)

import json

import pytest

from sbomify.apps.core.tests.s3_fixtures import s3_sboms_mock  # noqa: F401
from sbomify.apps.sboms.utils import (
    SBOMContentMissingError,
    SBOMDataError,
    get_sbom_data,
    get_sbom_data_bytes,
    temporary_sbom_files,
)

READERS = pytest.mark.parametrize("read", [get_sbom_data, get_sbom_data_bytes])


@pytest.mark.django_db
class TestReadStoredSbom:
    def test_the_document_comes_with_its_row(self, sample_sbom, s3_sboms_mock):
        document = {"spdxVersion": "SPDX-2.3", "name": "caf\u00e9"}
        s3_sboms_mock.uploaded_files[sample_sbom.sbom_filename] = json.dumps(document, ensure_ascii=False).encode()

        row, data = get_sbom_data(sample_sbom.id)

        assert row == sample_sbom
        assert data == document

    def test_the_bytes_are_the_stored_ones(self, sample_sbom, s3_sboms_mock):
        """Spaces, key order and the last line break stay: a digest of the bytes has to match the upload."""
        stored = '{ "name" :  "caf\u00e9",\n"a": 1 }\n'.encode()
        s3_sboms_mock.uploaded_files[sample_sbom.sbom_filename] = stored

        row, data = get_sbom_data_bytes(sample_sbom.id)

        assert row == sample_sbom
        assert data == stored

    @READERS
    def test_a_row_without_a_file_is_reported_as_missing_content(self, read, sample_sbom, s3_sboms_mock):
        sample_sbom.sbom_filename = ""
        sample_sbom.save(update_fields=["sbom_filename"])

        with pytest.raises(SBOMContentMissingError, match=sample_sbom.id):
            read(sample_sbom.id)

        assert s3_sboms_mock.get_calls == []

    @READERS
    @pytest.mark.parametrize("stored", [None, b""], ids=["lost", "empty"])
    def test_a_lost_or_empty_file_is_reported_as_missing_content(self, read, stored, sample_sbom, s3_sboms_mock):
        s3_sboms_mock.uploaded_files[sample_sbom.sbom_filename] = stored

        with pytest.raises(SBOMContentMissingError, match=sample_sbom.sbom_filename):
            read(sample_sbom.id)

    @pytest.mark.parametrize(
        ("read", "stored"),
        [
            pytest.param(get_sbom_data, b"<bom/>", id="parsed, not JSON"),
            pytest.param(get_sbom_data, b'{"name": "cut of', id="parsed, cut off"),
            pytest.param(get_sbom_data, b'{"name": "\xe9"}', id="parsed, not UTF-8"),
            pytest.param(get_sbom_data_bytes, b'{"name": "\xe9"}', id="bytes, not UTF-8"),
        ],
    )
    def test_an_unreadable_file_is_not_reported_as_missing(self, read, stored, sample_sbom, s3_sboms_mock):
        """The callers that retry treat missing content as final, so the two must stay apart."""
        s3_sboms_mock.uploaded_files[sample_sbom.sbom_filename] = stored

        with pytest.raises(SBOMDataError, match=sample_sbom.sbom_filename) as error:
            read(sample_sbom.id)

        assert not isinstance(error.value, SBOMContentMissingError)

    @READERS
    def test_an_unknown_id_is_not_reported_as_missing_content(self, read):
        with pytest.raises(SBOMDataError, match="NoSuchSbom00 not found") as error:
            read("NoSuchSbom00")

        assert not isinstance(error.value, SBOMContentMissingError)


class TestTemporaryFiles:
    def test_the_files_are_gone_afterwards_also_after_an_error(self, tmp_path):
        kept, listed = tmp_path / "kept.json", tmp_path / "listed.json"
        kept.write_text("{}")
        listed.write_text("{}")

        with pytest.raises(RuntimeError, match="build failed"), temporary_sbom_files() as files:
            files.append(listed)
            raise RuntimeError("build failed")

        assert not listed.exists()
        assert kept.exists()

    def test_a_file_that_cannot_be_removed_does_not_keep_the_others(self, tmp_path):
        """One entry is gone already and one cannot be unlinked. The last one is still removed."""
        folder, last = tmp_path / "folder", tmp_path / "last.json"
        folder.mkdir()
        last.write_text("{}")

        with temporary_sbom_files() as files:
            files.extend([tmp_path / "gone.json", folder, last])

        assert not last.exists()
