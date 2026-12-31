"""Tests for the CRA export service — ZIP packaging."""

from __future__ import annotations

import hashlib
import io
import tracemalloc
import zipfile
from datetime import date, timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from freezegun import freeze_time

from sbomify.apps.compliance.models import CRAExportPackage
from sbomify.apps.compliance.services._manufacturer_policy import (
    is_placeholder_manufacturer as _is_placeholder_manufacturer,
)
from sbomify.apps.compliance.services.document_generation_service import regenerate_all
from sbomify.apps.compliance.services.export_service import (
    _article_14_reporting_readme,
    _download_sbom,
    _get_generated_doc_content,
    _integrity_readme,
    build_export_package,
    get_download_url,
)
from sbomify.apps.compliance.services.wizard_service import get_or_create_assessment
from sbomify.apps.core.models import Component, Product
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.teams.models import ContactEntity, ContactProfile, ContactProfileContact


@pytest.fixture
def product(sample_team_with_owner_member):
    team = sample_team_with_owner_member.team
    return Product.objects.create(name="Export Test Product", team=team)


@pytest.fixture
def assessment(sample_team_with_owner_member, sample_user, product):
    team = sample_team_with_owner_member.team

    profile = ContactProfile.objects.create(name="Default", team=team, is_default=True)
    entity = ContactEntity.objects.create(
        profile=profile,
        name="Acme Corp",
        email="info@acme.test",
        address="123 Test St",
        is_manufacturer=True,
    )
    ContactProfileContact.objects.create(
        entity=entity,
        name="Security Lead",
        email="security@acme.test",
        is_security_contact=True,
    )

    result = get_or_create_assessment(product.id, sample_user, team)
    assert result.ok
    return result.value


@pytest.fixture
def assessment_with_docs(assessment):
    """Assessment with all documents generated.

    Function-scoped because ``assessment`` itself is function-scoped
    (the CRA wizard creates a fresh OSCALAssessmentResult + 21
    findings per test). Upgrading to class/module scope would require
    re-working the wizard fixture to cache the OSCAL rows — tracked as
    a follow-up. Today's overhead is ~9 mocked S3 writes per test
    that uses this fixture; with ``StorageClient`` patched at the import
    site, each ``generate_document`` short-circuits at the upload and
    the total cost is bounded to ORM work."""
    with patch("sbomify.apps.core.object_store.StorageClient"):
        regenerate_all(assessment)
    return assessment


@pytest.fixture
def capturing_s3():
    """Zero-boilerplate S3 stub that captures bytes uploaded by
    ``build_export_package``.

    Replaces the 4× inlined ``class _Capture`` dance that preceded
    it — yields ``(captured, s3_cls_mock)`` where ``captured["bytes"]``
    holds the last ZIP uploaded and ``s3_cls_mock`` is the patched
    ``StorageClient`` class (so tests that also need to mock doc fetches
    can patch on top). Request-scoped to the test, so every use gets
    a fresh captured dict.
    """
    captured: dict[str, bytes] = {}

    class _Capture:
        def upload_file(self, bucket, path, key):
            captured["bytes"] = Path(path).read_bytes()

        def get_file_data(self, bucket, key):
            return b""

        def download_file(self, bucket, key, path):
            Path(path).write_bytes(b"")

    with patch("sbomify.apps.compliance.services.export_service.StorageClient") as mock_s3_cls:
        mock_s3_cls.return_value = _Capture()
        yield captured, mock_s3_cls


def _bundle_files(zip_bytes: bytes, folder: str) -> dict[str, bytes]:
    """The files of ``folder`` in a captured bundle, by name."""
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        return {name.split(folder)[1]: zf.read(name) for name in zf.namelist() if folder in name}


@pytest.mark.django_db
class TestBuildExportPackage:
    @patch("sbomify.apps.compliance.services.export_service.StorageClient")
    @patch("sbomify.apps.compliance.services.export_service._get_generated_doc_content")
    def test_creates_package_record(self, mock_get_content, mock_s3_cls, assessment_with_docs, sample_user):
        mock_get_content.return_value = b"mock document content"

        result = build_export_package(assessment_with_docs, sample_user)

        assert result.ok
        package = result.value
        assert isinstance(package, CRAExportPackage)
        assert package.content_hash
        assert package.manifest is not None
        assert package.manifest["cra_regulation"] == "EU 2024/2847"
        assert package.manifest["product"]["name"] == "Export Test Product"
        assert package.manifest["manufacturer"]["name"] == "Acme Corp"

    @patch("sbomify.apps.compliance.services.export_service.StorageClient")
    @patch("sbomify.apps.compliance.services.export_service._get_generated_doc_content")
    def test_manifest_contains_file_entries(self, mock_get_content, mock_s3_cls, assessment_with_docs, sample_user):
        mock_get_content.return_value = b"mock document content"

        result = build_export_package(assessment_with_docs, sample_user)

        assert result.ok
        files = result.value.manifest["files"]
        paths = [f["path"] for f in files]

        # OSCAL files always present
        assert any("oscal/catalog.json" in p for p in paths)
        assert any("oscal/assessment-results.json" in p for p in paths)
        # Manifest is NOT included in its own files list to avoid
        # inconsistency between the DB manifest and the in-ZIP manifest.
        assert not any("metadata/manifest.json" in p for p in paths)

    @patch("sbomify.apps.compliance.services.export_service.StorageClient")
    @patch("sbomify.apps.compliance.services.export_service._get_generated_doc_content")
    def test_manifest_files_have_sha256(self, mock_get_content, mock_s3_cls, assessment_with_docs, sample_user):
        mock_get_content.return_value = b"mock document content"

        result = build_export_package(assessment_with_docs, sample_user)

        # Assert every entry carries a *valid* 64-char lowercase hex
        # digest, not just a 64-char string. A previous weaker form
        # (``len(...) == 64``) would have passed for "a" * 64.
        import re as _re

        _hex64 = _re.compile(r"^[0-9a-f]{64}$")
        for file_entry in result.value.manifest["files"]:
            assert "sha256" in file_entry
            assert _hex64.match(file_entry["sha256"]), (
                f"sha256 field is not 64-char lowercase hex: {file_entry['sha256']!r}"
            )

    @patch("sbomify.apps.compliance.services.export_service.StorageClient")
    @patch("sbomify.apps.compliance.services.export_service._get_generated_doc_content")
    def test_oscal_catalog_in_package(self, mock_get_content, mock_s3_cls, assessment_with_docs, sample_user):
        """OSCAL catalog JSON should be included in the package."""
        mock_get_content.return_value = b"mock content"

        result = build_export_package(assessment_with_docs, sample_user)
        assert result.ok

        # Verify catalog is referenced in manifest
        files = result.value.manifest["files"]
        catalog_entries = [f for f in files if "catalog.json" in f["path"]]
        assert len(catalog_entries) == 1

    @patch("sbomify.apps.compliance.services.export_service.StorageClient")
    @patch("sbomify.apps.compliance.services.export_service._get_generated_doc_content")
    def test_product_category_in_manifest(self, mock_get_content, mock_s3_cls, assessment_with_docs, sample_user):
        mock_get_content.return_value = b"mock content"

        result = build_export_package(assessment_with_docs, sample_user)
        assert result.value.manifest["product_category"] == "default"
        assert result.value.manifest["conformity_procedure"] == "module_a"

    @patch("sbomify.apps.compliance.services.export_service.StorageClient")
    @patch("sbomify.apps.compliance.services.export_service._get_generated_doc_content")
    def test_bundle_contains_harmonised_standards_reference(
        self, mock_get_content, mock_s3_cls, assessment_with_docs, sample_user
    ):
        """The bundle must embed the harmonised-standards mapping so
        downstream auditors don't need to chase it in the sbomify repo."""
        mock_get_content.return_value = b"mock content"

        result = build_export_package(assessment_with_docs, sample_user)
        paths = [f["path"] for f in result.value.manifest["files"]]
        assert any("metadata/harmonised-standards.json" in p for p in paths)

    @patch("sbomify.apps.compliance.services.export_service.StorageClient")
    @patch("sbomify.apps.compliance.services.export_service._get_generated_doc_content")
    def test_bundle_contains_article_14_reporting_readme(
        self, mock_get_content, mock_s3_cls, assessment_with_docs, sample_user
    ):
        """README documents the 2026-09-11 deadline + SRP submission
        channel so operators don't misread Article 14 obligations."""
        mock_get_content.return_value = b"mock content"

        result = build_export_package(assessment_with_docs, sample_user)
        paths = [f["path"] for f in result.value.manifest["files"]]
        assert any("article-14/README_REPORTING.md" in p for p in paths)

    @patch("sbomify.apps.compliance.services.export_service.StorageClient")
    @patch("sbomify.apps.compliance.services.export_service._get_generated_doc_content")
    def test_manifest_declares_integrity_metadata(
        self, mock_get_content, mock_s3_cls, assessment_with_docs, sample_user
    ):
        """Manifest self-describes its integrity regime: hash algorithm
        plus the paths of manifest.sha256 and INTEGRITY.md."""
        mock_get_content.return_value = b"mock content"

        result = build_export_package(assessment_with_docs, sample_user)
        integrity = result.value.manifest.get("integrity")
        assert integrity is not None
        assert integrity["hash_algorithm"] == "sha256"
        assert integrity["manifest_hash_file"] == "metadata/manifest.sha256"
        assert integrity["verification_doc"] == "metadata/INTEGRITY.md"

    @patch("sbomify.apps.compliance.services.export_service._get_generated_doc_content")
    def test_bundle_contains_manifest_self_hash_and_integrity_doc(
        self, mock_get_content, assessment_with_docs, sample_user, capturing_s3
    ):
        """ZIP must physically carry ``manifest.sha256`` and
        ``INTEGRITY.md`` — verified by extracting the uploaded bytes."""
        import hashlib
        import io
        import zipfile

        captured, _ = capturing_s3
        mock_get_content.return_value = b"mock content"

        result = build_export_package(assessment_with_docs, sample_user)
        assert result.ok
        assert "bytes" in captured, "S3 upload was not invoked"

        with zipfile.ZipFile(io.BytesIO(captured["bytes"])) as zf:
            names = zf.namelist()
            assert any(n.endswith("metadata/manifest.sha256") for n in names)
            assert any(n.endswith("metadata/INTEGRITY.md") for n in names)
            manifest_name = next(n for n in names if n.endswith("metadata/manifest.json"))
            sha_name = next(n for n in names if n.endswith("metadata/manifest.sha256"))

            expected = hashlib.sha256(zf.read(manifest_name)).hexdigest()
            assert expected in zf.read(sha_name).decode("utf-8")

    @patch("sbomify.apps.compliance.services.export_service.StorageClient")
    @patch("sbomify.apps.compliance.services.export_service._get_generated_doc_content")
    def test_bundle_survives_missing_harmonised_standards_file(
        self, mock_get_content, mock_s3_cls, assessment_with_docs, sample_user
    ):
        """If the bundled reference JSON somehow vanishes at runtime
        (broken install, packaging bug) the export must still produce
        a valid bundle — the reader returns None, we log, and the
        embedded reference copy is simply omitted from the ZIP."""
        mock_get_content.return_value = b"mock content"

        # Patch the shared reader used by export_service to simulate
        # a missing / unreadable shipped JSON. The path itself moved
        # into ``services._reference_data`` in the centralisation pass,
        # so this is the correct seam for the "missing file" scenario.
        with patch(
            "sbomify.apps.compliance.services.export_service.read_harmonised_standards_bytes",
            return_value=None,
        ):
            result = build_export_package(assessment_with_docs, sample_user)

        assert result.ok
        paths = [f["path"] for f in result.value.manifest["files"]]
        assert not any("harmonised-standards.json" in p for p in paths)
        # Article 14 + integrity files still present — demonstrating
        # graceful degradation rather than all-or-nothing export.
        assert any("README_REPORTING.md" in p for p in paths)

    @patch("sbomify.apps.compliance.services.export_service.StorageClient")
    @patch("sbomify.apps.compliance.services.export_service._get_generated_doc_content")
    def test_manifest_format_version_bump(self, mock_get_content, mock_s3_cls, assessment_with_docs, sample_user):
        """Manifest format bumped to 1.2 when the per-document PDF
        rendering shipped — downstream consumers that pin on the version
        can decide whether to expect a sibling ``.pdf`` next to each
        ``.md`` in the manifest's files array."""
        mock_get_content.return_value = b"mock content"

        result = build_export_package(assessment_with_docs, sample_user)
        assert result.value.manifest["format_version"] == "1.2"

    @patch("sbomify.apps.compliance.services.export_service._get_generated_doc_content")
    def test_manifest_sha256_round_trips_through_shasum(
        self, mock_get_content, assessment_with_docs, sample_user, capturing_s3
    ):
        """Regression: ``sha256sum -c metadata/manifest.sha256`` run from
        the extracted bundle root MUST verify ``metadata/manifest.json``."""
        import hashlib
        import io
        import zipfile

        captured, _ = capturing_s3
        mock_get_content.return_value = b"mock content"
        result = build_export_package(assessment_with_docs, sample_user)
        assert result.ok

        with zipfile.ZipFile(io.BytesIO(captured["bytes"])) as zf:
            manifest_name = next(n for n in zf.namelist() if n.endswith("metadata/manifest.json"))
            sha_name = next(n for n in zf.namelist() if n.endswith("metadata/manifest.sha256"))
            manifest_bytes = zf.read(manifest_name)
            sha_line = zf.read(sha_name).decode().strip()
            expected_hash = hashlib.sha256(manifest_bytes).hexdigest()

            # Line format: "<sha>  <relative-path>"
            recorded_hash, recorded_path = sha_line.split("  ", 1)
            assert recorded_hash == expected_hash
            # Path must be resolvable from the extracted bundle root —
            # i.e. "metadata/manifest.json". Anything else (plain
            # "manifest.json", absolute path, missing directory) breaks
            # the documented `sha256sum -c metadata/manifest.sha256`
            # command when invoked from the bundle root.
            assert recorded_path == "metadata/manifest.json"

    @patch("sbomify.apps.compliance.services.export_service._get_generated_doc_content")
    def test_per_file_manifest_entries_verify_against_actual_zip_contents(
        self, mock_get_content, assessment_with_docs, sample_user, capturing_s3
    ):
        """Regression for the INTEGRITY.md ``jq … | sha256sum -c -``
        workflow: after stripping the ``cra-package-<slug>/`` prefix,
        each manifest entry's hash must match the ZIP's bytes for that
        relative path. This exercises the exact workflow the README
        tells operators to run — not an approximation."""
        import hashlib
        import io
        import re
        import zipfile

        captured, _ = capturing_s3
        mock_get_content.return_value = b"mock payload"
        result = build_export_package(assessment_with_docs, sample_user)
        assert result.ok

        with zipfile.ZipFile(io.BytesIO(captured["bytes"])) as zf:
            prefix_re = re.compile(r"^cra-package-[^/]+/")
            for entry in result.value.manifest["files"]:
                recorded = entry["sha256"]
                full_path = entry["path"]
                relative = prefix_re.sub("", full_path)
                actual = hashlib.sha256(zf.read(full_path)).hexdigest()
                assert recorded == actual, (
                    f"manifest entry for {relative!r} declares {recorded}, but the ZIP bytes hash to {actual}"
                )

    @patch("sbomify.apps.compliance.services.export_service._get_generated_doc_content")
    def test_integrity_readme_cites_the_expected_hash(
        self, mock_get_content, assessment_with_docs, sample_user, capturing_s3
    ):
        """INTEGRITY.md cites the manifest SHA-256 verbatim, so a
        diligent auditor can cross-check the value declared in the
        README against the value in manifest.sha256."""
        import io
        import zipfile

        captured, _ = capturing_s3
        mock_get_content.return_value = b"mock content"
        result = build_export_package(assessment_with_docs, sample_user)
        assert result.ok

        with zipfile.ZipFile(io.BytesIO(captured["bytes"])) as zf:
            readme_name = next(n for n in zf.namelist() if n.endswith("metadata/INTEGRITY.md"))
            sha_name = next(n for n in zf.namelist() if n.endswith("metadata/manifest.sha256"))
            readme = zf.read(readme_name).decode()
            declared = zf.read(sha_name).decode().split()[0]
            assert declared in readme, "INTEGRITY.md must echo the SHA from manifest.sha256"
            assert "sha256sum -c metadata/manifest.sha256" in readme
            assert "cosign" in readme  # signing guidance reference

    @patch("sbomify.apps.compliance.services.export_service._get_generated_doc_content")
    def test_article_14_readme_cites_deadline_and_srp_url(
        self, mock_get_content, assessment_with_docs, sample_user, capturing_s3
    ):
        """Readme carries the 2026-09-11 deadline + the EC reporting
        portal URL verbatim so operators can't miss either."""
        import io
        import zipfile

        captured, _ = capturing_s3
        mock_get_content.return_value = b"mock content"
        result = build_export_package(assessment_with_docs, sample_user)
        assert result.ok

        with zipfile.ZipFile(io.BytesIO(captured["bytes"])) as zf:
            name = next(n for n in zf.namelist() if n.endswith("article-14/README_REPORTING.md"))
            content = zf.read(name).decode()
            assert "2026-09-11" in content
            assert "ENISA" in content
            assert "Article 14" in content
            assert "digital-strategy.ec.europa.eu/en/policies/cra-reporting" in content
            # Deadlines list — all four bullets present. (Spelled-out
            # forms because the source uses bullets, not a pipe table,
            # so non-GFM renderers like Apple Preview's md→PDF render
            # the list as bullets instead of literal ``|``-separated text.)
            for deadline in ("≤24 hours", "≤72 hours", "≤14 days", "≤1 month"):
                assert deadline in content

    @patch("sbomify.apps.compliance.services.export_service.StorageClient")
    @patch("sbomify.apps.compliance.services.export_service._get_generated_doc_content")
    def test_bundle_skips_unknown_doc_kind(self, mock_get_content, mock_s3_cls, assessment_with_docs, sample_user):
        """A CRAGeneratedDocument with an unmapped kind (forward-compat
        ingestion of newer DB rows) must be silently skipped, not
        crash the export."""
        from sbomify.apps.compliance.models import CRAGeneratedDocument

        # Inject a doc with a kind the export map doesn't know.
        CRAGeneratedDocument.objects.create(
            assessment=assessment_with_docs,
            document_kind="unknown_future_kind",
            storage_key="compliance/whatever.md",
            content_hash="a" * 64,
            version=1,
            is_stale=False,
        )
        mock_get_content.return_value = b"mock content"

        result = build_export_package(assessment_with_docs, sample_user)
        assert result.ok
        paths = [f["path"] for f in result.value.manifest["files"]]
        assert not any("unknown_future_kind" in p for p in paths)

    @patch("sbomify.apps.compliance.services.export_service._get_generated_doc_content")
    def test_sbom_packaged_with_annex_vii_reference(
        self, mock_get_content, assessment_with_docs, sample_user, capturing_s3
    ):
        """End-to-end: a real ``Product → Component → SBOM``
        chain produces an SBOM file in the ZIP, a manifest entry with
        ``cra_reference`` "Annex VII, §2", and the ``{slug}-{id}.cdx.json``
        naming convention (covers the export_service branch that runs
        the ``SBOM.objects`` join, the ``_FORMAT_EXT_MAP`` extension
        pick, and the ``Annex VII, §2`` literal)."""
        import io
        import zipfile

        from sbomify.apps.core.models import Component
        from sbomify.apps.sboms.models import SBOM

        product = assessment_with_docs.product
        team = assessment_with_docs.team

        # Attach a Component directly to the Product. The export
        # service discovers SBOMs via ``components__products``.
        component = Component.objects.create(name="Export Test Component", team=team)
        product.components.add(component)

        # Give the component an SBOM that the export will find. The
        # export service only wires the SBOM *path* into the ZIP; it
        # does not re-read the actual bytes from storage during this
        # test, so capturing_s3's stub download_file writing b""
        # is enough for the manifest + path assertions below.
        SBOM.objects.create(
            name="export-test-sbom",
            component=component,
            format="cyclonedx",
            format_version="1.6",
            version="1.0.0",
            sbom_filename="export-test-sbom.cdx.json",
        )

        captured, _ = capturing_s3
        # Return non-empty bytes so the write-to-zip branch fires.
        # capturing_s3's download_file writes b"" by default which
        # short-circuits the branch; patch it on the stub for this test.
        captured_s3_instance = capturing_s3[1].return_value
        captured_s3_instance.download_file = lambda bucket, key, path: Path(path).write_bytes(
            b'{"bomFormat":"CycloneDX"}'
        )
        mock_get_content.return_value = b"mock content"

        result = build_export_package(assessment_with_docs, sample_user)
        assert result.ok

        # Manifest entry assertions — lines 258-266 of export_service.
        sbom_entries = [
            f for f in result.value.manifest["files"] if "/sboms/" in f["path"] and f["path"].endswith(".cdx.json")
        ]
        assert len(sbom_entries) == 1, f"expected exactly one SBOM entry, got {sbom_entries}"
        entry = sbom_entries[0]
        assert entry["cra_reference"] == "Annex VII, §2", (
            f"SBOM must be tagged Annex VII, §2 — got {entry['cra_reference']!r}"
        )
        # Naming convention: cra-package-<slug>/sboms/<comp-slug>-<comp-id>.cdx.json
        assert entry["path"].endswith(f"{component.id}.cdx.json"), entry["path"]
        assert "export-test-component" in entry["path"]

        # And the ZIP actually carries the file at that path.
        with zipfile.ZipFile(io.BytesIO(captured["bytes"])) as zf:
            assert entry["path"] in zf.namelist()

    @patch("sbomify.apps.compliance.services.export_service._get_generated_doc_content")
    def test_a_later_vex_does_not_replace_the_sbom(
        self, mock_get_content, assessment_with_docs, sample_user, capturing_s3
    ):
        """The bundle's ``sboms/`` folder is Annex VII evidence, so a VEX uploaded later must not fill it."""
        from sbomify.apps.core.models import Component
        from sbomify.apps.sboms.models import SBOM

        component = Component.objects.create(name="Part", team=assessment_with_docs.team)
        assessment_with_docs.product.components.add(component)
        for bom_type in (SBOM.BomType.SBOM, SBOM.BomType.VEX, SBOM.BomType.CBOM):
            SBOM.objects.create(
                name=bom_type,
                component=component,
                format="cyclonedx",
                bom_type=bom_type,
                sbom_filename=f"{bom_type}.cdx.json",
            )
        captured, s3 = capturing_s3
        s3.return_value.download_file = lambda bucket, key, path: Path(path).write_bytes(key.encode())
        mock_get_content.return_value = b"mock content"

        assert build_export_package(assessment_with_docs, sample_user).ok

        files = _bundle_files(captured["bytes"], "/sboms/")
        assert {name: data for name, data in files.items() if not name.startswith("README")} == {
            f"part-{component.id}.cdx.json": b"sbom.cdx.json"
        }

    @patch("sbomify.apps.compliance.services.export_service._get_generated_doc_content", return_value=b"text")
    def test_the_sboms_folder_names_the_components_without_one(
        self, mock_get_content, assessment_with_docs, sample_user, capturing_s3
    ):
        from sbomify.apps.core.models import Component
        from sbomify.apps.sboms.models import SBOM

        kinds = Component.ComponentType
        parts = {
            name: Component.objects.create(name=name, team=assessment_with_docs.team, component_type=kind)
            for name, kind in (
                ("Firmware", kinds.BOM),
                ("Bootloader", kinds.BOM),
                ("Manual", kinds.DOCUMENT),
                ("Vendor radio", kinds.TEA_SUBSCRIPTION),
            )
        }
        assessment_with_docs.product.components.add(*parts.values())
        SBOM.objects.create(
            name="fw", component=parts["Firmware"], format="spdx", sbom_filename="fw.spdx.json", version="1"
        )
        captured, s3 = capturing_s3
        s3.return_value.download_file = lambda bucket, key, path: Path(path).write_bytes(b"{}")

        result = build_export_package(assessment_with_docs, sample_user)

        readme = _bundle_files(captured["bytes"], "/sboms/")["README.md"].decode()
        assert readme.splitlines()[-3:] == [
            "- Bootloader: **no SBOM**",
            f"- Firmware: `firmware-{parts['Firmware'].id}.spdx.json`",
            "- Vendor radio: **no SBOM in this package**. "
            "sbomify follows this component on another server, which keeps its files.",
        ]
        assert any(f["path"].endswith("/sboms/README.md") for f in result.value.manifest["files"])

    @patch("sbomify.apps.compliance.services.export_service._get_generated_doc_content", return_value=b"text")
    def test_the_sboms_folder_says_when_there_is_no_component(
        self, mock_get_content, assessment_with_docs, sample_user, capturing_s3
    ):
        assert build_export_package(assessment_with_docs, sample_user).ok

        readme = _bundle_files(capturing_s3[0]["bytes"], "/sboms/")["README.md"].decode()
        assert "This product has no component that holds an SBOM." in readme

    @patch("sbomify.apps.compliance.services.export_service.StorageClient")
    @patch("sbomify.apps.compliance.services.export_service._get_generated_doc_content")
    def test_manifest_flags_placeholder_manufacturer(
        self, mock_get_content, mock_s3_cls, sample_team_with_owner_member, sample_user
    ):
        """Manifest surface carries ``is_placeholder`` so a downstream
        consumer (notified body, auditor, CI gate) can reject a bundle
        that still has a stub manufacturer."""
        team = sample_team_with_owner_member.team
        profile = ContactProfile.objects.create(name="Default", team=team, is_default=True)
        ContactEntity.objects.create(
            profile=profile,
            name="ABC",  # obvious placeholder
            email="info@abc.test",
            address="",
            is_manufacturer=True,
        )
        p = Product.objects.create(name="Placeholder Export", team=team)
        ares = get_or_create_assessment(p.id, sample_user, team)
        with patch("sbomify.apps.core.object_store.StorageClient"):
            regenerate_all(ares.value)
        mock_get_content.return_value = b"mock content"

        result = build_export_package(ares.value, sample_user)
        assert result.ok
        mfr = result.value.manifest["manufacturer"]
        assert mfr["is_placeholder"] is True


@pytest.mark.django_db
class TestBuildExportPackageFailurePaths:
    """Covers the non-happy paths in ``build_export_package``.

    Previously uncovered because every earlier test exercised the
    successful upload branch only. These tests pin the 502 error
    contract and the bundle-prefix fallback to product.id."""

    @patch("sbomify.apps.compliance.services.export_service._get_generated_doc_content")
    def test_a_document_that_cannot_be_read_stops_the_export(
        self, mock_get_content, assessment_with_docs, sample_user, capturing_s3
    ):
        captured, _ = capturing_s3
        lost = ("risk_assessment", "vdp")
        mock_get_content.side_effect = lambda doc, storage_client: None if doc.document_kind in lost else b"text"

        result = build_export_package(assessment_with_docs, sample_user)

        assert not result.ok
        assert result.status_code == 502
        assert result.error.endswith("could not be read: Vulnerability Disclosure Policy, Risk Assessment.")
        assert captured == {}
        assert not CRAExportPackage.objects.exists()

    @patch("sbomify.apps.compliance.services.export_service._get_generated_doc_content", return_value=b"text")
    def test_a_document_never_generated_stops_the_export(
        self, mock_get_content, assessment_with_docs, sample_user, capturing_s3
    ):
        assessment_with_docs.generated_documents.filter(document_kind="security_txt").delete()

        result = build_export_package(assessment_with_docs, sample_user)

        assert result.status_code == 502
        assert result.error.endswith("could not be read: security.txt.")

    @pytest.mark.parametrize("sbom_filename", ["lost.cdx.json", ""])
    @patch("sbomify.apps.compliance.services.export_service._get_generated_doc_content", return_value=b"text")
    def test_an_sbom_that_cannot_be_read_stops_the_export(
        self, mock_get_content, assessment_with_docs, sample_user, capturing_s3, sbom_filename
    ):
        from sbomify.apps.core.models import Component
        from sbomify.apps.sboms.models import SBOM

        component = Component.objects.create(name="Gateway firmware", team=assessment_with_docs.team)
        assessment_with_docs.product.components.add(component)
        SBOM.objects.create(name="lost", component=component, format="cyclonedx", sbom_filename=sbom_filename)
        captured, s3 = capturing_s3
        s3.return_value.download_file = MagicMock(side_effect=Exception("NoSuchKey"))

        result = build_export_package(assessment_with_docs, sample_user)

        assert result.status_code == 502
        assert result.error.endswith("could not be read: SBOM of Gateway firmware.")
        assert captured == {}
        assert not CRAExportPackage.objects.exists()

    @patch("sbomify.apps.compliance.services.export_service.markdown_to_pdf", return_value=None)
    @patch("sbomify.apps.compliance.services.export_service._get_generated_doc_content", return_value=b"text")
    def test_a_large_sbom_does_not_go_through_memory(
        self, mock_get_content, mock_pdf, assessment_with_docs, sample_user, capturing_s3
    ):
        size = 16 * 1024 * 1024
        for name in ("One", "Two"):
            component = Component.objects.create(name=name, team=assessment_with_docs.team)
            assessment_with_docs.product.components.add(component)
            SBOM.objects.create(name=name, component=component, format="cyclonedx", sbom_filename=name)

        def download_file(bucket, key, path):
            with open(path, "wb") as f:
                f.truncate(size)

        captured, s3 = capturing_s3
        s3.return_value.download_file = download_file
        s3.return_value.upload_file = lambda bucket, path, key: captured.update(key=key)

        tracemalloc.start()
        try:
            result = build_export_package(assessment_with_docs, sample_user)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()

        assert result.ok, result.error
        assert captured["key"] == result.value.storage_key
        assert peak < size

    @patch("sbomify.apps.compliance.services.export_service._get_generated_doc_content", return_value=b"text")
    def test_a_storage_that_answers_slowly_does_not_hold_the_export_for_ever(
        self, mock_get_content, assessment_with_docs, sample_user, capturing_s3
    ):
        for name in ("One", "Two", "Three"):
            component = Component.objects.create(name=name, team=assessment_with_docs.team)
            assessment_with_docs.product.components.add(component)
            SBOM.objects.create(name=name, component=component, format="cyclonedx", sbom_filename=name)
        captured, s3 = capturing_s3

        with freeze_time("2026-05-01 10:00") as clock:

            def download_file(bucket, key, path):
                clock.tick(timedelta(minutes=6))
                Path(path).write_bytes(b"{}")

            s3.return_value.download_file = MagicMock(side_effect=download_file)
            result = build_export_package(assessment_with_docs, sample_user)

        assert result.status_code == 502
        assert "took too long" in result.error
        assert s3.return_value.download_file.call_count == 2
        assert captured == {}

    @patch(
        "sbomify.apps.compliance.services.export_service._get_generated_doc_content", new=lambda *a, **k: b"doc text"
    )
    def test_s3_upload_failure_returns_502(self, assessment_with_docs, sample_user):
        """Simulate the final ZIP upload to S3 failing. The function
        must convert the boto exception into a clean
        ``ServiceResult.failure(502)`` — no stack leak."""

        class _FailingS3:
            def upload_file(self, bucket, path, key):
                raise RuntimeError("S3 unavailable")

            def get_file_data(self, bucket, key):
                return b""

            def download_file(self, bucket, key, path):
                Path(path).write_bytes(b"")

        with patch("sbomify.apps.compliance.services.export_service.StorageClient") as mock_s3_cls:
            mock_s3_cls.return_value = _FailingS3()
            result = build_export_package(assessment_with_docs, sample_user)

        assert not result.ok
        assert result.status_code == 502
        assert "storage" in (result.error or "").lower()

    @patch(
        "sbomify.apps.compliance.services.export_service._get_generated_doc_content", new=lambda *a, **k: b"doc text"
    )
    def test_bundle_prefix_falls_back_to_product_id_when_slug_empty(self, sample_team_with_owner_member, sample_user):
        """Product name made of punctuation only: ``slugify`` returns
        empty, so the bundle root would be ``cra-package-/``. The
        fallback to ``product.id`` keeps the slug segment non-empty,
        matching ``get_download_url``'s filename contract."""
        team = sample_team_with_owner_member.team
        profile = ContactProfile.objects.create(name="Default", team=team, is_default=True)
        ContactEntity.objects.create(
            profile=profile,
            name="Acme Labs",
            email="legal@acme.test",
            is_manufacturer=True,
        )
        p = Product.objects.create(name="---", team=team)  # slugifies to ""
        ares = get_or_create_assessment(p.id, sample_user, team)
        assert ares.ok

        with patch("sbomify.apps.core.object_store.StorageClient"):
            regenerate_all(ares.value)

        captured: dict[str, bytes] = {}

        class _Capture:
            def upload_file(self, bucket, path, key):
                captured["bytes"] = Path(path).read_bytes()

            def get_file_data(self, bucket, key):
                return b""

            def download_file(self, bucket, key, path):
                Path(path).write_bytes(b"")

        with patch("sbomify.apps.compliance.services.export_service.StorageClient") as mock_s3_cls:
            mock_s3_cls.return_value = _Capture()
            result = build_export_package(ares.value, sample_user)

        assert result.ok
        # Inspect the manifest — every file path must live under
        # ``cra-package-<product_id>/``, never ``cra-package-/``.
        import json
        import zipfile
        from io import BytesIO

        zf = zipfile.ZipFile(BytesIO(captured["bytes"]))
        manifest_name = f"cra-package-{p.id}/metadata/manifest.json"
        assert manifest_name in zf.namelist(), (
            f"Bundle prefix did not fall back to product.id; expected {manifest_name!r}"
        )
        manifest = json.loads(zf.read(manifest_name))
        for entry in manifest["files"]:
            assert entry["path"].startswith(f"cra-package-{p.id}/")


class TestIntegrityReadmeFormatVersion:
    """``_integrity_readme`` must quote the same ``format_version`` as
    the manifest itself. Regression guard against drift when the
    schema bumps."""

    def test_readme_version_matches_constant(self):
        from sbomify.apps.compliance.services.export_service import _MANIFEST_FORMAT_VERSION

        readme = _integrity_readme("deadbeef" * 8, date(2036, 3, 1))
        assert f"**{_MANIFEST_FORMAT_VERSION}**" in readme

    def test_readme_uses_metadata_prefixed_paths(self):
        """Follow-up to the Copilot review: README must refer to
        ``metadata/manifest.json`` (full relative path), not bare
        ``manifest.json``, so operators running the commands from the
        bundle root don't get confused."""
        readme = _integrity_readme("deadbeef" * 8, date(2036, 3, 1))
        assert "`metadata/manifest.json`" in readme
        assert "`metadata/manifest.sha256`" in readme
        assert "`metadata/INTEGRITY.md`" in readme

    def test_readme_explains_keyless_signing_and_verification(self):
        """sbomify holds no key: the manufacturer signs keyless with cosign,
        and a recipient verifies against a signer they did not take from
        the bundle."""
        readme = _integrity_readme("deadbeef" * 8, date(2036, 3, 1))
        assert "holds no signing key" in readme
        assert "cosign sign-blob <bundle>.zip --bundle <bundle>.zip.sigstore.json" in readme
        assert "cosign verify-blob <bundle>.zip --bundle <bundle>.zip.sigstore.json" in readme
        assert "--certificate-identity <signer>" in readme
        assert "--certificate-oidc-issuer <issuer>" in readme
        assert "public transparency log" in readme


@pytest.mark.django_db
class TestGetDownloadUrl:
    def test_generates_presigned_url(self, mock_s3_client):
        mock_package = MagicMock()
        mock_package.storage_key = "compliance/exports/test/abc.zip"

        result = get_download_url(mock_package)

        assert result.ok
        assert result.value == "https://s3.example.com/presigned"

    def test_presigned_url_contract(self, mock_s3_client):
        """Regression for the #909 contract: regulated-evidence URLs
        must be short-lived (900 s), forced to download (not inline),
        and typed as application/zip. The product slug + content-hash
        prefix ends up in the filename so bundles are distinguishable
        on disk."""
        mock_package = MagicMock()
        mock_package.storage_key = "compliance/exports/test/abc.zip"
        mock_package.content_hash = "abcdef0123456789"  # >= 12 chars
        mock_package.assessment.product.name = "Lithium Edge Gateway"
        mock_package.assessment.product.id = "prod-fallback-id"

        result = get_download_url(mock_package)

        assert result.ok
        call_kwargs = mock_s3_client.generate_presigned_url.call_args.kwargs
        assert call_kwargs["ExpiresIn"] == 900
        params = call_kwargs["Params"]
        assert params["ResponseContentType"] == "application/zip"
        disposition = params["ResponseContentDisposition"]
        assert disposition.startswith("attachment; ")
        assert 'filename="cra-package-lithium-edge-gateway-abcdef012345.zip"' in disposition

    def test_presigned_url_filename_falls_back_to_product_id(self, mock_s3_client):
        """When the product name slugifies to an empty string (e.g. a
        name containing only punctuation), the filename falls back to
        the product id so the slug segment stays non-empty."""
        mock_package = MagicMock()
        mock_package.storage_key = "compliance/exports/test/abc.zip"
        mock_package.content_hash = "0011223344556677"
        mock_package.assessment.product.name = "---"
        mock_package.assessment.product.id = "prod-abc123"

        result = get_download_url(mock_package)

        assert result.ok
        disposition = mock_s3_client.generate_presigned_url.call_args.kwargs["Params"]["ResponseContentDisposition"]
        assert 'filename="cra-package-prod-abc123-001122334455.zip"' in disposition

    def test_handles_s3_error(self):
        mock_package = MagicMock()
        mock_package.storage_key = "bad-key"

        with patch("sbomify.apps.compliance.services.export_service.StorageClient") as mock_cls:
            mock_cls.side_effect = Exception("Storage error")

            result = get_download_url(mock_package)

        assert not result.ok
        assert result.status_code == 500


class TestExportHelpers:
    """Unit-level coverage for the small helpers used by the export
    pipeline. Keeps them under test without needing the full build /
    S3 / ZIP round-trip."""

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            (None, True),
            ("", True),
            ("   ", True),
            ("ABC", True),
            ("xyz", True),
            ("TEST", True),
            ("  foo  ", True),
            ("Acme Corp", False),
            ("Contoso GmbH", False),
            ("abc123", False),
        ],
    )
    def test_is_placeholder_manufacturer(self, value, expected):
        assert _is_placeholder_manufacturer(value) is expected

    def test_integrity_readme_interpolates_hash(self):
        """The one-argument builder echoes the hash + standard sha256sum
        verification line. Guarantees the rendered README isn't a
        hard-coded stub."""
        content = _integrity_readme("a" * 64, date(2036, 3, 1))
        assert "a" * 64 in content
        assert "sha256sum -c metadata/manifest.sha256" in content
        assert "manifest.json" in content

    def test_integrity_readme_per_file_command_runs_from_bundle_root(self):
        """Regression: the per-file verification command must be
        runnable from the extracted bundle root without any `cd ..`
        trickery. The README instructs stripping the ``cra-package-*/``
        prefix and piping straight into ``sha256sum -c -`` — no
        intermediate /tmp file, no parent-directory hop."""
        content = _integrity_readme("a" * 64, date(2036, 3, 1))
        # Workflow uses a single pipeline ending in `sha256sum -c -`.
        assert "sha256sum -c -" in content
        # The prefix-stripping jq expression is there — this is the
        # exact fragment that makes paths resolve against the bundle
        # root (the cwd the README tells operators to run from).
        assert 'sub("^cra-package-[^/]*/"; "")' in content
        # Correcting a prior bug: the README no longer contains the
        # broken ``cd ..`` form.
        assert "cd .." not in content

    def test_integrity_readme_clarifies_what_manifest_excludes(self):
        """The README was previously claiming the manifest covers
        'every artefact in the ZIP', which wasn't true — manifest.json,
        manifest.sha256, and INTEGRITY.md are deliberately excluded.
        The new copy has to spell that out so auditors don't chase a
        non-existent gap."""
        content = _integrity_readme("a" * 64, date(2036, 3, 1))
        assert "NOT listed" in content or "not listed" in content
        for primitive in ("manifest.json", "manifest.sha256", "INTEGRITY.md"):
            assert primitive in content

    def test_article_14_reporting_readme_contains_all_deadlines(self):
        """Readme enumerates all four Article 14 deadlines."""
        content = _article_14_reporting_readme()
        for token in ("≤24 hours", "≤72 hours", "≤14 days", "≤1 month", "2026-09-11", "ENISA"):
            assert token in content

    def test_article_14_reporting_readme_uses_bullets_not_pipe_table(self):
        """Regression: the deadlines list MUST be a bullet list, not a
        pipe table. Non-GFM markdown renderers (Apple Preview's
        markdown-to-PDF converter, CommonMark-only static site
        generators) render pipe tables as literal text runs with
        blank gaps between rows. Bullets render consistently
        everywhere.
        """
        content = _article_14_reporting_readme()
        # No pipe-table separator line — the canonical "|---|---|---|"
        # row that GFM uses to delimit the header from the body.
        assert "| --- |" not in content
        assert "|---|" not in content
        # Each deadline is a top-level bullet.
        for marker in ("- **≤24 hours", "- **≤72 hours", "- **≤14 days", "- **≤1 month"):
            assert marker in content

    def test_article_14_readme_references_ec_portal(self):
        """Readme points operators at the EC CRA reporting page."""
        content = _article_14_reporting_readme()
        assert "digital-strategy.ec.europa.eu/en/policies/cra-reporting" in content


class TestGetGeneratedDocContent:
    """Error-path coverage for the S3 fetch helper."""

    def test_returns_none_on_s3_failure(self):
        """A broken S3 fetch must return None (so the caller can name the
        document) rather than raising."""
        from sbomify.apps.compliance.models import CRAGeneratedDocument

        mock_doc = MagicMock(spec=CRAGeneratedDocument)
        mock_doc.storage_key = "compliance/missing.md"
        s3 = MagicMock()
        s3.get_file_data.side_effect = Exception("boom")

        assert _get_generated_doc_content(mock_doc, storage_client=s3) is None

    def test_returns_bytes_on_success(self):
        from sbomify.apps.compliance.models import CRAGeneratedDocument

        mock_doc = MagicMock(spec=CRAGeneratedDocument)
        mock_doc.storage_key = "compliance/ok.md"
        mock_doc.content_hash = hashlib.sha256(b"payload").hexdigest()
        s3 = MagicMock()
        s3.get_file_data.return_value = b"payload"

        assert _get_generated_doc_content(mock_doc, storage_client=s3) == b"payload"

    @pytest.mark.parametrize("stored", [b"another version", b"", None])
    def test_returns_none_when_the_stored_file_is_not_the_recorded_version(self, stored):
        from sbomify.apps.compliance.models import CRAGeneratedDocument

        mock_doc = MagicMock(spec=CRAGeneratedDocument)
        mock_doc.content_hash = hashlib.sha256(b"payload").hexdigest()
        s3 = MagicMock()
        s3.get_file_data.return_value = stored

        assert _get_generated_doc_content(mock_doc, storage_client=s3) is None

    def test_creates_default_s3_client_when_none_provided(self):
        """When no client is passed, the helper constructs its own."""
        from sbomify.apps.compliance.models import CRAGeneratedDocument

        mock_doc = MagicMock(spec=CRAGeneratedDocument)
        mock_doc.storage_key = "compliance/ok.md"
        mock_doc.content_hash = hashlib.sha256(b"payload").hexdigest()

        with patch("sbomify.apps.compliance.services.export_service.StorageClient") as mock_s3_cls:
            inst = MagicMock()
            inst.get_file_data.return_value = b"payload"
            mock_s3_cls.return_value = inst

            result = _get_generated_doc_content(mock_doc)

        assert result == b"payload"
        mock_s3_cls.assert_called_once_with("DOCUMENTS")


class TestDownloadSbom:
    """False unless the SBOM is on disk, so the export names it instead of leaving it out."""

    def _download(self, tmp_path, sbom_filename, side_effect, sha256_hash=None):
        storage = MagicMock()
        storage.download_file.side_effect = side_effect
        path = tmp_path / "sbom"
        return _download_sbom(MagicMock(sbom_filename=sbom_filename, sha256_hash=sha256_hash), path, storage), path

    @pytest.mark.parametrize("sha256_hash", [hashlib.sha256(b"{}").hexdigest(), None, ""])
    def test_saves_the_file(self, tmp_path, sha256_hash):
        saved, path = self._download(
            tmp_path, "a.cdx.json", lambda bucket, key, path: Path(path).write_bytes(b"{}"), sha256_hash
        )

        assert saved
        assert path.read_bytes() == b"{}"

    def test_is_false_for_another_file_than_the_one_uploaded(self, tmp_path):
        saved, _ = self._download(
            tmp_path,
            "a.cdx.json",
            lambda bucket, key, path: Path(path).write_bytes(b'{"changed": 1}'),
            hashlib.sha256(b"{}").hexdigest(),
        )

        assert not saved

    @pytest.mark.parametrize(
        ("sbom_filename", "side_effect"),
        [
            pytest.param(None, None, id="no file recorded"),
            pytest.param("a.cdx.json", Exception("boom"), id="storage fails"),
            pytest.param("a.cdx.json", lambda bucket, key, path: Path(path).write_bytes(b""), id="empty file"),
            pytest.param("a.cdx.json", lambda bucket, key, path: None, id="nothing written"),
        ],
    )
    def test_is_false_without_content(self, tmp_path, sbom_filename, side_effect):
        saved, _ = self._download(tmp_path, sbom_filename, side_effect)

        assert not saved


class TestIntegrityReadmeRetention:
    def test_readme_states_the_retention_floor(self):
        """Art. 13(15) obliges the recipient, not only sbomify's own storage,
        so the date has to travel inside the bundle rather than living on a
        database row the recipient will never see."""
        content = _integrity_readme("a" * 64, date(2036, 3, 1))

        assert "Retention obligation" in content
        assert "01 March 2036" in content
        assert "13(15)" in content

    @pytest.mark.django_db
    @patch(
        "sbomify.apps.compliance.services.export_service._get_generated_doc_content", new=lambda *a, **k: b"doc text"
    )
    def test_bundle_readme_carries_the_same_date_as_the_row(self, capturing_s3, assessment_with_docs, sample_user):
        """A build that straddles midnight must not put one date in the file
        and another in the database."""
        import io
        import zipfile

        captured, _ = capturing_s3
        result = build_export_package(assessment_with_docs, sample_user)

        assert result.ok, result.error
        with zipfile.ZipFile(io.BytesIO(captured["bytes"])) as zf:
            name = next(n for n in zf.namelist() if n.endswith("metadata/INTEGRITY.md"))
            readme = zf.read(name).decode("utf-8")

        assert f"{result.value.retain_until:%d %B %Y}" in readme
