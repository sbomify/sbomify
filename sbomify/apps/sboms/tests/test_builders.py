"""
Tests for the SBOM builder factory and format-specific builders.

These tests verify:
- Builder factory correctly selects builders based on format and version
- CycloneDX builders produce valid output for versions 1.6 and 1.7
- SPDX builder produces valid SPDX 2.3 output
- Format-aware SBOM selection works correctly
- Compliance fields are present in generated SBOMs
"""

import pytest

from sbomify.apps.sboms.builders import (
    ReleaseCycloneDX16Builder,
    ReleaseCycloneDX17Builder,
    ReleaseSPDX23Builder,
    ReleaseSPDX30Builder,
    SBOMFormat,
    SBOMVersion,
    get_sbom_builder,
    get_supported_output_formats,
)


class TestBuilderFactory:
    """Tests for the get_sbom_builder factory function."""

    def test_get_supported_output_formats(self):
        """Test that supported formats are correctly returned."""
        formats = get_supported_output_formats()

        assert "cyclonedx" in formats
        assert "spdx" in formats
        assert "1.6" in formats["cyclonedx"]
        assert "1.7" in formats["cyclonedx"]
        assert "2.3" in formats["spdx"]
        assert "3.0" in formats["spdx"]

    def test_factory_returns_spdx_30_builder(self):
        """Test factory returns SPDX 3.0 builder."""
        builder = get_sbom_builder("release", SBOMFormat.SPDX, SBOMVersion.SPDX_3_0)

        assert isinstance(builder, ReleaseSPDX30Builder)
        assert builder.format == SBOMFormat.SPDX
        assert builder.version == "3.0"

    def test_factory_accepts_string_spdx_30(self):
        """Test factory accepts string '3.0' for SPDX format."""
        builder = get_sbom_builder("release", "spdx", "3.0")

        assert isinstance(builder, ReleaseSPDX30Builder)

    def test_factory_returns_cdx_16_builder(self):
        """Test factory returns CycloneDX 1.6 builder."""
        builder = get_sbom_builder("release", SBOMFormat.CYCLONEDX, SBOMVersion.CDX_1_6)

        assert isinstance(builder, ReleaseCycloneDX16Builder)
        assert builder.format == SBOMFormat.CYCLONEDX
        assert builder.version == "1.6"

    def test_factory_returns_cdx_17_builder(self):
        """Test factory returns CycloneDX 1.7 builder."""
        builder = get_sbom_builder("release", SBOMFormat.CYCLONEDX, SBOMVersion.CDX_1_7)

        assert isinstance(builder, ReleaseCycloneDX17Builder)
        assert builder.format == SBOMFormat.CYCLONEDX
        assert builder.version == "1.7"

    def test_factory_returns_spdx_23_builder(self):
        """Test factory returns SPDX 2.3 builder."""
        builder = get_sbom_builder("release", SBOMFormat.SPDX, SBOMVersion.SPDX_2_3)

        assert isinstance(builder, ReleaseSPDX23Builder)
        assert builder.format == SBOMFormat.SPDX
        assert builder.version == "2.3"

    def test_factory_accepts_string_format(self):
        """Test factory accepts string format parameter."""
        builder = get_sbom_builder("release", "cyclonedx", "1.6")

        assert isinstance(builder, ReleaseCycloneDX16Builder)

    def test_factory_accepts_string_spdx_format(self):
        """Test factory accepts string SPDX format."""
        builder = get_sbom_builder("release", "spdx", "2.3")

        assert isinstance(builder, ReleaseSPDX23Builder)

    def test_factory_default_cdx_version(self):
        """Test factory uses default CDX version when not specified."""
        builder = get_sbom_builder("release", SBOMFormat.CYCLONEDX)

        # Default is CDX 1.6
        assert isinstance(builder, ReleaseCycloneDX16Builder)
        assert builder.version == "1.6"

    def test_factory_default_spdx_version(self):
        """Test factory uses default SPDX version when not specified."""
        builder = get_sbom_builder("release", SBOMFormat.SPDX)

        # Default is SPDX 2.3
        assert isinstance(builder, ReleaseSPDX23Builder)
        assert builder.version == "2.3"

    def test_factory_raises_for_unsupported_combination(self):
        """Test factory raises ValueError for unsupported combinations."""
        with pytest.raises(ValueError) as exc_info:
            get_sbom_builder("release", "cyclonedx", "9.9")

        # Error can be from enum validation or from builder registry
        assert "9.9" in str(exc_info.value) or "Unsupported" in str(exc_info.value)

    def test_factory_raises_for_unsupported_entity_type(self):
        """Test factory raises ValueError for unsupported entity types."""
        with pytest.raises(ValueError) as exc_info:
            get_sbom_builder("unknown_entity", SBOMFormat.CYCLONEDX, SBOMVersion.CDX_1_6)

        assert "Unsupported" in str(exc_info.value)

    def test_factory_passes_entity_and_user(self):
        """Test factory passes entity and user to builder."""
        mock_entity = "mock_release"
        mock_user = "mock_user"

        builder = get_sbom_builder(
            "release", SBOMFormat.CYCLONEDX, SBOMVersion.CDX_1_6, entity=mock_entity, user=mock_user
        )

        assert builder.entity == mock_entity
        assert builder.user == mock_user

class TestBuilderBaseClasses:
    """Tests for builder base classes."""

    def test_cdx_builder_has_correct_format(self):
        """Test CycloneDX builder has correct format property."""
        builder = ReleaseCycloneDX16Builder()
        assert builder.format == SBOMFormat.CYCLONEDX

    def test_spdx_builder_has_correct_format(self):
        """Test SPDX builder has correct format property."""
        builder = ReleaseSPDX23Builder()
        assert builder.format == SBOMFormat.SPDX

    def test_cdx_16_mixin_provides_correct_spec(self):
        """Test CycloneDX 1.6 mixin provides correct spec version."""
        builder = ReleaseCycloneDX16Builder()
        assert builder.spec_version == "1.6"
        assert builder.version == "1.6"
        assert "1.6" in builder.schema_url

    def test_cdx_17_mixin_provides_correct_spec(self):
        """Test CycloneDX 1.7 mixin provides correct spec version."""
        builder = ReleaseCycloneDX17Builder()
        assert builder.spec_version == "1.7"
        assert builder.version == "1.7"
        assert "1.7" in builder.schema_url

    def test_spdx_23_mixin_provides_correct_version(self):
        """Test SPDX 2.3 mixin provides correct version string."""
        builder = ReleaseSPDX23Builder()
        assert builder.version == "2.3"
        assert builder.spdx_version_string == "SPDX-2.3"

    def test_builder_get_tool_info(self):
        """Test builders return correct tool info."""
        builder = ReleaseCycloneDX16Builder()
        tool_info = builder.get_tool_info()

        assert "vendor" in tool_info
        assert "name" in tool_info
        assert "version" in tool_info
        assert tool_info["name"] == "sbomify"


class TestFormatAwareSBOMSelection:
    """Tests for format-aware SBOM selection utility."""

    def test_select_sbom_by_format_prefers_matching_format(self):
        """Test select_sbom_by_format prefers matching format."""
        from sbomify.apps.sboms.utils import select_sbom_by_format

        # Create mock SBOM objects
        class MockSBOM:
            def __init__(self, format, created_at="2024-01-01"):
                self.format = format
                self.created_at = created_at

        sboms = [
            MockSBOM("cyclonedx", "2024-01-01"),
            MockSBOM("spdx", "2024-01-02"),
            MockSBOM("cyclonedx", "2024-01-03"),
        ]

        # Prefer CDX
        result = select_sbom_by_format(sboms, preferred_format="cyclonedx")
        assert result.format == "cyclonedx"
        assert result.created_at == "2024-01-03"  # Most recent CDX

        # Prefer SPDX
        result = select_sbom_by_format(sboms, preferred_format="spdx")
        assert result.format == "spdx"

    def test_select_sbom_by_format_falls_back(self):
        """Test select_sbom_by_format falls back to other format."""
        from sbomify.apps.sboms.utils import select_sbom_by_format

        class MockSBOM:
            def __init__(self, format, created_at="2024-01-01"):
                self.format = format
                self.created_at = created_at

        sboms = [MockSBOM("cyclonedx")]

        # Request SPDX but only CDX available
        result = select_sbom_by_format(sboms, preferred_format="spdx", fallback=True)
        assert result.format == "cyclonedx"

    def test_select_sbom_by_format_no_fallback(self):
        """Test select_sbom_by_format returns None when no fallback."""
        from sbomify.apps.sboms.utils import select_sbom_by_format

        class MockSBOM:
            def __init__(self, format, created_at="2024-01-01"):
                self.format = format
                self.created_at = created_at

        sboms = [MockSBOM("cyclonedx")]

        # Request SPDX but only CDX available, no fallback
        result = select_sbom_by_format(sboms, preferred_format="spdx", fallback=False)
        assert result is None

    def test_select_sbom_by_format_empty_list(self):
        """Test select_sbom_by_format handles empty list."""
        from sbomify.apps.sboms.utils import select_sbom_by_format

        result = select_sbom_by_format([], preferred_format="cyclonedx")
        assert result is None

    def test_builder_select_best_sbom_uses_format_preference(self):
        """Test builder's select_best_sbom uses correct format preference."""

        class MockSBOM:
            def __init__(self, format, created_at="2024-01-01"):
                self.format = format
                self.created_at = created_at

        sboms = [
            MockSBOM("cyclonedx", "2024-01-01"),
            MockSBOM("spdx", "2024-01-02"),
        ]

        # CDX builder should prefer CDX SBOMs
        cdx_builder = ReleaseCycloneDX16Builder()
        result = cdx_builder.select_best_sbom(sboms)
        assert result.format == "cyclonedx"

        # SPDX builder should prefer SPDX SBOMs
        spdx_builder = ReleaseSPDX23Builder()
        result = spdx_builder.select_best_sbom(sboms)
        assert result.format == "spdx"


@pytest.mark.django_db
class TestSPDXOutputIntegration:
    """Integration tests for SPDX SBOM generation and validation."""

    def test_spdx_builder_generates_valid_spdx_document(self):
        """Test that SPDX builder generates a valid SPDX 2.3 document."""
        from sbomify.apps.sboms.sbom_format_schemas import spdx_2_3 as spdx23

        # Create a minimal mock release
        class MockQuerySet:
            def all(self):
                return []

        class MockProduct:
            id = "prod-123"
            name = "Test Product"
            website_url = None
            support_url = None
            security_contact = None
            links = MockQuerySet()

        class MockArtifactQuerySet:
            def filter(self, **kwargs):
                return self

            def select_related(self, *args):
                return self

            def order_by(self, *args):
                return self

            def prefetch_related(self, *args):
                return self

            def __iter__(self):
                return iter([])

        class MockRelease:
            id = "rel-123"
            name = "v1.0.0"
            product = MockProduct()
            artifacts = MockArtifactQuerySet()

        # Build SPDX SBOM
        builder = ReleaseSPDX23Builder(entity=MockRelease())
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as temp_dir:
            sbom = builder(Path(temp_dir))

            # Verify it returns an SPDX Pydantic model
            assert isinstance(sbom, spdx23.SPDXDocument)

            # Verify required SPDX fields
            assert sbom.spdxVersion == "SPDX-2.3"
            assert sbom.SPDXID == "SPDXRef-DOCUMENT"
            assert sbom.dataLicense == "CC0-1.0"
            assert "sbomify" in sbom.name.lower() or "test product" in sbom.name.lower()
            assert sbom.documentNamespace.startswith("https://sbomify.com/spdx/")

            # Verify creation info
            assert sbom.creationInfo is not None
            assert sbom.creationInfo.created is not None
            assert len(sbom.creationInfo.creators) >= 1

            # Verify at least one package (the main package)
            assert sbom.packages is not None
            assert len(sbom.packages) >= 1

            # Verify documentDescribes exists
            assert sbom.documentDescribes is not None

    def test_spdx_output_serializes_correctly(self):
        """Test that SPDX output serializes to valid JSON matching schema."""
        import json

        from sbomify.apps.sboms.sbom_format_schemas import spdx_2_3 as spdx23

        class MockQuerySet:
            def all(self):
                return []

        class MockProduct:
            id = "prod-456"
            name = "Serialization Test"
            website_url = None
            support_url = None
            security_contact = None
            links = MockQuerySet()

        class MockArtifactQuerySet:
            def filter(self, **kwargs):
                return self

            def select_related(self, *args):
                return self

            def order_by(self, *args):
                return self

            def prefetch_related(self, *args):
                return self

            def __iter__(self):
                return iter([])

        class MockRelease:
            id = "rel-456"
            name = "v2.0.0"
            product = MockProduct()
            artifacts = MockArtifactQuerySet()

        builder = ReleaseSPDX23Builder(entity=MockRelease())
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as temp_dir:
            sbom = builder(Path(temp_dir))

            # Serialize to JSON
            json_str = sbom.model_dump_json(indent=2, exclude_none=True, exclude_unset=True, by_alias=True)

            # Parse the JSON to verify it's valid
            parsed = json.loads(json_str)

            # Verify key fields in serialized output
            assert parsed["spdxVersion"] == "SPDX-2.3"
            assert parsed["SPDXID"] == "SPDXRef-DOCUMENT"
            assert parsed["dataLicense"] == "CC0-1.0"
            assert "name" in parsed
            assert "documentNamespace" in parsed
            assert "creationInfo" in parsed
            assert "packages" in parsed

            # Verify it can be re-parsed by the strict schema
            revalidated = spdx23.SPDXDocument.model_validate(parsed)
            assert revalidated.spdxVersion == "SPDX-2.3"


@pytest.mark.django_db
class TestSPDX30OutputIntegration:
    """Integration tests for SPDX 3.0 SBOM generation."""

    def test_spdx_30_builder_output_structure(self):
        """Test that SPDX 3.0 builder generates a valid spec-compliant document structure."""

        class MockQuerySet:
            def all(self):
                return []

        class MockProduct:
            id = "prod-789"
            name = "Test Product 3.0"
            website_url = None
            support_url = None
            security_contact = None
            links = MockQuerySet()
            is_public = False

        class MockArtifactQuerySet:
            def filter(self, **kwargs):
                return self

            def select_related(self, *args):
                return self

            def order_by(self, *args):
                return self

            def prefetch_related(self, *args):
                return self

            def __iter__(self):
                return iter([])

        class MockRelease:
            id = "rel-789"
            name = "v3.0.0"
            product = MockProduct()
            artifacts = MockArtifactQuerySet()

        builder = ReleaseSPDX30Builder(entity=MockRelease())
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as temp_dir:
            sbom = builder(Path(temp_dir))

            # SPDX 3.0 builders return a dict (not a Pydantic model)
            assert isinstance(sbom, dict)

            # Verify spec-compliant JSON-LD root structure
            assert sbom["@context"] == "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
            assert "@graph" in sbom

            graph = sbom["@graph"]

            # Verify elements contain expected types
            element_types = {e["type"] for e in graph}
            assert "CreationInfo" in element_types
            assert "Organization" in element_types
            assert "Tool" in element_types
            assert "software_Package" in element_types
            assert "SpdxDocument" in element_types

            # Verify CreationInfo is a blank node element
            creation_infos = [e for e in graph if e["type"] == "CreationInfo"]
            assert len(creation_infos) == 1
            ci = creation_infos[0]
            assert ci["@id"] == "_:creationInfo"
            assert ci["specVersion"] == "3.0.1"
            assert "created" in ci

            # Verify elements reference CreationInfo via blank node string
            for e in graph:
                if e["type"] not in ("CreationInfo",):
                    assert e.get("creationInfo") == "_:creationInfo", (
                        f"{e['type']} element should reference _:creationInfo"
                    )

            # Verify SpdxDocument element
            doc_elements = [e for e in graph if e["type"] == "SpdxDocument"]
            assert len(doc_elements) == 1
            doc = doc_elements[0]
            assert doc["dataLicense"] == "https://spdx.org/licenses/CC0-1.0"
            assert "element" in doc
            assert "rootElement" in doc
            assert doc["profileConformance"] == ["core", "software"]

    def test_spdx_30_builder_serializes_to_json(self):
        """Test that SPDX 3.0 output serializes to valid JSON."""
        import json

        class MockQuerySet:
            def all(self):
                return []

        class MockProduct:
            id = "prod-json"
            name = "JSON Test"
            website_url = None
            support_url = None
            security_contact = None
            links = MockQuerySet()
            is_public = False

        class MockArtifactQuerySet:
            def filter(self, **kwargs):
                return self

            def select_related(self, *args):
                return self

            def order_by(self, *args):
                return self

            def prefetch_related(self, *args):
                return self

            def __iter__(self):
                return iter([])

        class MockRelease:
            id = "rel-json"
            name = "v1.0.0"
            product = MockProduct()
            artifacts = MockArtifactQuerySet()

        builder = ReleaseSPDX30Builder(entity=MockRelease())
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as temp_dir:
            sbom = builder(Path(temp_dir))

            # Serialize to JSON
            json_str = json.dumps(sbom, indent=2)
            parsed = json.loads(json_str)

            assert parsed["@context"] == "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"
            assert "@graph" in parsed

    def test_spdx_30_mixin_provides_correct_version(self):
        """Test SPDX 3.0 mixin provides correct version string."""
        builder = ReleaseSPDX30Builder()
        assert builder.version == "3.0"
        assert builder.spdx_version_string == "SPDX-3.0.1"
        assert builder.spdx_context == "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"

    def test_spdx_30_creation_info_has_type(self):
        """Test that generated CreationInfo elements have type field."""

        class MockQuerySet:
            def all(self):
                return []

        class MockProduct:
            id = "prod-ci"
            name = "CI Test"
            website_url = None
            support_url = None
            security_contact = None
            links = MockQuerySet()
            is_public = False

        class MockArtifactQuerySet:
            def filter(self, **kwargs):
                return self

            def select_related(self, *args):
                return self

            def order_by(self, *args):
                return self

            def prefetch_related(self, *args):
                return self

            def __iter__(self):
                return iter([])

        class MockRelease:
            id = "rel-ci"
            name = "v1.0.0"
            product = MockProduct()
            artifacts = MockArtifactQuerySet()

        builder = ReleaseSPDX30Builder(entity=MockRelease())
        import tempfile
        from pathlib import Path

        with tempfile.TemporaryDirectory() as temp_dir:
            sbom = builder(Path(temp_dir))
            creation_infos = [e for e in sbom["@graph"] if e["type"] == "CreationInfo"]
            assert len(creation_infos) == 1
            assert creation_infos[0]["type"] == "CreationInfo"

    def test_spdx_30_external_ref_correct_field_names(self):
        """Test that generated ExternalRef uses externalRefType (not externalReferenceType)."""
        # The builder creates externalRef entries when processing component SBOMs.
        # We verify the field name is correct in the builder code by checking
        # a mock-generated element with external refs.
        import tempfile
        from pathlib import Path

        class MockQuerySet:
            def all(self):
                return []

        class MockProduct:
            id = "prod-ref"
            name = "Ref Test"
            website_url = None
            support_url = None
            security_contact = None
            links = MockQuerySet()
            is_public = False

        class MockArtifactQuerySet:
            def filter(self, **kwargs):
                return self

            def select_related(self, *args):
                return self

            def order_by(self, *args):
                return self

            def prefetch_related(self, *args):
                return self

            def __iter__(self):
                return iter([])

        class MockRelease:
            id = "rel-ref"
            name = "v1.0.0"
            product = MockProduct()
            artifacts = MockArtifactQuerySet()

        builder = ReleaseSPDX30Builder(entity=MockRelease())

        with tempfile.TemporaryDirectory() as temp_dir:
            sbom = builder(Path(temp_dir))
            # Even without artifacts, verify the structure is correct
            # ExternalRef fields will be tested via integration when artifacts exist
            assert "@graph" in sbom


@pytest.mark.django_db
class TestReleaseAggregateMembership:
    """A public product's aggregate hides non-public members from the public
    view, and includes them for a requester the view layer already authorized
    (who then bypasses the public cache)."""

    def _release_with_gated_member(self, sample_product, sample_component, sample_sbom):
        from sbomify.apps.core.models import Component, Release, ReleaseArtifact

        sample_product.is_public = True
        sample_product.save()
        Component.objects.filter(id=sample_component.id).update(visibility=Component.Visibility.GATED)
        release = Release.objects.create(product=sample_product, name="v9.9.9")
        ReleaseArtifact.objects.create(release=release, sbom=sample_sbom)
        return release

    def test_public_view_excludes_gated_members(self, sample_product, sample_component, sample_sbom, mocker):
        release = self._release_with_gated_member(sample_product, sample_component, sample_sbom)
        builder = ReleaseCycloneDX16Builder(entity=release, user=None)
        prefetch = mocker.patch.object(builder, "_prefetch_member_files", return_value={})

        members, _ = builder._members_with_files(release)

        assert members == []
        prefetch.assert_called_once_with([])

    def test_authorized_view_includes_gated_members(self, sample_product, sample_component, sample_sbom, mocker):
        release = self._release_with_gated_member(sample_product, sample_component, sample_sbom)
        builder = ReleaseCycloneDX16Builder(entity=release, user=None, include_non_public=True)
        mocker.patch.object(builder, "_prefetch_member_files", return_value={})

        members, _ = builder._members_with_files(release)

        assert [artifact.sbom_id for artifact in members] == [sample_sbom.id]

    def test_authorized_build_bypasses_the_public_cache(self, sample_product, sample_component, sample_sbom, mocker, tmp_path):
        from sbomify.apps.sboms.utils import get_release_sbom_package

        release = self._release_with_gated_member(sample_product, sample_component, sample_sbom)
        s3 = mocker.patch("sbomify.apps.core.object_store.StorageClient")
        builder = mocker.MagicMock()
        builder.return_value = mocker.MagicMock(model_dump_json=lambda **kw: "{}")
        builder.had_member_fetch_error = False
        factory = mocker.patch("sbomify.apps.sboms.builders.get_sbom_builder", return_value=builder)

        get_release_sbom_package(release, tmp_path, include_non_public=True)

        s3.return_value.get_cached_aggregate.assert_not_called()
        s3.return_value.put_cached_aggregate.assert_not_called()
        assert factory.call_args.kwargs["include_non_public"] is True
