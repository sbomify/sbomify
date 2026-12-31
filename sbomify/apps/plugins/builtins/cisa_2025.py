"""CISA 2025 Minimum Elements compliance plugin.

This plugin validates SBOMs against the CISA Minimum Elements for a Software
Bill of Materials as defined in the August 2025 public comment draft.

CISA finalized the standard in July 2026 with a different element set, which
``cisa_2026.py`` scores. This plugin deliberately stays as the August 2025 draft:
a regulation or an attestation can pin a specific version of the elements,
so superseding a version does not retire it.

Standard Reference:
    - Name: CISA 2025 Minimum Elements for a Software Bill of Materials (SBOM)
    - Version: 2025-08 (August 2025 Public Comment Draft)
    - Official URL: https://www.cisa.gov/sites/default/files/2025-08/2025_CISA_SBOM_Minimum_Elements.pdf
    - Status: PUBLIC COMMENT DRAFT (Pre-decisional)

sbomify Compliance Guide:
    - Overview: https://sbomify.com/compliance/cisa-minimum-elements/
    - Schema Crosswalk: https://sbomify.com/compliance/schema-crosswalk/
    - CISA Framing: https://sbomify.com/compliance/cisa-framing/

The eleven CISA 2025 minimum data fields are:
    1. SBOM Author - Name of entity that creates the SBOM data for this component
    2. Software Producer - Name of entity that creates, defines, and identifies components
       (replaces NTIA "Supplier Name")
    3. Component Name - Name assigned by the Software Producer to a software component
    4. Component Version - Identifier used to specify a change from previous version
    5. Software Identifiers - At least one identifier for component lookup (PURL, CPE preferred)
    6. Component Hash (NEW) - Cryptographic hash value of the software component
    7. License (NEW) - License(s) under which the software component is made available
    8. Dependency Relationship - Relationship between software components
    9. Tool Name (NEW) - Name of tool(s) used by SBOM Author to generate the SBOM
    10. Timestamp - Date and time of SBOM data assembly (ISO 8601)
    11. Generation Context (NEW) - Software lifecycle phase (before build, build, after build)

Key differences from NTIA 2021:
    - 4 new required elements: Component Hash, License, Tool Name, Generation Context
    - Software Producer replaces Supplier Name
    - Software Identifiers requires at least one (not optional)
    - Stricter timestamp validation (ISO 8601 enforced)

Generation Context recognition:
    - CycloneDX: metadata.lifecycles[].phase is the authoritative path
      (see https://cyclonedx.org/guides/sbom/lifecycle_phases/).
      A property fallback in metadata.properties is also accepted.
      The sanctioned fallback property name is 'internal:sbom:generationContext'
      (under the taxonomy-registered 'internal' namespace). The legacy
      'cdx:sbom:generationContext' name is still accepted for backward
      compatibility, but it is not part of the CycloneDX property
      taxonomy; new data should use one of the sanctioned paths.
    - SPDX 2.3: recognised via creationInfo.comment, the top-level
      DocumentComment, or an OTHER annotation describing the document.
      Per SPDX 2.3 §12, a top-level annotation with spdxElementId pointing
      at a specific package describes that package — not the SBOM — so
      such annotations do NOT satisfy the document-level Generation
      Context check.
"""

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sbomify.apps.plugins.builtins._components import (
    cyclonedx_components,
    fail_when_nothing_is_listed,
    files_beside_components,
)
from sbomify.apps.plugins.builtins._spdx3_helpers import (
    extract_spdx3_elements,
    extract_spdx3_licenses,
    get_spdx3_creation_info_fields,
    get_spdx3_package_fields,
    has_spdx3_package_license,
    has_spdx3_supplier,
    is_spdx3,
    spdx3_licensed_elements,
)
from sbomify.apps.plugins.builtins._spdx_shared import (
    SPDX2_IDENTIFIER_TYPES,
    iter_spdx3_elements,
    spdx2_annotation_targets_document,
    spdx2_authors,
    spdx2_reference_type,
    spdx2_root_spdxid,
    spdx2_yocto_source_downloads,
    spdx3_annotation_subject_matches,
    spdx3_document_subjects,
)
from sbomify.apps.plugins.sdk.base import AssessmentPlugin, SBOMContext
from sbomify.apps.plugins.sdk.enums import AssessmentCategory
from sbomify.apps.plugins.sdk.results import (
    AssessmentResult,
    AssessmentSummary,
    Finding,
    PluginMetadata,
)
from sbomify.logging import getLogger

logger = getLogger(__name__)


# Valid generation context values
# CISA defines: "before build, during build, after build"
# CycloneDX lifecycle phases: design, pre-build, build, post-build, operations,
#   discovery, decommission
# We also accept common synonyms used in tooling:
#   - "source" = before_build (source code analysis)
#   - "analyzed" = post_build (binary analysis)
GENERATION_CONTEXT_VALUES = {
    # CISA's own words, in the spellings documents use for them. The draft
    # writes "before build, build, after build"; tooling writes the same
    # phases with underscores, and "post build" for the last one.
    "before build",
    "before_build",
    "during build",
    "during_build",
    "build",
    "after build",
    "after_build",
    "post build",
    "post_build",
    # CycloneDX lifecycle phases (hyphen format)
    "design",
    "pre-build",
    "post-build",
    "operations",
    "discovery",
    "decommission",
    # Common synonyms
    "source",  # equivalent to before_build/pre-build
    "analyzed",  # equivalent to post_build/post-build
}


def _states_generation_context(text: str) -> bool:
    """Whether the text names a lifecycle phase as a phrase rather than inside a word.

    Matched as substrings, "build" was found in "rebuild" and "debuild",
    "source" in "resource" and "operations" in "cooperations", so a comment
    mentioning any of them scored as a stated phase. The lookarounds are on
    word characters rather than ``\b`` because several of the phrases end in a
    hyphen-joined word of their own.
    """
    lowered = text.lower()
    return any(re.search(rf"(?<!\w){re.escape(value)}(?!\w)", lowered) for value in GENERATION_CONTEXT_VALUES)


class CISA2025MinimumElementsPlugin(AssessmentPlugin):
    """CISA 2025 Minimum Elements compliance plugin (PUBLIC COMMENT DRAFT).

    This plugin checks SBOMs for compliance with the eleven minimum data fields
    defined in the CISA August 2025 public comment draft. It supports both SPDX
    and CycloneDX formats.

    The 2026 elements replaced this draft, and ``cisa_2026.py`` scores those. Both
    ship, because a buyer or a regulation can ask for this version by name.

    Attributes:
        VERSION: Plugin version (semantic versioning).
        STANDARD_NAME: Official name of the standard being checked.
        STANDARD_VERSION: Version identifier of the standard (YYYY-MM format).
        STANDARD_URL: Official URL to the standard documentation.

    Example:
        >>> plugin = CISA2025MinimumElementsPlugin()
        >>> result = plugin.assess("sbom123", Path("/tmp/sbom.json"))
        >>> print(f"Compliant: {result.summary.fail_count == 0}")
    """

    VERSION = "1.2.0"
    STANDARD_NAME = "CISA 2025 Minimum Elements for a Software Bill of Materials (SBOM) - Public Comment Draft"
    STANDARD_VERSION = "2025-08-draft"  # August 2025 public comment draft
    STANDARD_URL = "https://www.cisa.gov/sites/default/files/2025-08/2025_CISA_SBOM_Minimum_Elements.pdf"

    # Finding IDs for each CISA element (prefixed with standard version)
    FINDING_IDS = {
        "sbom_author": "cisa-2025:sbom-author",
        "software_producer": "cisa-2025:software-producer",
        "component_name": "cisa-2025:component-name",
        "component_version": "cisa-2025:component-version",
        "software_identifiers": "cisa-2025:software-identifiers",
        "component_hash": "cisa-2025:component-hash",
        "license": "cisa-2025:license",
        "dependency_relationship": "cisa-2025:dependency-relationship",
        "tool_name": "cisa-2025:tool-name",
        "timestamp": "cisa-2025:timestamp",
        "generation_context": "cisa-2025:generation-context",
    }

    #: The fields asked of each component, as against those of the document.
    COMPONENT_ELEMENTS = (
        "software_producer",
        "component_name",
        "component_version",
        "software_identifiers",
        "component_hash",
        "license",
    )

    # Human-readable titles for findings
    FINDING_TITLES = {
        "sbom_author": "SBOM Author",
        "software_producer": "Software Producer",
        "component_name": "Component Name",
        "component_version": "Component Version",
        "software_identifiers": "Software Identifiers",
        "component_hash": "Component Hash",
        "license": "License",
        "dependency_relationship": "Dependency Relationship",
        "tool_name": "Tool Name",
        "timestamp": "Timestamp",
        "generation_context": "Generation Context",
    }

    # Descriptions for each element per CISA 2025 standard
    FINDING_DESCRIPTIONS = {
        "sbom_author": "Name of entity that creates the SBOM data for this component",
        "software_producer": "Name of entity that creates, defines, and identifies components",
        "component_name": "Name assigned by the Software Producer to a software component",
        "component_version": "Identifier used by Software Producer to specify a change from previous version",
        "software_identifiers": "At least one identifier for component lookup (PURL, CPE preferred)",
        "component_hash": "Cryptographic hash value generated from the software component",
        "license": "License(s) under which the software component is made available",
        "dependency_relationship": "Relationship between software components (includes/derived from)",
        "tool_name": "Name of tool(s) used by SBOM Author to generate the SBOM",
        "timestamp": "Record of date and time of SBOM data assembly (ISO 8601)",
        "generation_context": "Software lifecycle phase at SBOM generation (before build, build, after build)",
    }

    def get_metadata(self) -> PluginMetadata:
        """Return plugin metadata.

        Returns:
            PluginMetadata with name, version, and category.
        """
        return PluginMetadata(
            name="cisa-minimum-elements-2025",
            version=self.VERSION,
            category=AssessmentCategory.COMPLIANCE,
            supported_bom_types=["sbom"],
        )

    def assess(
        self,
        sbom_id: str,
        sbom_path: Path,
        dependency_status: dict[str, Any] | None = None,
        context: SBOMContext | None = None,
    ) -> AssessmentResult:
        """Run CISA 2025 Minimum Elements compliance check against the SBOM.

        Args:
            sbom_id: The SBOM's primary key (for logging/reference).
            sbom_path: Path to the SBOM file on disk.
            dependency_status: Not used by this plugin.
            context: Optional SBOMContext with pre-computed metadata (unused).

        Returns:
            AssessmentResult with findings for each of the 11 CISA elements.
        """
        logger.info(f"[CISA-2025] Starting compliance check for SBOM {sbom_id}")

        # Read and parse the SBOM
        try:
            sbom_data = json.loads(sbom_path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as e:
            logger.error(f"[CISA-2025] Failed to parse SBOM JSON: {e}")
            return self._create_error_result(f"Invalid JSON format: {e}")
        except Exception as e:
            logger.error(f"[CISA-2025] Failed to read SBOM file: {e}")
            return self._create_error_result(f"Failed to read SBOM: {e}")

        # Detect format and validate
        sbom_format = self._detect_format(sbom_data)
        if sbom_format == "spdx3":
            findings = self._validate_spdx3(sbom_data)
        elif sbom_format == "spdx":
            findings = self._validate_spdx(sbom_data)
        elif sbom_format == "cyclonedx":
            findings = self._validate_cyclonedx(sbom_data)
        else:
            logger.warning(f"[CISA-2025] Unknown SBOM format for {sbom_id}")
            return self._create_error_result("Unable to detect SBOM format (expected SPDX or CycloneDX)")

        # Calculate summary
        pass_count = sum(1 for f in findings if f.status == "pass")
        fail_count = sum(1 for f in findings if f.status == "fail")

        summary = AssessmentSummary(
            total_findings=len(findings),
            pass_count=pass_count,
            fail_count=fail_count,
            warning_count=0,
            error_count=0,
        )

        logger.info(f"[CISA-2025] Completed compliance check for SBOM {sbom_id}: {pass_count} pass, {fail_count} fail")

        return AssessmentResult(
            plugin_name="cisa-minimum-elements-2025",
            plugin_version=self.VERSION,
            category=AssessmentCategory.COMPLIANCE.value,
            assessed_at=datetime.now(timezone.utc).isoformat(),
            summary=summary,
            findings=findings,
            metadata={
                "standard_name": self.STANDARD_NAME,
                "standard_version": self.STANDARD_VERSION,
                "standard_url": self.STANDARD_URL,
                "standard_status": "public_comment_draft",
                "sbom_format": sbom_format,
            },
        )

    def _detect_format(self, sbom_data: dict[str, Any]) -> str:
        """Detect SBOM format from the data.

        Args:
            sbom_data: Parsed SBOM dictionary.

        Returns:
            Format string: "spdx", "spdx3", "cyclonedx", or "unknown".
        """
        if is_spdx3(sbom_data):
            return "spdx3"
        elif "spdxVersion" in sbom_data:
            return "spdx"
        elif isinstance(sbom_data.get("bomFormat"), str) and sbom_data["bomFormat"].lower() == "cyclonedx":
            return "cyclonedx"
        elif "specVersion" in sbom_data and "components" in sbom_data:
            # CycloneDX without explicit bomFormat
            return "cyclonedx"
        return "unknown"

    def _validate_spdx(self, data: dict[str, Any]) -> list[Finding]:
        """Validate SPDX format SBOM against CISA 2025 minimum elements.

        Args:
            data: Parsed SPDX SBOM dictionary.

        Returns:
            List of findings for each CISA element.
        """
        findings: list[Finding] = []
        packages = data.get("packages") or []
        if not isinstance(packages, list):
            packages = []
        packages = [p for p in packages if isinstance(p, dict)]
        relationships = data.get("relationships") or []
        if not isinstance(relationships, list):
            relationships = []
        creation_info = data.get("creationInfo") or {}
        if not isinstance(creation_info, dict):
            creation_info = {}

        # Track element-level failures across all packages
        producer_failures: list[str] = []
        component_name_failures: list[str] = []
        version_failures: list[str] = []
        identifier_failures: list[str] = []
        hash_failures: list[str] = []
        license_failures: list[str] = []

        # Packages whose SPDXID signals they are file entries (not software
        # packages) are skipped from per-component checks other than Name.
        # Parity with BSI and with the CDX file-type skip.
        files = files_beside_components(data, packages)

        source_downloads = spdx2_yocto_source_downloads(data)

        # Check each package for required elements
        for i, package in enumerate(packages):
            package_name = package.get("name", f"Package {i + 1}")

            # 3. Component name — applies to every entry including file pkgs.
            if not package.get("name"):
                component_name_failures.append(f"Package at index {i}")

            if i in files:
                continue

            # 2. Software Producer (was Supplier Name)
            if not package.get("supplier"):
                producer_failures.append(package_name)

            # 4. Component Version
            if not package.get("versionInfo"):
                version_failures.append(package_name)

            # 5. Software Identifiers (at least one required)
            # The type is read bare, so the full IRI that SPDX 2.x also allows
            # counts as the same identifier. Yocto writes only the IRI.
            purl = package.get("purl")
            external_refs = package.get("externalRefs")
            if not isinstance(external_refs, list):
                external_refs = []
            has_identifier = (isinstance(purl, str) and bool(purl)) or any(
                spdx2_reference_type(ref) in SPDX2_IDENTIFIER_TYPES for ref in external_refs
            )
            if not has_identifier and str(package.get("SPDXID") or "") not in source_downloads:
                identifier_failures.append(package_name)

            # 6. Component Hash (NEW - check checksums)
            has_hash = bool(package.get("checksums"))
            if not has_hash:
                hash_failures.append(package_name)

            # 7. License (NEW - check licenseConcluded or licenseDeclared)
            # CISA: "If the SBOM author is not aware of the license information,
            # then the SBOM author should indicate that license information is unknown."
            # NOASSERTION is acceptable as it explicitly indicates unknown license.
            license_concluded = package.get("licenseConcluded", "")
            license_declared = package.get("licenseDeclared", "")
            has_license = bool(license_concluded or license_declared)
            if not has_license:
                license_failures.append(package_name)

        # Create findings for per-package elements

        # 2. Software Producer
        findings.append(
            self._create_finding(
                "software_producer",
                status="fail" if producer_failures else "pass",
                details=f"Missing for: {', '.join(producer_failures)}" if producer_failures else None,
                remediation="Add supplier field to packages. Use 'Organization: <name>' format.",
            )
        )

        # 3. Component Name
        findings.append(
            self._create_finding(
                "component_name",
                status="fail" if component_name_failures else "pass",
                details=f"Missing for: {', '.join(component_name_failures)}" if component_name_failures else None,
                remediation="Add name field to all packages.",
            )
        )

        # 4. Component Version
        findings.append(
            self._create_finding(
                "component_version",
                status="fail" if version_failures else "pass",
                details=f"Missing for: {', '.join(version_failures)}" if version_failures else None,
                remediation="Add versionInfo field. Use file creation date if version is unknown.",
            )
        )

        # 5. Software Identifiers
        findings.append(
            self._create_finding(
                "software_identifiers",
                status="fail" if identifier_failures else "pass",
                details=f"Missing for: {', '.join(identifier_failures)}" if identifier_failures else None,
                remediation="Add externalRefs with at least one identifier (PURL or CPE preferred).",
            )
        )

        # 6. Component Hash (NEW)
        findings.append(
            self._create_finding(
                "component_hash",
                status="fail" if hash_failures else "pass",
                details=f"Missing for: {', '.join(hash_failures)}" if hash_failures else None,
                remediation="Add checksums field with cryptographic hash (SHA-256 recommended).",
            )
        )

        # 7. License (NEW)
        findings.append(
            self._create_finding(
                "license",
                status="fail" if license_failures else "pass",
                details=f"Missing for: {', '.join(license_failures)}" if license_failures else None,
                remediation="Add licenseConcluded or licenseDeclared field with SPDX license expression.",
            )
        )

        # 8. Dependency relationships (document-level)
        has_dependencies = any(
            isinstance(rel, dict)
            and isinstance(rel.get("relationshipType"), str)
            and rel["relationshipType"].upper() in ("DEPENDS_ON", "CONTAINS", "DESCENDANT_OF")
            for rel in relationships
        )
        findings.append(
            self._create_finding(
                "dependency_relationship",
                status="pass" if has_dependencies else "fail",
                details=None if has_dependencies else "No DEPENDS_ON, CONTAINS, or DESCENDANT_OF relationships found",
                remediation="Add relationships section with DEPENDS_ON, CONTAINS, or DESCENDANT_OF relationships.",
            )
        )

        # 1. SBOM Author (document-level)
        # A malformed document must be scored, not crashed on: a bare string
        # here iterates as characters, and a non-string entry has no
        # ``startswith`` for the tool check below to call.
        raw_creators = creation_info.get("creators", [])
        creators = [entry for entry in raw_creators if isinstance(entry, str)] if isinstance(raw_creators, list) else []
        authors = spdx2_authors(creators)
        findings.append(
            self._create_finding(
                "sbom_author",
                status="pass" if authors else "fail",
                details=None if authors else "creationInfo.creators names no Person or Organization",
                remediation='Add "Organization: Acme Inc" or "Person: Jane Doe" to creationInfo.creators. '
                "A Tool entry names the tool, not the author.",
            )
        )

        # 9. Tool Name (NEW - document-level, check for Tool: entries)
        tool_entries = [c for c in creators if c.startswith("Tool:")]
        findings.append(
            self._create_finding(
                "tool_name",
                status="pass" if tool_entries else "fail",
                details=None if tool_entries else "No Tool entries found in creators",
                remediation="Add 'Tool: <tool-name>' entry in creationInfo.creators.",
            )
        )

        # 10. Timestamp (document-level)
        timestamp = creation_info.get("created")
        timestamp_valid = self._validate_timestamp(timestamp)
        findings.append(
            self._create_finding(
                "timestamp",
                status="pass" if timestamp_valid else "fail",
                details=None
                if timestamp_valid
                else ("Missing timestamp" if not timestamp else "Invalid ISO-8601 format"),
                remediation="Add created field in creationInfo with ISO-8601 timestamp.",
            )
        )

        # 11. Generation Context (NEW - check comments and annotations)
        has_generation_context = self._spdx_has_generation_context(data)
        findings.append(
            self._create_finding(
                "generation_context",
                status="pass" if has_generation_context else "fail",
                details=None if has_generation_context else "No generation context found",
                remediation=(
                    "Add generation context in creationInfo.comment (CreatorComment) or "
                    "document-level comment (DocumentComment) with lifecycle phase "
                    "(e.g., 'build', 'pre-build', 'post-build'). Alternatively, add "
                    "annotation with 'cisa:generationContext=<context>'."
                ),
            )
        )

        return fail_when_nothing_is_listed(findings, packages, self.COMPONENT_ELEMENTS, "package")

    def _spdx_has_generation_context(self, data: dict[str, Any]) -> bool:
        """Check if SPDX document has generation context information.

        Checks (per https://sbomify.com/compliance/schema-crosswalk/):
        - creationInfo.comment (CreatorComment)
        - document-level comment (DocumentComment)
        - document-level annotations with cisa:generationContext (scoped
          to the document/DESCRIBES root via spdxElementId)

        Args:
            data: Full SPDX document dictionary.

        Returns:
            True if valid generation context found.
        """
        # Check CreatorComment (creationInfo.comment). Malformed SBOMs can
        # emit null / non-string comment fields, so coerce defensively before
        # calling .lower() — otherwise a crafted SBOM would crash the whole
        # assessment instead of producing a clean "fail" finding.
        creation_info = data.get("creationInfo") or {}
        if isinstance(creation_info, dict):
            creator_comment_raw = creation_info.get("comment", "")
            if isinstance(creator_comment_raw, str):
                if _states_generation_context(creator_comment_raw):
                    return True

        # Check DocumentComment (document-level comment)
        document_comment_raw = data.get("comment", "")
        if isinstance(document_comment_raw, str):
            if _states_generation_context(document_comment_raw):
                return True

        # Document-level annotations with explicit cisa:generationContext.
        # Per SPDX 2.3 §12, only consider annotations whose spdxElementId
        # points at the document or its DESCRIBES target — annotations
        # targeting specific packages describe those packages, not the BOM.
        root_spdxid = spdx2_root_spdxid(data)
        annotations = data.get("annotations")
        if not isinstance(annotations, list):
            logger.debug(
                "SPDX 2.x annotations has unexpected type %s; skipping generation-context scan",
                type(annotations).__name__,
            )
            return False
        for annotation in annotations:
            if not isinstance(annotation, dict):
                continue
            if annotation.get("annotationType") != "OTHER":
                continue
            if not spdx2_annotation_targets_document(annotation, root_spdxid):
                continue
            comment = annotation.get("comment", "")
            if not isinstance(comment, str):
                continue
            if "cisa:generationContext=" in comment:
                for part in comment.split():
                    if part.startswith("cisa:generationContext="):
                        context = part.split("=", 1)[1].lower().strip()
                        if context in GENERATION_CONTEXT_VALUES:
                            return True

        return False

    def _validate_spdx3(self, data: dict[str, Any]) -> list[Finding]:
        """Validate SPDX 3.0 format SBOM against CISA 2025 minimum elements.

        Args:
            data: Parsed SPDX 3.0 SBOM dictionary.

        Returns:
            List of findings for each CISA element.
        """
        findings: list[Finding] = []
        creation_info, packages, relationships, persons_orgs, tools = extract_spdx3_elements(data)
        licensed = spdx3_licensed_elements(relationships, extract_spdx3_licenses(data))
        ci_fields = get_spdx3_creation_info_fields(creation_info, persons_orgs, tools)

        # Track element-level failures across all packages
        producer_failures: list[str] = []
        component_name_failures: list[str] = []
        version_failures: list[str] = []
        identifier_failures: list[str] = []
        hash_failures: list[str] = []
        license_failures: list[str] = []

        for i, package in enumerate(packages):
            pkg_fields = get_spdx3_package_fields(package)
            pkg_name = pkg_fields["name"] or f"Package {i + 1}"

            # 2. Software Producer (originatedBy → Person/Org)
            if not has_spdx3_supplier(pkg_fields["supplier_refs"], persons_orgs):
                producer_failures.append(pkg_name)

            # 3. Component name
            if not pkg_fields["name"]:
                component_name_failures.append(f"Package at index {i}")

            # 4. Component Version
            if not pkg_fields["version"]:
                version_failures.append(pkg_name)

            # 5. Software Identifiers
            if not pkg_fields["has_unique_id"]:
                identifier_failures.append(pkg_name)

            # 6. Component Hash (verifiedUsing)
            if not pkg_fields["has_hash"]:
                hash_failures.append(pkg_name)

            # 7. License. Either relationship states one: hasDeclaredLicense
            # is the producer's own declaration, which is what the element
            # asks for, and hasConcludedLicense is the author's determination.
            # The relationship must also resolve to a licensing element, since
            # an edge pointing at nothing carries no licence.
            if not any(
                has_spdx3_package_license(package, licensed, kind)
                for kind in ("hasDeclaredLicense", "hasConcludedLicense")
            ):
                license_failures.append(pkg_name)

        # 2. Software Producer
        findings.append(
            self._create_finding(
                "software_producer",
                status="fail" if producer_failures else "pass",
                details=f"Missing for: {', '.join(producer_failures)}" if producer_failures else None,
                remediation="Add originatedBy reference to Person/Organization element.",
            )
        )

        # 3. Component Name
        findings.append(
            self._create_finding(
                "component_name",
                status="fail" if component_name_failures else "pass",
                details=f"Missing for: {', '.join(component_name_failures)}" if component_name_failures else None,
                remediation="Add name field to all software_Package elements.",
            )
        )

        # 4. Component Version
        findings.append(
            self._create_finding(
                "component_version",
                status="fail" if version_failures else "pass",
                details=f"Missing for: {', '.join(version_failures)}" if version_failures else None,
                remediation="Add software_packageVersion field to packages.",
            )
        )

        # 5. Software Identifiers
        findings.append(
            self._create_finding(
                "software_identifiers",
                status="fail" if identifier_failures else "pass",
                details=f"Missing for: {', '.join(identifier_failures)}" if identifier_failures else None,
                remediation=(
                    "Add software_packageUrl to each package, or an externalIdentifier "
                    "of type packageUrl, cpe23 or swid."
                ),
            )
        )

        # 6. Component Hash
        findings.append(
            self._create_finding(
                "component_hash",
                status="fail" if hash_failures else "pass",
                details=f"Missing for: {', '.join(hash_failures)}" if hash_failures else None,
                remediation="Add verifiedUsing with Hash element to packages.",
            )
        )

        # 7. License
        findings.append(
            self._create_finding(
                "license",
                status="fail" if license_failures else "pass",
                details=f"Missing for: {', '.join(license_failures)}" if license_failures else None,
                remediation="Add a hasDeclaredLicense or hasConcludedLicense Relationship "
                "pointing at a LicenseExpression element.",
            )
        )

        # 8. Dependency relationships
        has_dependencies = any(
            isinstance(rel, dict)
            and isinstance(rel.get("relationshipType"), str)
            and rel["relationshipType"] in ("dependsOn", "contains", "descendantOf")
            for rel in relationships
        )
        findings.append(
            self._create_finding(
                "dependency_relationship",
                status="pass" if has_dependencies else "fail",
                details=None if has_dependencies else "No dependsOn, contains, or descendantOf relationships found",
                remediation="Add Relationship elements with dependsOn, contains, or descendantOf.",
            )
        )

        # 1. SBOM Author (createdBy → Person/Org)
        findings.append(
            self._create_finding(
                "sbom_author",
                status="pass" if ci_fields["creators"] else "fail",
                details=None if ci_fields["creators"] else "No creators found in CreationInfo.createdBy",
                remediation="Add createdBy reference to Person/Organization element in CreationInfo.",
            )
        )

        # 9. Tool Name (createdUsing → Tool elements)
        findings.append(
            self._create_finding(
                "tool_name",
                status="pass" if ci_fields["tool_entries"] else "fail",
                details=None if ci_fields["tool_entries"] else "No tools found in CreationInfo.createdUsing",
                remediation="Add createdUsing reference to Tool element in CreationInfo.",
            )
        )

        # 10. Timestamp
        timestamp_valid = self._validate_timestamp(ci_fields["timestamp"])
        findings.append(
            self._create_finding(
                "timestamp",
                status="pass" if timestamp_valid else "fail",
                details=None
                if timestamp_valid
                else ("Missing timestamp" if not ci_fields["timestamp"] else "Invalid ISO-8601 format"),
                remediation="Add created field in CreationInfo with ISO-8601 timestamp.",
            )
        )

        # 11. Generation Context
        has_generation_context = self._spdx3_has_generation_context(data)
        findings.append(
            self._create_finding(
                "generation_context",
                status="pass" if has_generation_context else "fail",
                details=None if has_generation_context else "No generation context found",
                remediation=(
                    "Add generation context in SpdxDocument comment, CreationInfo comment, "
                    "or Annotation element with lifecycle phase."
                ),
            )
        )

        return fail_when_nothing_is_listed(findings, packages, self.COMPONENT_ELEMENTS, "package")

    def _spdx3_has_generation_context(self, data: dict[str, Any]) -> bool:
        """Check if SPDX 3.0 document has generation context information.

        Checks:
        - software_Sbom.software_sbomType — the first-class lifecycle field
          ("build", "source", "deployed", ...), which is how Yocto declares
          it, with no accompanying comment
        - SpdxDocument comment field
        - CreationInfo comment field
        - Annotation elements whose subject is the SpdxDocument or one of
          its rootElements (package-scoped annotations describe those
          packages, not the SBOM; see SPDX 3.0.1 §9 Annotation)

        Args:
            data: Full SPDX 3.0 document dictionary.

        Returns:
            True if valid generation context found.
        """
        # Shared helper returns (doc_ids, root_ids) separately so the
        # annotation-scope filter can treat empty-subject annotations as
        # document-scoped ONLY when at least one rootElement has been
        # declared — mirroring the SPDX 2.x DESCRIBES-target requirement.
        doc_ids, root_ids = spdx3_document_subjects(data)

        for element in iter_spdx3_elements(data):
            elem_type = element.get("type", element.get("@type", ""))
            if not isinstance(elem_type, str):
                continue
            bare_type = elem_type.rsplit("/", 1)[-1]

            # The first-class lifecycle declaration: a software_Sbom element
            # carrying a non-empty sbomType. Exact tail, like the extractor:
            # a type merely containing the words must not match.
            if bare_type in ("software_Sbom", "Sbom"):
                sbom_type = element.get("software_sbomType")
                if isinstance(sbom_type, str) and sbom_type.strip():
                    return True
                if isinstance(sbom_type, list) and any(isinstance(v, str) and v.strip() for v in sbom_type):
                    return True

            # Check SpdxDocument comment
            if bare_type == "SpdxDocument":
                comment_raw = element.get("comment", "")
                if isinstance(comment_raw, str):
                    if _states_generation_context(comment_raw):
                        return True

            # Check CreationInfo comment
            if "CreationInfo" in elem_type:
                comment_raw = element.get("comment", "")
                if isinstance(comment_raw, str):
                    if _states_generation_context(comment_raw):
                        return True

            # Check Annotation elements via the shared subject filter.
            if "Annotation" in elem_type:
                if not spdx3_annotation_subject_matches(element, doc_ids, root_ids):
                    continue
                raw_comment = element.get("statement", element.get("comment", ""))
                if not isinstance(raw_comment, str):
                    continue
                comment = raw_comment.lower()
                if _states_generation_context(raw_comment):
                    return True
                # Check for explicit cisa:generationContext
                if "cisa:generationcontext=" in comment:
                    for part in comment.split():
                        if part.startswith("cisa:generationcontext="):
                            context = part.split("=", 1)[1].strip()
                            if context in GENERATION_CONTEXT_VALUES:
                                return True

        return False

    def _validate_cyclonedx(self, data: dict[str, Any]) -> list[Finding]:
        """Validate CycloneDX format SBOM against CISA 2025 minimum elements.

        Args:
            data: Parsed CycloneDX SBOM dictionary.

        Returns:
            List of findings for each CISA element.
        """
        findings: list[Finding] = []
        components = cyclonedx_components(data)
        files = files_beside_components(data, components)
        dependencies = data.get("dependencies") or []
        if not isinstance(dependencies, list):
            dependencies = []
        dependencies = [d for d in dependencies if isinstance(d, dict)]
        metadata = data.get("metadata") or {}
        if not isinstance(metadata, dict):
            metadata = {}

        # Track element-level failures across all components
        producer_failures: list[str] = []
        component_name_failures: list[str] = []
        version_failures: list[str] = []
        identifier_failures: list[str] = []
        hash_failures: list[str] = []
        license_failures: list[str] = []

        # Check each component for required elements
        for i, component in enumerate(components):
            component_name = component.get("name", f"Component {i + 1}")

            # Skip type=file components (lockfiles, config files, etc.) —
            # they're input metadata, not software packages. The per-component
            # CISA fields (producer, version, identifier, hash, licence) apply
            # to software components only. Parity with the BSI, NTIA, and
            # FDA plugins. Component Name is still checked because a missing
            # name on a file entry is still a data-quality issue.
            is_file_type = i in files

            # 3. Component name (applies to all component types)
            if not component.get("name"):
                component_name_failures.append(f"Component at index {i}")

            if is_file_type:
                continue

            # 2. Software Producer (publisher or supplier.name)
            supplier_field = component.get("supplier")
            supplier = component.get("publisher") or (
                supplier_field.get("name") if isinstance(supplier_field, dict) else None
            )
            if not supplier:
                producer_failures.append(component_name)

            # 4. Component Version
            if not component.get("version"):
                version_failures.append(component_name)

            # 5. Software Identifiers (at least one required - purl, cpe, swid)
            has_identifier = bool(component.get("purl") or component.get("cpe") or component.get("swid"))
            if not has_identifier:
                identifier_failures.append(component_name)

            # 6. Component Hash (NEW)
            has_hash = bool(component.get("hashes"))
            if not has_hash:
                hash_failures.append(component_name)

            # 7. License (NEW)
            licenses = component.get("licenses", [])
            has_license = bool(licenses)
            if not has_license:
                license_failures.append(component_name)

        # Create findings for per-component elements

        # 2. Software Producer
        findings.append(
            self._create_finding(
                "software_producer",
                status="fail" if producer_failures else "pass",
                details=f"Missing for: {', '.join(producer_failures)}" if producer_failures else None,
                remediation="Add publisher field or supplier.name to components.",
            )
        )

        # 3. Component Name
        findings.append(
            self._create_finding(
                "component_name",
                status="fail" if component_name_failures else "pass",
                details=f"Missing for: {', '.join(component_name_failures)}" if component_name_failures else None,
                remediation="Add name field to all components.",
            )
        )

        # 4. Component Version
        findings.append(
            self._create_finding(
                "component_version",
                status="fail" if version_failures else "pass",
                details=f"Missing for: {', '.join(version_failures)}" if version_failures else None,
                remediation="Add version field. Use file creation date if version is unknown.",
            )
        )

        # 5. Software Identifiers
        findings.append(
            self._create_finding(
                "software_identifiers",
                status="fail" if identifier_failures else "pass",
                details=f"Missing for: {', '.join(identifier_failures)}" if identifier_failures else None,
                remediation="Add at least one identifier: purl (preferred), cpe, or swid.",
            )
        )

        # 6. Component Hash (NEW)
        findings.append(
            self._create_finding(
                "component_hash",
                status="fail" if hash_failures else "pass",
                details=f"Missing for: {', '.join(hash_failures)}" if hash_failures else None,
                remediation="Add hashes field with cryptographic hash (SHA-256 recommended).",
            )
        )

        # 7. License (NEW)
        findings.append(
            self._create_finding(
                "license",
                status="fail" if license_failures else "pass",
                details=f"Missing for: {', '.join(license_failures)}" if license_failures else None,
                remediation="Add licenses field with license information.",
            )
        )

        # 8. Dependency relationships (document-level)
        has_valid_dependencies = any(dep.get("ref") for dep in dependencies)
        findings.append(
            self._create_finding(
                "dependency_relationship",
                status="pass" if has_valid_dependencies else "fail",
                details=None if has_valid_dependencies else "No valid dependency relationships found",
                remediation="Add dependencies section with dependency relationships.",
            )
        )

        # 1. SBOM author (document-level)
        # NTIA/CISA "Author of SBOM Data" = "the entity that creates the SBOM"
        # Tools are software, not entities - only check metadata.authors
        authors = metadata.get("authors", [])
        has_author = bool(authors)
        findings.append(
            self._create_finding(
                "sbom_author",
                status="pass" if has_author else "fail",
                details=None if has_author else "No authors found in metadata",
                remediation="Add authors field in metadata section with organization or person information.",
            )
        )

        # 9. Tool Name (NEW - document-level)
        # CycloneDX 1.5+ uses tools as array of objects or tools.components
        has_tool = self._cyclonedx_has_tool(metadata)
        findings.append(
            self._create_finding(
                "tool_name",
                status="pass" if has_tool else "fail",
                details=None if has_tool else "No tool information found in metadata",
                remediation="Add tools field in metadata with tool name and version.",
            )
        )

        # 10. Timestamp (document-level)
        timestamp = metadata.get("timestamp")
        timestamp_valid = self._validate_timestamp(timestamp)
        findings.append(
            self._create_finding(
                "timestamp",
                status="pass" if timestamp_valid else "fail",
                details=None
                if timestamp_valid
                else ("Missing timestamp" if not timestamp else "Invalid ISO-8601 format"),
                remediation="Add timestamp field in metadata with ISO-8601 format.",
            )
        )

        # 11. Generation Context (NEW)
        has_generation_context = self._cyclonedx_has_generation_context(metadata)
        findings.append(
            self._create_finding(
                "generation_context",
                status="pass" if has_generation_context else "fail",
                details=None if has_generation_context else "No generation context found in metadata",
                remediation=(
                    "Add metadata.lifecycles[].phase (preferred, CycloneDX-sanctioned) "
                    "with value: design, pre-build, build, post-build, operations, "
                    "discovery, or decommission. Alternatively, add property "
                    "'internal:sbom:generationContext' in metadata.properties. Note: "
                    "the legacy 'cdx:sbom:generationContext' name is still recognized "
                    "for backward compatibility but is deprecated. Unofficial names "
                    "must not be used under the cdx: namespace."
                ),
            )
        )

        return fail_when_nothing_is_listed(findings, components, self.COMPONENT_ELEMENTS)

    def _cyclonedx_has_tool(self, metadata: dict[str, Any]) -> bool:
        """Check if CycloneDX metadata has tool information.

        Supports both CycloneDX 1.4 (tools as array of objects) and
        CycloneDX 1.5+ (tools.components array).

        Args:
            metadata: CycloneDX metadata dictionary.

        Returns:
            True if tool information found.
        """
        tools = metadata.get("tools")
        if isinstance(tools, list):
            # CycloneDX 1.4 format: array of tool objects
            return any(t.get("name") or t.get("vendor") for t in tools if isinstance(t, dict))
        if isinstance(tools, dict):
            # CycloneDX 1.5+ format: tools.components array
            components = tools.get("components")
            if not isinstance(components, list):
                return False
            return any(c.get("name") for c in components if isinstance(c, dict))
        return False

    # Sanctioned property name under the "internal" taxonomy namespace
    # (reserved for private/custom properties). Used as a fallback to
    # metadata.lifecycles[].phase when that field isn't populated.
    _GENERATION_CONTEXT_PROP = "internal:sbom:generationContext"
    # Deprecated name under the reserved cdx: namespace. Kept for backward
    # compatibility with SBOMs emitted by earlier sbomify-action versions;
    # new data should use metadata.lifecycles[].phase or the internal: name.
    # Per the CycloneDX property taxonomy, unofficial names MUST NOT be used
    # under the cdx: namespace. See:
    # https://cyclonedx.github.io/cyclonedx-property-taxonomy/cdx.html
    _LEGACY_GENERATION_CONTEXT_PROP = "cdx:sbom:generationContext"

    def _cyclonedx_has_generation_context(self, metadata: dict[str, Any]) -> bool:
        """Check if CycloneDX metadata has generation context information.

        Primary source (CycloneDX-sanctioned):
            - metadata.lifecycles[].phase

        Fallbacks (metadata.properties[] with name equal to):
            - internal:sbom:generationContext (taxonomy-compliant namespace)
            - cdx:sbom:generationContext (deprecated; kept for backward compat)
        """
        # Primary: metadata.lifecycles[].phase per CycloneDX spec
        # (https://cyclonedx.org/guides/sbom/lifecycle_phases/)
        lifecycles = metadata.get("lifecycles") or []
        if isinstance(lifecycles, list):
            for lifecycle in lifecycles:
                if not isinstance(lifecycle, dict):
                    continue
                phase_raw = lifecycle.get("phase", "")
                if not isinstance(phase_raw, str):
                    continue
                phase = phase_raw.lower().strip()
                if phase in GENERATION_CONTEXT_VALUES:
                    return True

        # Fallback properties
        properties = metadata.get("properties") or []
        if not isinstance(properties, list):
            logger.debug(
                "CycloneDX metadata.properties has unexpected type %s; "
                "skipping property-based generation-context fallback",
                type(properties).__name__,
            )
            return False
        accepted_names = (self._GENERATION_CONTEXT_PROP, self._LEGACY_GENERATION_CONTEXT_PROP)
        for prop in properties:
            if not isinstance(prop, dict):
                continue
            if prop.get("name") in accepted_names:
                value_raw = prop.get("value", "")
                if not isinstance(value_raw, str):
                    continue
                value = value_raw.lower().strip()
                if value in GENERATION_CONTEXT_VALUES:
                    return True

        return False

    def _validate_timestamp(self, timestamp: str | None) -> bool:
        """Validate that a timestamp is in valid ISO-8601 format.

        Args:
            timestamp: Timestamp string to validate.

        Returns:
            True if valid ISO-8601 format, False otherwise.
        """
        if not timestamp:
            return False
        try:
            datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
            return True
        except (ValueError, TypeError):
            return False

    def _create_finding(
        self,
        element: str,
        status: str,
        details: str | None = None,
        remediation: str | None = None,
    ) -> Finding:
        """Create a finding for a CISA element.

        Args:
            element: Element key (e.g., "software_producer").
            status: Status string ("pass" or "fail").
            details: Additional details about the finding.
            remediation: Suggested fix for failures.

        Returns:
            Finding object for the element.
        """
        description = self.FINDING_DESCRIPTIONS[element]
        if details:
            description = f"{description}. {details}"

        return Finding(
            id=self.FINDING_IDS[element],
            title=self.FINDING_TITLES[element],
            description=description,
            status=status,
            severity="info" if status == "pass" else "medium",
            remediation=remediation if status == "fail" else None,
            metadata={
                "standard": "CISA",
                "standard_version": self.STANDARD_VERSION,
                "element": element,
            },
        )

    def _create_error_result(self, error_message: str) -> AssessmentResult:
        """Create an error result when assessment cannot be completed.

        Args:
            error_message: Description of the error.

        Returns:
            AssessmentResult with error finding.
        """
        finding = Finding(
            id="cisa-2025:error",
            title="Assessment Error",
            description=error_message,
            status="error",
            severity="high",
        )

        summary = AssessmentSummary(
            total_findings=1,
            pass_count=0,
            fail_count=0,
            warning_count=0,
            error_count=1,
        )

        return AssessmentResult(
            plugin_name="cisa-minimum-elements-2025",
            plugin_version=self.VERSION,
            category=AssessmentCategory.COMPLIANCE.value,
            assessed_at=datetime.now(timezone.utc).isoformat(),
            summary=summary,
            findings=[finding],
            metadata={
                "standard_name": self.STANDARD_NAME,
                "standard_version": self.STANDARD_VERSION,
                "standard_url": self.STANDARD_URL,
                "standard_status": "public_comment_draft",
                "error": True,
            },
        )
