"""CRA export service — build ZIP package with all compliance artifacts."""

from __future__ import annotations

import hashlib
import json
import logging
import tempfile
import time
import zipfile
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import TYPE_CHECKING, Any

from django.conf import settings as django_settings
from django.core.cache import cache
from django.utils.text import slugify

from sbomify.apps.compliance import audit
from sbomify.apps.compliance.models import (
    CRAExportPackage,
    CRAGeneratedDocument,
)
from sbomify.apps.compliance.services._manufacturer_policy import (
    is_placeholder_manufacturer as _is_placeholder_manufacturer,
)
from sbomify.apps.compliance.services._reference_data import (
    read_harmonised_standards_bytes,
)
from sbomify.apps.compliance.services.document_generation_service import _sanitize
from sbomify.apps.compliance.services.oscal_service import serialize_assessment_results
from sbomify.apps.compliance.services.pdf_service import markdown_to_pdf
from sbomify.apps.compliance.services.sbom_compliance_service import components_with_latest_sbom
from sbomify.apps.core.models import Component
from sbomify.apps.core.object_store import StorageClient
from sbomify.apps.core.services.results import ServiceResult
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.teams.services.contacts import get_manufacturer

if TYPE_CHECKING:
    from sbomify.apps.compliance.models import CRAAssessment
    from sbomify.apps.core.models import User

logger = logging.getLogger(__name__)

# An export gives up on reading files after the first. The second is how long it
# keeps others out if its worker dies, with room for the rest of the work.
_READ_SECONDS = 10 * 60
_LOCK_SECONDS = 15 * 60

# Map document kinds to their paths inside the ZIP
_DOC_PATH_MAP: dict[str, str] = {
    "vdp": "documents/vulnerability-disclosure-policy.md",
    "risk_assessment": "documents/risk-assessment.md",
    "user_instructions": "documents/user-instructions.md",
    "decommissioning_guide": "documents/secure-decommissioning.md",
    "security_txt": "security.txt",
    "early_warning": "article-14/early-warning-template.md",
    "full_notification": "article-14/vulnerability-notification-template.md",
    "final_report": "article-14/final-report-template.md",
    "declaration_of_conformity": "declaration-of-conformity.md",
}

# CRA Annex references for manifest
_DOC_CRA_REF: dict[str, str] = {
    "vdp": "Annex I, Part II, §5-6",
    "risk_assessment": "Annex VII, §3",
    "user_instructions": "Annex II",
    "decommissioning_guide": "Annex I, Part I, §13",
    "security_txt": "RFC 9116 / BSI TR-03183-3",
    "early_warning": "Article 14 (≤24h)",
    "full_notification": "Article 14 (≤72h)",
    "final_report": "Article 14 (≤14d/1mo)",
    "declaration_of_conformity": "Article 28, Annex V",
}

# SBOM format → file extension for ZIP packaging
_FORMAT_EXT_MAP: dict[str, str] = {"cyclonedx": "cdx.json", "spdx": "spdx.json"}

# What sboms/README.md says of a component that has no SBOM here. A document
# component never holds one, so it is not named.
_WITHOUT_SBOM: dict[str, str] = {
    Component.ComponentType.BOM: "**no SBOM**",
    Component.ComponentType.TEA_SUBSCRIPTION: (
        "**no SBOM in this package**. sbomify follows this component on another server, which keeps its files."
    ),
}

# Single source of truth for the bundle's manifest schema version.
# Bump here; the integrity README and the manifest body both read from
# this constant so they can't drift. 1.0 was the original CRA export
# scaffolding; 1.1 added manufacturer.is_placeholder and the integrity
# block; bump to 1.2+ on the next schema change.
_MANIFEST_FORMAT_VERSION = "1.2"

# Human-readable PDF document titles per CRA document kind. Used as
# the ``<title>`` of the rendered PDF (the PDF reader's tab/header)
# and in the worker logs when a render fails so the operator can
# tell which document broke without grepping the manifest. Keyed by
# the ``DocumentKind`` enum (rather than raw string literals) so a
# rename of the choice value gets a hard mypy / typo error here
# instead of silently dropping the entry on a stale string match.
_DOC_PDF_TITLE: dict[CRAGeneratedDocument.DocumentKind, str] = {
    CRAGeneratedDocument.DocumentKind.VDP: "Vulnerability Disclosure Policy",
    CRAGeneratedDocument.DocumentKind.RISK_ASSESSMENT: "CRA Risk Assessment",
    CRAGeneratedDocument.DocumentKind.USER_INSTRUCTIONS: "User Instructions (Annex II)",
    CRAGeneratedDocument.DocumentKind.DECOMMISSIONING_GUIDE: "Secure Decommissioning Guide",
    CRAGeneratedDocument.DocumentKind.EARLY_WARNING: "CRA Article 14 — Early Warning",
    CRAGeneratedDocument.DocumentKind.FULL_NOTIFICATION: "CRA Article 14 — Vulnerability Notification",
    CRAGeneratedDocument.DocumentKind.FINAL_REPORT: "CRA Article 14 — Final Report",
    CRAGeneratedDocument.DocumentKind.DECLARATION_OF_CONFORMITY: "EU Declaration of Conformity",
}


def _integrity_readme(manifest_sha256: str, retain_until: Any) -> str:
    """Human-readable bundle verification guide and retention notice.

    The commands below are tested end-to-end against the real bundle
    layout — running them from the extracted package root (the folder
    named ``cra-package-<product-slug>/`` inside the ZIP) produces
    ``manifest.json: OK`` and ``<path>: OK`` for every file listed in
    the manifest's ``files`` array.
    """
    return (
        "# Bundle Integrity\n\n"
        f"Manifest `format_version` **{_MANIFEST_FORMAT_VERSION}** — changes vs 1.0 (shipped in\n"
        "the initial CRA export scaffolding):\n\n"
        "- `manufacturer.is_placeholder: bool` — flags when the team\n"
        "  profile still carries a stub name. Downstream consumers can\n"
        "  reject bundles where this is `true` to keep invalid DoCs\n"
        "  from being signed (Annex V item 2).\n"
        "- `integrity` block — self-describes the hash algorithm and\n"
        "  the companion files (`metadata/manifest.sha256`,\n"
        "  `metadata/INTEGRITY.md`). Old consumers that read\n"
        "  `format_version: 1.0` should ignore unknown keys.\n"
        "- 1.2 — every Markdown document is now rendered to a sibling\n"
        "  `.pdf` and listed in the manifest beside the `.md` source.\n"
        "  The `.md` remains the source of truth (auditors verify the\n"
        "  hash against the manifest); the `.pdf` is a convenience\n"
        "  rendering for paper-shaped regulatory filings. If the\n"
        "  rendering pipeline was unavailable when the bundle was\n"
        "  built, the `.pdf` entry is simply absent — its omission\n"
        "  is benign.\n\n"
        "This CRA export bundle ships with two integrity primitives:\n\n"
        "- `metadata/manifest.json` — per-file SHA-256 hashes for every "
        "artifact listed in its `files` array. `metadata/manifest.json`, "
        "`metadata/manifest.sha256`, and this `metadata/INTEGRITY.md` are "
        "NOT listed (they are the integrity primitives themselves — "
        "listing them would be circular).\n"
        "- `metadata/manifest.sha256` — SHA-256 of `metadata/manifest.json` "
        "itself, so the manifest cannot be tampered with without "
        "detection.\n\n"
        "## 1. Verifying the manifest\n\n"
        "Run from the extracted bundle root (the `cra-package-<slug>/` "
        "directory inside the ZIP):\n\n"
        "```sh\n"
        "sha256sum -c metadata/manifest.sha256\n"
        "```\n\n"
        "Expected output: `metadata/manifest.json: OK`.\n\n"
        f"Expected digest (from `metadata/manifest.sha256`): `{manifest_sha256}`\n\n"
        "## 2. Verifying every individual artifact\n\n"
        "Again from the extracted bundle root:\n\n"
        "```sh\n"
        'jq -r \'.files[] | "\\(.sha256)  \\(.path | sub("^cra-package-[^/]*/"; ""))"\' \\\n'
        "  metadata/manifest.json | sha256sum -c -\n"
        "```\n\n"
        "Each file in the manifest prints `<path>: OK`. A non-zero exit "
        "code or any `FAILED` entry means the bundle has been modified "
        "since export. The `jq` `sub` expression strips the "
        "`cra-package-<slug>/` prefix so `sha256sum` resolves paths "
        "against the current working directory (the bundle root).\n\n"
        "## 3. Signing the bundle\n\n"
        "sbomify does not sign the bundle and holds no signing key. Sign "
        "the ZIP yourself, keyless, with cosign 3 or later and your own "
        "identity: a person signing in with GitHub, Google or Microsoft, "
        "or a CI workflow signing with its own identity token. Run it "
        "against the ZIP as exported, not the extracted folder:\n\n"
        "```sh\n"
        "cosign sign-blob <bundle>.zip --bundle <bundle>.zip.sigstore.json\n"
        "```\n\n"
        "cosign records the signer's identity and the ZIP's SHA-256 in "
        "Sigstore's public transparency log. The bundle's contents stay "
        "private. Upload the `.sigstore.json` file to sbomify on the "
        "export step so it is kept beside this ZIP.\n\n"
        "A recipient verifies the signature with the identity and OIDC "
        "issuer it was made under:\n\n"
        "```sh\n"
        "cosign verify-blob <bundle>.zip --bundle <bundle>.zip.sigstore.json \\\n"
        "  --certificate-identity <signer> \\\n"
        "  --certificate-oidc-issuer <issuer>\n"
        "```\n\n"
        "It prints `Verified OK`. Get the expected signer and issuer from "
        "the manufacturer, not from these files: whoever can replace the "
        "ZIP can also replace the signature beside it.\n\n"
        "## 4. Retention obligation\n\n"
        "Article 13(15) of Regulation (EU) 2024/2847 requires this evidence "
        "to be kept for ten years from placing the product on the market, or "
        "for the declared support period, whichever is longer.\n\n"
        f"**Keep this bundle until at least {retain_until:%d %B %Y}.**\n\n"
        "sbomify holds its own copy under the same floor and will not delete "
        "it earlier. That is not a substitute for the recipient's obligation: "
        "once this bundle leaves sbomify, retaining the copy you were given "
        "is yours to do, and any object-store lifecycle rule it comes to rest "
        "under must not expire it before the date above.\n"
    )


def _article_14_reporting_readme() -> str:
    """Article 14 deadlines + ENISA Single Reporting Platform pointers.

    Uses a bullet list (not a pipe table) for the deadlines so it
    renders consistently in every markdown engine the bundle might be
    viewed in — GitHub, CommonMark-only static-site generators, and
    plain-text viewers like Apple Preview's markdown-to-PDF converter
    all render bullets identically; pipe tables are a GFM extension
    that several common viewers degrade to literal `|`-separated text
    runs with blank gaps between rows.
    """
    return (
        "# CRA Article 14 — Reporting Obligations\n\n"
        "Article 14 of Regulation (EU) 2024/2847 requires manufacturers to "
        "notify the competent CSIRT and ENISA when they become aware of an "
        "actively exploited vulnerability or a severe incident. **The "
        "reporting obligations apply from 2026-09-11**; until then, "
        "submissions are voluntary.\n\n"
        "## Deadlines\n\n"
        "- **≤24 hours — Early warning.** What happened, which Member "
        "States are affected, and whether the incident is suspected to "
        "be malicious. Template: `early-warning-template.md`.\n"
        "- **≤72 hours — Vulnerability / incident notification.** "
        "Vulnerability or incident notification with the corrective "
        "measures taken so far. Template: "
        "`vulnerability-notification-template.md`.\n"
        "- **≤14 days — Final vulnerability report.** Final report once "
        "the corrective measure has been applied. Template: "
        "`final-report-template.md`.\n"
        "- **≤1 month — Final incident report.** Final report for severe "
        "incidents. Template: `final-report-template.md`.\n\n"
        "## Submission channel\n\n"
        "Article 16 designates ENISA to operate the Single Reporting Platform "
        "(SRP). The SRP consumes the notifications above and routes them to "
        "the competent CSIRTs automatically. Submission interface:\n\n"
        "- EC portal: https://digital-strategy.ec.europa.eu/en/policies/cra-reporting\n"
        "- ENISA portal: https://portal.cra-srp.enisa.europa.eu/\n\n"
        "The SRP accepts notifications through its web portal only, so sbomify "
        "does not submit on the operator's behalf. In sbomify, CRA reports "
        "(Compliance, Reports) lay each notification out field by field as the "
        "portal asks for it, track the deadlines above and record each filing "
        "with its ENISA reference.\n"
    )


def _sboms_readme(lines: list[str]) -> str:
    """Which SBOM belongs to which component, and which component has none."""
    return (
        "# SBOMs in this package\n\n"
        "The newest SBOM of each component of the product, exactly as it was uploaded.\n\n"
        + ("\n".join(lines) or "This product has no component that holds an SBOM.")
        + "\n"
    )


def _get_generated_doc_content(doc: CRAGeneratedDocument, storage_client: StorageClient | None = None) -> bytes | None:
    """Fetch document content from object storage. None unless it is the version the record describes."""
    try:
        if storage_client is None:
            storage_client = StorageClient("DOCUMENTS")
        content = storage_client.get_file_data(django_settings.AWS_DOCUMENTS_STORAGE_BUCKET_NAME, doc.storage_key)
    except Exception:
        logger.exception("Failed to fetch document %s from storage", doc.storage_key)
        return None
    if content is None or hashlib.sha256(content).hexdigest() != doc.content_hash:
        logger.error("Stored document %s is not version %s of it", doc.storage_key, doc.version)
        return None
    return content


def _download_sbom(sbom: SBOM, path: Path, storage_client: StorageClient) -> bool:
    """Save an SBOM to ``path``. False when it cannot be read, or is not the file that was uploaded."""
    if not sbom.sbom_filename:
        return False
    try:
        storage_client.download_file(django_settings.AWS_SBOMS_STORAGE_BUCKET_NAME, sbom.sbom_filename, str(path))
        # An SBOM uploaded before hashes were recorded has none to check.
        if sbom.sha256_hash and _file_sha256(path) != sbom.sha256_hash:
            logger.error("Stored SBOM %s is not the file that was uploaded", sbom.sbom_filename)
            return False
        return path.stat().st_size > 0
    except Exception:
        logger.exception("Failed to fetch SBOM %s from storage", sbom.sbom_filename)
        return False


@contextmanager
def export_lock(assessment: CRAAssessment) -> Iterator[bool]:
    """Hold the one export an assessment can have running. False while another holds it.

    A cache that cannot be reached answers None, and must not stop the export.
    """
    key = f"cra_export:{assessment.pk}"
    acquired = cache.add(key, 1, _LOCK_SECONDS) is not False
    try:
        yield acquired
    finally:
        if acquired:
            cache.delete(key)


def build_export_package(
    assessment: CRAAssessment,
    user: User,
) -> ServiceResult[CRAExportPackage]:
    """Build a ZIP package containing all CRA compliance artifacts.

    ZIP structure:
        cra-package-{product-slug}/
        ├── declaration-of-conformity.md
        ├── oscal/
        │   ├── catalog.json
        │   └── assessment-results.json
        ├── sboms/
        │   ├── README.md
        │   └── {component-slug}.{ext}
        ├── documents/
        │   ├── vulnerability-disclosure-policy.md
        │   ├── risk-assessment.md
        │   ├── user-instructions.md
        │   └── secure-decommissioning.md
        ├── security.txt
        ├── article-14/
        │   ├── early-warning-template.md
        │   ├── vulnerability-notification-template.md
        │   └── final-report-template.md
        └── metadata/
            └── manifest.json

    Fails, and stores nothing, when a document or an SBOM that belongs in the
    package cannot be read. The reason names each of them.

    The SBOMs and the ZIP are kept on disk: a product can have many components,
    and an SBOM can be as large as an upload may be.
    """
    with tempfile.TemporaryDirectory() as folder:
        return _build_export_package(assessment, user, Path(folder))


def _build_export_package(assessment: CRAAssessment, user: User, folder: Path) -> ServiceResult[CRAExportPackage]:
    product = assessment.product
    # Mirror the presigned-URL filename convention: fall back to the
    # product id when slugify(name) returns empty (e.g. a name made
    # entirely of punctuation). Without this fallback, the bundle root
    # would be ``cra-package-/`` and every INTEGRITY.md command that
    # references ``cra-package-<slug>/`` would leave the slug segment
    # blank and confuse auditors.
    prefix = f"cra-package-{slugify(product.name) or product.id}"
    manifest_files: list[dict[str, str]] = []
    unreadable: list[str] = []
    # Resolved once, before the bundle is written, so the date embedded in
    # INTEGRITY.md and the one stored on the row are the same date — computing
    # it twice would let a build that straddles midnight disagree with itself.
    retain_until = CRAExportPackage.retention_floor(assessment)
    package_path = folder / "package.zip"
    sbom_path = folder / "sbom"
    give_up_at = time.monotonic() + _READ_SECONDS

    # Create storage clients once for reuse across all fetches
    docs_storage = StorageClient("DOCUMENTS")
    sboms_storage = StorageClient("SBOMS")

    with zipfile.ZipFile(package_path, "w", zipfile.ZIP_DEFLATED) as zf:
        # 1. OSCAL catalog
        catalog_json = json.dumps(assessment.oscal_assessment_result.catalog.catalog_json, indent=2)
        catalog_bytes = catalog_json.encode("utf-8")
        _write_to_zip(zf, f"{prefix}/oscal/catalog.json", catalog_bytes, manifest_files, "OSCAL Catalog")

        # 2. OSCAL assessment results
        ar_json = serialize_assessment_results(assessment.oscal_assessment_result)
        ar_bytes = ar_json.encode("utf-8")
        _write_to_zip(zf, f"{prefix}/oscal/assessment-results.json", ar_bytes, manifest_files, "OSCAL AR")

        # 3. Generated documents — every ``.md`` gets a sibling ``.pdf``
        # rendered via ``_write_md_with_pdf``; ``security.txt`` is plain
        # text per RFC 9116 so we stay on ``_write_to_zip`` for it.
        docs = {doc.document_kind: doc for doc in CRAGeneratedDocument.objects.filter(assessment=assessment)}
        for kind, zip_path in _DOC_PATH_MAP.items():
            # ``_DOC_PDF_TITLE`` is keyed by the enum, not by its raw value.
            enum_kind = CRAGeneratedDocument.DocumentKind(kind)
            doc = docs.get(kind)
            content = _get_generated_doc_content(doc, storage_client=docs_storage) if doc else None
            if not content:
                unreadable.append(str(enum_kind.label))
                continue
            cra_ref = _DOC_CRA_REF.get(kind, "")
            full_path = f"{prefix}/{zip_path}"
            if zip_path.endswith(".md"):
                pdf_title = _DOC_PDF_TITLE.get(enum_kind, kind)
                _write_md_with_pdf(zf, full_path, content, manifest_files, cra_ref, pdf_title=pdf_title)
            else:
                _write_to_zip(zf, full_path, content, manifest_files, cra_ref)

        # 4. SBOMs from product components — fetch only the latest SBOM per component
        components = list(components_with_latest_sbom(product))
        sbom_ids = [c.latest_sbom_id for c in components if c.latest_sbom_id]
        sboms_by_id = {s.pk: s for s in SBOM.objects.filter(pk__in=sbom_ids)} if sbom_ids else {}

        sbom_lines: list[str] = []
        for component in components:
            component_label = _sanitize(component.name, escape_markdown=True)
            if not component.latest_sbom_id:
                if component.component_type in _WITHOUT_SBOM:
                    sbom_lines.append(f"- {component_label}: {_WITHOUT_SBOM[component.component_type]}")
                continue
            if time.monotonic() > give_up_at:
                logger.error("Reading the files of the CRA package for %s took too long", assessment.pk)
                return ServiceResult.failure(
                    "The package was not made. Reading its files took too long. Try again later.", status_code=502
                )
            latest_sbom = sboms_by_id.get(component.latest_sbom_id)
            if not latest_sbom or not _download_sbom(latest_sbom, sbom_path, sboms_storage):
                unreadable.append(f"SBOM of {component.name}")
                continue
            ext = _FORMAT_EXT_MAP.get(latest_sbom.format, "json")
            sbom_file = f"{slugify(component.name)}-{component.id}.{ext}"
            sbom_lines.append(f"- {component_label}: `{sbom_file}`")
            _write_to_zip(zf, f"{prefix}/sboms/{sbom_file}", sbom_path, manifest_files, "Annex VII, §2")
            sbom_path.unlink()

        if unreadable:
            return ServiceResult.failure(
                f"The package was not made. These files could not be read: {', '.join(unreadable)}.",
                status_code=502,
            )

        _write_md_with_pdf(
            zf,
            f"{prefix}/sboms/README.md",
            _sboms_readme(sbom_lines).encode("utf-8"),
            manifest_files,
            "Annex VII, §2",
            pdf_title="SBOMs in this package",
        )

        # 5. Harmonised-standards reference copy — so the bundle is
        # self-contained and auditors / notified bodies don't have to
        # chase the source JSON inside the sbomify codebase. The helper
        # returns ``None`` (already logged) on missing / unreadable
        # file; we simply skip the embedded copy in that case — the
        # rest of the export continues.
        standards_bytes = read_harmonised_standards_bytes()
        if standards_bytes is not None:
            _write_to_zip(
                zf,
                f"{prefix}/metadata/harmonised-standards.json",
                standards_bytes,
                manifest_files,
                "CRA standards reference",
            )

        # 6. Article 14 reporting README — documents the 2026-09-11
        # reporting deadline, the ENISA Single Reporting Platform, and
        # which template to use for each deadline. Rendered to PDF
        # alongside the ``.md`` so notified bodies that only accept
        # filings on paper still get a usable copy.
        _write_md_with_pdf(
            zf,
            f"{prefix}/article-14/README_REPORTING.md",
            _article_14_reporting_readme().encode("utf-8"),
            manifest_files,
            "Article 14 / Article 16",
            pdf_title="CRA Article 14 — Reporting Obligations",
        )

        # 7. Manifest — built after all other files are written so manifest_files
        # is complete. The manifest itself is NOT included in its own files list.
        manufacturer = get_manufacturer(assessment.team)
        manufacturer_name = manufacturer.name if manufacturer else ""
        manufacturer_name_is_placeholder = _is_placeholder_manufacturer(manufacturer_name)

        manifest = {
            "format_version": _MANIFEST_FORMAT_VERSION,
            "generated_at": datetime.now(tz=timezone.utc).isoformat(),
            "product": {
                "id": product.id,
                "name": product.name,
            },
            "manufacturer": {
                "name": manufacturer_name,
                "address": manufacturer.address if manufacturer else "",
                "is_placeholder": manufacturer_name_is_placeholder,
            },
            "assessment_id": assessment.id,
            "cra_regulation": "EU 2024/2847",
            "product_category": assessment.product_category,
            "conformity_procedure": assessment.conformity_assessment_procedure,
            "integrity": {
                "hash_algorithm": "sha256",
                "manifest_hash_file": "metadata/manifest.sha256",
                "verification_doc": "metadata/INTEGRITY.md",
            },
            "files": manifest_files,
        }
        manifest_bytes = json.dumps(manifest, indent=2).encode("utf-8")
        manifest_path = f"{prefix}/metadata/manifest.json"
        zf.writestr(manifest_path, manifest_bytes)

        # 8. Self-hash of the manifest so a consumer can verify the
        # manifest hasn't been altered before trusting its per-file
        # hashes. This export does not sign the bundle itself here;
        # as documented in ``metadata/INTEGRITY.md``, operators who
        # need stronger whole-package provenance guarantees should
        # sign the final ZIP downstream (cosign sign-blob, gpg
        # --detach-sign) and distribute the detached signature
        # alongside the bundle. The self-hash therefore bounds the
        # manifest's integrity, while any whole-package provenance
        # guarantee comes from downstream signing.
        manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
        # The checksum file declares the manifest path as
        # ``metadata/manifest.json`` (relative to the bundle root, not
        # the checksum file's own directory) because ``sha256sum -c``
        # resolves each entry against the working directory. INTEGRITY.md
        # tells operators to run the verification from the bundle root,
        # so the path here must match that working directory.
        zf.writestr(
            f"{prefix}/metadata/manifest.sha256",
            f"{manifest_sha256}  metadata/manifest.json\n".encode("utf-8"),
        )

        # 9. INTEGRITY.md — human-readable verification guide.
        zf.writestr(
            f"{prefix}/metadata/INTEGRITY.md",
            _integrity_readme(manifest_sha256, retain_until).encode("utf-8"),
        )

    content_hash = _file_sha256(package_path)
    storage_key = f"compliance/exports/{assessment.id}/{content_hash}.zip"

    # Upload to object storage (reuse the docs_storage client)
    try:
        docs_storage.upload_file(django_settings.AWS_DOCUMENTS_STORAGE_BUCKET_NAME, str(package_path), storage_key)
    except Exception:
        logger.exception("Failed to upload export package to storage")
        return ServiceResult.failure("Failed to upload export package to storage", status_code=502)

    package = CRAExportPackage.objects.create(
        assessment=assessment,
        storage_key=storage_key,
        content_hash=content_hash,
        manifest=manifest,
        created_by=user,
        # Pinned at creation: the Art. 13(15) floor must survive later
        # changes to the product's declared support period.
        retain_until=retain_until,
    )
    audit.log_export_created(
        user=user,
        assessment=assessment,
        package_id=package.id,
        content_hash=content_hash,
    )

    return ServiceResult.success(package)


def _file_sha256(path: Path) -> str:
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def _write_to_zip(
    zf: zipfile.ZipFile,
    path: str,
    data: bytes | Path,
    manifest_files: list[dict[str, str]],
    cra_reference: str,
) -> None:
    """Write data, or the file at a path, to ZIP and record in manifest."""
    if isinstance(data, Path):
        zf.write(data, path)
        sha256 = _file_sha256(data)
    else:
        zf.writestr(path, data)
        sha256 = hashlib.sha256(data).hexdigest()
    manifest_files.append(
        {
            "path": path,
            "sha256": sha256,
            "cra_reference": cra_reference,
        }
    )


def _write_md_with_pdf(
    zf: zipfile.ZipFile,
    md_path: str,
    md_bytes: bytes,
    manifest_files: list[dict[str, str]],
    cra_reference: str,
    *,
    pdf_title: str,
) -> None:
    """Write a markdown file and best-effort sibling PDF.

    Both copies share the same ``cra_reference`` so manifest readers
    can group them. The PDF is a convenience rendering — if WeasyPrint
    is unavailable or rendering fails (logged inside
    ``markdown_to_pdf``) we silently skip it and the bundle still
    ships the markdown source. Auditors verifying compliance against
    the manifest hashes only need the ``.md`` to be intact; the
    matching ``.pdf`` saves them from running pandoc themselves.
    """
    _write_to_zip(zf, md_path, md_bytes, manifest_files, cra_reference)
    if not md_path.endswith(".md"):
        return
    pdf_bytes = markdown_to_pdf(md_bytes.decode("utf-8", errors="replace"), title=pdf_title)
    if pdf_bytes is None:
        return
    pdf_path = md_path[: -len(".md")] + ".pdf"
    _write_to_zip(zf, pdf_path, pdf_bytes, manifest_files, cra_reference)


# CRA export bundle URLs expire in 15 minutes rather than the boto3
# default of 1 h. These URLs point at regulated evidence (Annex VII
# technical documentation); keeping the unauthenticated window tight
# reduces the blast radius of a leaked URL in a referer header,
# copy-pasted ticket, or mis-routed chat message. 900 s is still
# long enough for a human to click "Download" on the wizard.
_PRESIGNED_URL_EXPIRY_SECONDS = 900


def export_file_name(package: CRAExportPackage) -> str:
    """``cra-package-<product-slug>-<hash12>.zip``, so auditors can tell bundles apart on disk."""
    product_slug = slugify(package.assessment.product.name) or package.assessment.product.id
    return f"cra-package-{product_slug}-{package.content_hash[:12]}.zip"


def _presigned_url(package: CRAExportPackage, storage_key: str, suffix: str, content_type: str) -> str:
    """A short-lived URL that downloads ``storage_key`` as the bundle's file name plus ``suffix``."""
    return StorageClient("DOCUMENTS").generate_presigned_url(
        django_settings.AWS_DOCUMENTS_STORAGE_BUCKET_NAME,
        storage_key,
        expires_in=_PRESIGNED_URL_EXPIRY_SECONDS,
        response_headers={
            "ResponseContentDisposition": f'attachment; filename="{export_file_name(package)}{suffix}"',
            "ResponseContentType": content_type,
        },
    )


def get_download_url(package: CRAExportPackage) -> ServiceResult[str]:
    """Generate a presigned URL for the CRA bundle ZIP.

    Returns a short-lived URL (see ``_PRESIGNED_URL_EXPIRY_SECONDS``)
    with a forced ``Content-Disposition: attachment`` header so the
    browser downloads the bundle instead of rendering the ZIP inline
    (which some viewers attempt for JSON-looking responses). The
    filename is set to a deterministic slug derived from the product
    name + short hash so auditors can tell bundles apart on disk.
    """
    try:
        return ServiceResult.success(_presigned_url(package, package.storage_key, "", "application/zip"))
    except Exception:
        logger.exception("Failed to generate presigned URL")
        return ServiceResult.failure("Failed to generate download URL", status_code=500)


def get_signature_url(package: CRAExportPackage) -> ServiceResult[str | None]:
    """A presigned URL for the manufacturer's Sigstore bundle, or None while the ZIP is unsigned."""
    if not package.signed_by:
        return ServiceResult.success(None)
    try:
        return ServiceResult.success(
            _presigned_url(package, signature_storage_key(package), ".sigstore.json", "application/json")
        )
    except Exception:
        logger.exception("Failed to generate presigned signature URL")
        return ServiceResult.failure("Failed to generate signature download URL", status_code=500)


def signature_storage_key(package: CRAExportPackage) -> str:
    """Where the manufacturer's Sigstore bundle is kept, beside the ZIP it signs."""
    return f"{package.storage_key}.sigstore.json"
