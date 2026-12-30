"""Writing the package index from stored artifacts.

The index answers "which components and releases ship this package?". It is
derived (ADR-004): every row comes from reading a stored artifact, nothing else
writes here, and dropping the table loses nothing ``backfill_package_index``
cannot rebuild.

It holds only what a search can return: each component's newest SBOM per
format, as the rolling latest release has them, and every SBOM a release pins.
Uploads are never pruned, so indexing every one would grow the table with each
CI run while the question only ever asks about what ships. One function,
:func:`sync_component_packages`, brings a component's rows in line with that,
and every event that can change it (an upload, a deletion, an artifact joining
or leaving a release) enqueues it.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass

from django.conf import settings
from django.db import transaction
from django.db.models import Exists, OuterRef, Q, QuerySet

from sbomify.apps.core.parse_budget import within_parse_budget
from sbomify.apps.core.purl import PURLParseError, parse_purl
from sbomify.apps.core.services.transactions import run_on_commit
from sbomify.apps.core.utils import broadcast_to_workspace
from sbomify.apps.sboms.models import SBOM, ArtifactPackage
from sbomify.apps.sboms.packages import DeclaredPackage, iter_declared_packages
from sbomify.apps.sboms.utils import SBOMContentMissingError, SBOMDataError, get_sbom_data_bytes
from sbomify.logging import getLogger

logger = getLogger(__name__)

#: Beyond this an artifact is refused whole rather than indexed in part. Part of
#: an artifact would report a package it holds as absent, and the search would
#: not count the artifact as unread.
MAX_PACKAGES_PER_ARTIFACT = 50_000

#: CycloneDX component types that are not packages: syft's file inventory (no
#: version, a path for a name) and crypto assets, which the CBOM inventory covers.
SKIPPED_KINDS = frozenset({"file", "cryptographic-asset"})

_PYPI_SEPARATORS = re.compile(r"[-_.]+")


@dataclass(frozen=True)
class SyncResult:
    indexed: int = 0
    packages: int = 0
    unreadable: int = 0
    pruned: int = 0


def fold_pypi_name(name: str) -> str:
    """A PyPI name as PEP 503 compares it: each run of ``-``, ``_`` and ``.`` becomes one ``-``."""
    return _PYPI_SEPARATORS.sub("-", name)


def package_identity(purl: str, name: str) -> tuple[str, str, str]:
    """``(ecosystem, namespace, match_name)``, the lower-case key a search matches.

    From the purl when it parses, so two generators naming one package
    differently still meet; PyPI names fold ``-``, ``_`` and ``.`` the way the
    index itself does (PEP 503). Without a purl the declared name is kept whole.
    """
    if purl:
        try:
            parts = parse_purl(purl)
        except PURLParseError:
            parts = None
        if parts is not None:
            ecosystem = parts["type"].lower()
            match_name = parts["name"].lower()
            if ecosystem == "pypi":
                match_name = fold_pypi_name(match_name)
            return ecosystem[:64], (parts["namespace"] or "").lower()[:255], match_name[:512]
    return "", "", name.lower()[:512]


def _text(value: str, length: int) -> str:
    """Cut to the column, without NUL: JSON can carry one and PostgreSQL text cannot."""
    return value.replace("\x00", "")[:length]


def row_for(declared: DeclaredPackage, *, sbom_id: str, workspace_id: int) -> ArtifactPackage | None:
    """The row ``declared`` becomes, cut to its columns; ``None`` for what is not a package."""
    if declared.kind in SKIPPED_KINDS:
        return None
    purl = _text(declared.purl, 1024)
    name = _text(declared.name, 512)
    ecosystem, namespace, match_name = package_identity(purl, name)
    return ArtifactPackage(
        sbom_id=sbom_id,
        workspace_id=workspace_id,
        name=name,
        version=_text(declared.version, 255),
        purl=purl,
        ecosystem=ecosystem,
        namespace=namespace,
        match_name=match_name,
        licenses=[_text(label, 255) for label in declared.licenses],
    )


def searchable_sboms(*, component_id: str | None = None, workspace_id: int | None = None) -> QuerySet[SBOM]:
    """The SBOMs a package search can return: newest per component and format, or pinned by a release.

    Newest per format is the rule the rolling latest release pins by
    (``Component.get_latest_sboms_by_format``), so a component that ships a
    CycloneDX and an SPDX SBOM for one build is searched in both.
    """
    from sbomify.apps.core.models import ReleaseArtifact

    sboms = SBOM.objects.filter(bom_type=SBOM.BomType.SBOM)
    if component_id is not None:
        sboms = sboms.filter(component_id=component_id)
    if workspace_id is not None:
        sboms = sboms.filter(component__team_id=workspace_id)
    newest = sboms.order_by("component_id", "format", "-created_at", "-id").distinct("component_id", "format")
    return sboms.filter(Q(id__in=newest.values("id")) | Exists(ReleaseArtifact.objects.filter(sbom_id=OuterRef("pk"))))


def _prune(component_id: str, searchable: set[str]) -> int:
    """Drop the rows of the component's artifacts that left the searchable set."""
    with transaction.atomic():
        leaving = list(
            SBOM.objects.select_for_update()
            .filter(component_id=component_id, packages_indexed__isnull=False)
            .exclude(id__in=searchable)
            .values_list("id", flat=True)
        )
        if leaving:
            ArtifactPackage.objects.filter(sbom_id__in=leaving).delete()
            SBOM.objects.filter(id__in=leaving).update(packages_indexed=None)
    return len(leaving)


def _read(sbom_id: str) -> list[ArtifactPackage] | None:
    """The rows of one stored artifact, or ``None`` when it can never be read whole.

    Only a missing stored file is final. A database or storage error may heal,
    so it is raised, and the artifact stays unindexed for the retry and for the
    next search's catch-up rather than being marked for good. The rows carry no
    workspace yet: ``_index`` sets it under a lock.
    """
    try:
        sbom, raw = get_sbom_data_bytes(sbom_id)
    except SBOMContentMissingError as exc:
        # One line, not a traceback: a missing stored file is a known state the
        # SBOM row now records, and a backfill meets it once per such artifact.
        logger.warning("Could not read SBOM %s for the package index: %s", sbom_id, exc)
        return None
    except SBOMDataError:
        if SBOM.objects.filter(pk=sbom_id).exists():
            raise
        # Deleted since the sync listed it: ``_index`` finds no row and writes nothing.
        return None
    if not raw or not within_parse_budget(raw, settings.SBOM_MAX_UPLOAD_SIZE):
        return None
    try:
        payload = json.loads(raw)
    except (json.JSONDecodeError, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    rows: list[ArtifactPackage] = []
    for declared in iter_declared_packages(payload, sbom.format):
        row = row_for(declared, sbom_id=sbom.id, workspace_id=0)
        if row is None:
            continue
        rows.append(row)
        if len(rows) > MAX_PACKAGES_PER_ARTIFACT:
            return None
    return rows


def _index(sbom_id: str, component_id: str) -> int | None:
    """Write one artifact's rows. The row count, ``None`` if unreadable, ``-1`` if not ours to write.

    The document is fetched and parsed outside any transaction. The write then
    locks the SBOM row and checks it is still unindexed and still searchable, so
    two syncs racing on one artifact write it once, and one that lost a race with
    a release change writes nothing. The component row is locked too and its
    workspace read there: a transfer that committed while the document was being
    read must not leave the rows under the workspace the component left.
    """
    from sbomify.apps.core.models import Component

    rows = _read(sbom_id)
    with transaction.atomic():
        workspace_id = (
            Component.objects.select_for_update().filter(pk=component_id).values_list("team_id", flat=True).first()
        )
        locked = SBOM.objects.select_for_update().filter(pk=sbom_id, packages_indexed__isnull=True).exists()
        if (
            workspace_id is None
            or not locked
            or not searchable_sboms(component_id=component_id).filter(pk=sbom_id).exists()
        ):
            return -1
        if rows is None:
            SBOM.objects.filter(pk=sbom_id).update(packages_indexed=False)
            return None
        for row in rows:
            row.workspace_id = workspace_id
        ArtifactPackage.objects.bulk_create(rows, batch_size=1000)
        SBOM.objects.filter(pk=sbom_id).update(packages_indexed=True)
    return len(rows)


def sync_component_packages(component_id: str) -> SyncResult:
    """Bring one component's rows in line with what a search can return.

    Prunes the artifacts that left the searchable set, then indexes the
    searchable ones that have never been read. An artifact that could not be
    read stays marked and is not fetched again; ``backfill_package_index
    --retry-unreadable`` clears the mark. A sync that changed rows tells the
    workspace, so an open search can refresh.

    One artifact failing does not stop the others. The failure is raised once
    the rest are written, so the task's retry comes back for it.
    """
    searchable = set(searchable_sboms(component_id=component_id).values_list("id", flat=True))
    pruned = _prune(component_id, searchable)
    indexed = packages = unreadable = 0
    failed: list[str] = []
    pending = SBOM.objects.filter(id__in=searchable, packages_indexed__isnull=True).values_list("id", flat=True)
    for sbom_id in list(pending):
        try:
            written = _index(sbom_id, component_id)
        except Exception:
            logger.warning("Could not index the packages of SBOM %s; it stays unindexed", sbom_id, exc_info=True)
            failed.append(sbom_id)
            continue
        if written is None:
            unreadable += 1
        elif written >= 0:
            indexed += 1
            packages += written
    if pruned or indexed:
        _announce(component_id)
    if failed:
        raise RuntimeError(f"package index: {len(failed)} SBOM(s) of component {component_id} not indexed")
    return SyncResult(indexed=indexed, packages=packages, unreadable=unreadable, pruned=pruned)


def _announce(component_id: str) -> None:
    from sbomify.apps.core.models import Component

    workspace_key = Component.objects.filter(pk=component_id).values_list("team__key", flat=True).first()
    if workspace_key:
        run_on_commit(
            lambda: broadcast_to_workspace(
                workspace_key=workspace_key, message_type="packages_indexed", data={"component_id": component_id}
            )
        )


def enqueue_component_sync(component_id: str) -> None:
    """Sync the component in the background, once the current transaction commits.

    A broker that cannot take the message is logged, not raised: the upload or
    release change that asked must not fail for it, and the next search in the
    workspace enqueues whatever is still unread.
    """

    def send() -> None:
        from sbomify.apps.sboms.tasks import sync_component_packages_task

        try:
            sync_component_packages_task.send(component_id)
        except Exception:
            logger.warning("Could not enqueue the package index sync for component %s", component_id, exc_info=True)

    run_on_commit(send)


def move_component_packages(component_id: str, workspace_id: int) -> None:
    """Re-point a transferred component's rows at its new workspace."""
    ArtifactPackage.objects.filter(sbom__component_id=component_id).update(workspace_id=workspace_id)
