"""Mirror CRA assessment findings onto the shared controls model.

The CRA wizard records one OSCAL finding per Annex I requirement per product.
The Controls tab and the trust center read ``ControlCatalog`` /
``ControlStatus``, the same rows manual and Vanta-synced frameworks use, so
each workspace gets one CRA catalogue whose controls are the OSCAL controls
and whose product-scope statuses are the findings.

The findings stay the system of record. This module only ever writes from a
finding to a status, never back, and the catalogue is read-only everywhere
else (see ``ASSESSMENT_SOURCES``).
"""

from __future__ import annotations

from collections.abc import Iterator, Sequence
from typing import TYPE_CHECKING, Any

from django.db import IntegrityError, transaction
from django.db.models import Count

from sbomify.apps.controls.models import Control, ControlCatalog, ControlStatus, ControlStatusLog
from sbomify.apps.controls.services.catalog_service import broadcast_catalogs_changed

if TYPE_CHECKING:
    from sbomify.apps.compliance.models import OSCALAssessmentResult, OSCALCatalog, OSCALFinding
    from sbomify.apps.teams.models import Workspace

# An unanswered finding is no claim at all, which is what a control without a
# status row already means, so it maps to nothing rather than to a status.
FINDING_STATUS_MAP: dict[str, str | None] = {
    "satisfied": ControlStatus.Status.COMPLIANT,
    "not-satisfied": ControlStatus.Status.NOT_IMPLEMENTED,
    "not-applicable": ControlStatus.Status.NOT_APPLICABLE,
    "unanswered": None,
}


def ensure_cra_control_catalog(team: Workspace, oscal_catalog: OSCALCatalog) -> ControlCatalog:
    """The workspace's controls catalogue for one OSCAL CRA catalogue. Idempotent.

    Identity is the OSCAL catalogue's id, held in ``external_id`` the way a
    Vanta framework's id is, so a catalogue version bump arrives as a second
    catalogue instead of rewriting the controls older assessments answered.

    It arrives inactive and unpublished. Answering a CRA assessment has never
    put per-requirement results on the trust center, so doing it now is the
    workspace's decision: activating it on the Controls tab, like any other
    framework, is what publishes it.
    """
    external_id = oscal_catalog.id
    catalog = ControlCatalog.objects.filter(
        team=team, source=ControlCatalog.Source.CRA, external_id=external_id
    ).first()
    if catalog is None:
        catalog = _create_catalog(team, oscal_catalog)
    _sync_controls(catalog, oscal_catalog)
    return catalog


# How many "(assessment N)" versions to try before giving up. Each one is
# a catalogue the workspace imported under the same name, so running out
# means something is wrong rather than that the workspace is busy.
MAX_VERSION_ATTEMPTS = 50


def candidate_versions(version: str) -> Iterator[str]:
    """The version to try first, then the fallbacks for a name/version clash.

    The 0012 backfill migration keeps a frozen copy of this sequence.
    """
    yield version
    yield f"{version} (assessment)"
    for n in range(2, MAX_VERSION_ATTEMPTS):
        yield f"{version} (assessment {n})"


def _create_catalog(team: Workspace, oscal_catalog: OSCALCatalog) -> ControlCatalog:
    fields: dict[str, Any] = {
        "team": team,
        "name": oscal_catalog.name,
        "source": ControlCatalog.Source.CRA,
        "external_id": oscal_catalog.id,
        "is_active": False,
        "is_published": False,
    }
    for version in candidate_versions(oscal_catalog.version):
        try:
            with transaction.atomic():
                catalog = ControlCatalog.objects.create(version=version, **fields)
        except IntegrityError:
            # Either another product's sync created this catalogue first (the
            # CRA identity is unique, so reuse theirs) or the workspace
            # imported its own copy under this name and version (keep both,
            # distinguishable by version, and try the next one).
            raced = ControlCatalog.objects.filter(
                team=team, source=ControlCatalog.Source.CRA, external_id=oscal_catalog.id
            ).first()
            if raced is not None:
                return raced
        else:
            broadcast_catalogs_changed(catalog)
            return catalog
    raise IntegrityError(
        f"No free version for CRA catalogue {oscal_catalog.name!r} {oscal_catalog.version!r} in workspace {team.pk}"
    )


def _sync_controls(catalog: ControlCatalog, oscal_catalog: OSCALCatalog) -> None:
    """Create any OSCAL control the catalogue does not have yet, matched on the OSCAL row id."""
    existing = set(Control.objects.filter(catalog=catalog).values_list("external_id", flat=True))
    missing = [
        Control(
            catalog=catalog,
            group=control.group_title,
            control_id=control.control_id,
            title=control.title,
            description=control.description,
            external_id=control.id,
            sort_order=control.sort_order,
        )
        for control in oscal_catalog.controls.order_by("sort_order")
        if control.id not in existing
    ]
    if missing:
        Control.objects.bulk_create(missing, ignore_conflicts=True)


def sync_cra_finding(finding: OSCALFinding, actor: Any = None) -> None:
    """Write one finding to its product's status on the matching CRA control."""
    sync_cra_findings([finding], actor)


def sync_cra_findings(findings: Sequence[OSCALFinding], actor: Any = None) -> None:
    """Write several findings of one assessment, resolving everything they share once.

    A wizard step saves every requirement at once, and per finding the
    catalogue lookup, its control sync and the broadcast are the same work
    each time, so they happen once per batch rather than once per answer.
    """
    from sbomify.apps.compliance.models import CRAAssessment

    # A step may name one finding twice; only its last save is the answer, and
    # the status snapshot below is read once, so each finding writes once.
    findings = list({finding.pk: finding for finding in findings}.values())
    if not findings:
        return
    assessment_result = findings[0].assessment_result
    if any(finding.assessment_result_id != assessment_result.pk for finding in findings):
        raise ValueError("sync_cra_findings takes the findings of one assessment")
    try:
        product = assessment_result.cra_assessment.product
    except CRAAssessment.DoesNotExist:
        return
    catalog = ensure_cra_control_catalog(assessment_result.team, assessment_result.catalog)
    controls = {
        control.external_id: control
        for control in Control.objects.filter(
            catalog=catalog, external_id__in={finding.control_id for finding in findings}
        )
    }
    statuses = {
        status.control_id: status
        for status in ControlStatus.objects.filter(control__in=controls.values(), product=product)
    }
    wrote = False
    for finding in findings:
        control = controls.get(finding.control_id)
        if control is None:
            continue
        _write_status(control, product, finding, actor, existing=statuses.get(control.pk))
        wrote = True
    if wrote:
        # Notes can change without the status moving, so any save refreshes.
        broadcast_controls_updated(catalog, product)


def sync_cra_assessment(assessment_result: OSCALAssessmentResult, actor: Any = None) -> int:
    """Write every finding of one assessment. Returns how many statuses moved."""
    from sbomify.apps.compliance.models import CRAAssessment

    try:
        product = assessment_result.cra_assessment.product
    except CRAAssessment.DoesNotExist:
        return 0
    catalog = ensure_cra_control_catalog(assessment_result.team, assessment_result.catalog)
    controls = {control.external_id: control for control in Control.objects.filter(catalog=catalog)}
    moved = 0
    with transaction.atomic():
        statuses = {
            status.control_id: status
            for status in ControlStatus.objects.filter(control__catalog=catalog, product=product)
        }
        for finding in assessment_result.findings.all():
            control = controls.get(finding.control_id)
            if control is not None and _write_status(
                control, product, finding, actor, existing=statuses.get(control.pk)
            ):
                moved += 1
        if moved:
            broadcast_controls_updated(catalog, product)
    return moved


def broadcast_controls_updated(catalog: ControlCatalog, product: Any) -> None:
    """Tell open pages, once the write commits, that this product's controls changed."""
    from sbomify.apps.teams.broadcasts import broadcast_on_commit

    broadcast_on_commit(
        catalog.team.key,
        "controls_updated",
        {"product_id": str(product.pk), "catalog_id": str(catalog.pk)},
    )


def answered_control_ids(catalog: ControlCatalog, product: Any) -> set[Any]:
    """The catalogue's control PKs this product's assessment currently answers.

    A withdrawn answer keeps its status row, and its history, at the default
    status, so whether a row exists does not tell answered from unanswered;
    the finding does.
    """
    from sbomify.apps.compliance.models import OSCALFinding

    answered = OSCALFinding.objects.filter(
        assessment_result__cra_assessment__product=product,
        assessment_result__catalog_id=catalog.external_id,
    ).exclude(status="unanswered")
    return set(
        Control.objects.filter(
            catalog=catalog, external_id__in=answered.values_list("control_id", flat=True)
        ).values_list("id", flat=True)
    )


def product_summaries(catalog: ControlCatalog) -> list[dict[str, Any]]:
    """Per-product progress for a CRA catalogue, for workspace-level pages.

    CRA conformity is declared per product, so there are no workspace-wide
    statuses to show. Scored like the controls table: satisfied counts,
    not-applicable leaves the total.
    """
    from sbomify.apps.compliance.models import CRAAssessment, OSCALFinding

    assessments = list(
        CRAAssessment.objects.filter(team=catalog.team, oscal_assessment_result__catalog_id=catalog.external_id)
        .select_related("product")
        .order_by("product__name")
    )
    counts: dict[Any, dict[str, int]] = {}
    for row in (
        OSCALFinding.objects.filter(assessment_result_id__in=[a.oscal_assessment_result_id for a in assessments])
        .values("assessment_result_id", "status")
        .annotate(n=Count("id"))
    ):
        counts.setdefault(row["assessment_result_id"], {})[row["status"]] = row["n"]
    summaries = []
    for assessment in assessments:
        by_status = counts.get(assessment.oscal_assessment_result_id, {})
        total = sum(by_status.values())
        scored = total - by_status.get("not-applicable", 0)
        satisfied = by_status.get("satisfied", 0)
        summaries.append(
            {
                "product": assessment.product,
                "total": total,
                "answered": total - by_status.get("unanswered", 0),
                "satisfied": satisfied,
                "percentage": round(satisfied / scored * 100, 1) if scored else 0.0,
            }
        )
    return summaries


class _Unset:
    """``_write_status`` was not handed the current row and looks it up itself."""


def _write_status(
    control: Control,
    product: Any,
    finding: OSCALFinding,
    actor: Any,
    *,
    existing: ControlStatus | None | type[_Unset] = _Unset,
) -> bool:
    """Product scope only: CRA conformity is declared per product. True if the status moved.

    Batch callers pass the product's current row for this control as
    ``existing`` (``None`` when there is none) so it isn't fetched once per
    finding; the default looks it up.
    """
    current: ControlStatus | None
    if isinstance(existing, ControlStatus) or existing is None:
        current = existing
    else:
        current = ControlStatus.objects.filter(control=control, product=product).first()
    status = FINDING_STATUS_MAP.get(finding.status)
    old_status = current.status if current else ""
    if status is None:
        # Withdrawing an answer leaves no claim behind, but a row that already
        # exists keeps its history, so it goes back to the default instead.
        if current is None:
            return False
        status = ControlStatus.Status.NOT_IMPLEMENTED
    notes = finding.justification or finding.notes
    updated_by = actor if getattr(actor, "is_authenticated", False) else None
    if current is None:
        # update_or_create rather than create: a concurrent first answer for
        # this control from another product-level sync is then an update.
        ControlStatus.objects.update_or_create(
            control=control,
            product=product,
            defaults={"status": status, "notes": notes, "updated_by": updated_by},
        )
    else:
        current.status = status
        current.notes = notes
        current.updated_by = updated_by
        current.save(update_fields=["status", "notes", "updated_by", "updated_at"])
    if old_status == status:
        return False
    ControlStatusLog.objects.create(
        control=control,
        product=product,
        old_status=old_status,
        new_status=status,
        changed_by=updated_by,
    )
    return True
