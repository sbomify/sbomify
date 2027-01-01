from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING, Any

from django.utils import timezone

from sbomify.apps.controls.models import ControlCatalog, ControlStatus
from sbomify.apps.controls.services.status_service import get_controls_detail
from sbomify.apps.core.services.results import ServiceResult
from sbomify.apps.integrations.models import Integration
from sbomify.apps.integrations.tasks import SYNC_INTERVAL, SYNC_SLACK

if TYPE_CHECKING:
    from sbomify.apps.core.models import Product
    from sbomify.apps.teams.models import Workspace


def _published_catalogs(team: Workspace) -> list[ControlCatalog]:
    """The catalogs a trust-center visitor may see.

    Both flags, because they answer different questions. is_active is whether
    the workspace tracks the framework at all; is_published is whether it has
    asked for the score to appear on a page its customers read. Tracking SOC 2
    internally is not consent to publish it, and a catalogue the workspace has
    stopped tracking should not stay on the page because it was published once.
    See the field notes on ControlCatalog.

    An integration-owned catalog also needs a sync to have finished since it
    was created. A sync writes one framework at a time, catalog first and its
    controls after, so a framework published while its first sync is still
    running would reach the page with some or none of its controls, and the
    frameworks would appear one by one. Until a run that wrote it completes,
    it stays off the page. ``last_sync_at`` is only set when a run succeeds.
    """
    from sbomify.apps.integrations.models import Integration

    catalogs = list(ControlCatalog.objects.filter(team=team, is_active=True, is_published=True))
    if not any(catalog.is_integration_owned for catalog in catalogs):
        return catalogs
    completed: dict[str, datetime] = {
        provider: finished
        for provider, finished in Integration.objects.filter(team=team, last_sync_at__isnull=False).values_list(
            "provider", "last_sync_at"
        )
        if finished is not None
    }

    def finished_since_created(catalog: ControlCatalog) -> bool:
        finished = completed.get(catalog.source)
        return finished is not None and finished >= catalog.created_at

    return [catalog for catalog in catalogs if not catalog.is_integration_owned or finished_since_created(catalog)]


def get_public_controls(team: Workspace) -> ServiceResult[dict[str, Any]]:
    """Return the first published framework containing passing controls."""
    return _first_framework(get_public_controls_list(team))


def get_public_controls_list(team: Workspace) -> ServiceResult[list[dict[str, Any]]]:
    """Return the same passing-only projection for the public page and API."""
    return _public_frameworks(team)


def get_public_product_controls(product: Product) -> ServiceResult[dict[str, Any]]:
    """Return the first public framework with passing controls for this product."""
    return _first_framework(get_public_product_controls_list(product))


def get_public_product_controls_list(product: Product) -> ServiceResult[list[dict[str, Any]]]:
    """Use product overrides before filtering, falling back to global statuses."""
    return _public_frameworks(product.team, product=product)


def _first_framework(result: ServiceResult[list[dict[str, Any]]]) -> ServiceResult[dict[str, Any]]:
    if not result.ok or not result.value:
        return ServiceResult.failure(result.error or "No active catalog", status_code=404)
    return ServiceResult.success(result.value[0])


def _stale_assessment_catalog_ids(product: Product) -> set[str]:
    """OSCAL catalogue ids of this product's assessments that a scope change made stale.

    A stale assessment keeps its findings, and so its mirrored control
    statuses, as evidence (ADR-004), but the product is no longer claimed to
    be in scope, so nothing it answered is published.
    """
    from sbomify.apps.compliance.models import CRAAssessment

    return set(
        CRAAssessment.objects.filter(product=product, status=CRAAssessment.WizardStatus.STALE).values_list(
            "oscal_assessment_result__catalog_id", flat=True
        )
    )


# Match the scheduler cadence plus its allowance for a worker lease and queue wait.
PUBLIC_MONITORING_MAX_AGE = SYNC_INTERVAL + SYNC_SLACK


def _public_frameworks(team: Workspace, product: Product | None = None) -> ServiceResult[list[dict[str, Any]]]:
    now = timezone.now()
    # Per provider: the catalogs its latest successful sync fully refreshed,
    # and when that sync finished, which is the date the page says they were
    # last verified.
    monitored_catalogs = {
        provider: (set(summary.get("refreshed_catalog_ids", [])), finished)
        for provider, summary, finished in Integration.objects.filter(
            team=team,
            status=Integration.Status.CONNECTED,
            last_sync_status=Integration.SyncStatus.OK,
            last_sync_at__gte=now - PUBLIC_MONITORING_MAX_AGE,
            last_sync_at__lte=now,
        ).values_list("provider", "last_sync_summary", "last_sync_at")
    }
    catalogs = _published_catalogs(team)
    stale = _stale_assessment_catalog_ids(product) if product is not None else set()
    frameworks: list[dict[str, Any]] = []
    for catalog in catalogs:
        if catalog.is_assessment_owned and catalog.external_id in stale:
            continue
        detail = get_controls_detail(catalog, product=product)
        categories = []
        for category in detail.value or []:
            controls = [
                {"control_id": control["control_id"], "title": control["title"]}
                for control in category["controls"]
                if control["status"] == ControlStatus.Status.COMPLIANT
            ]
            if not controls:
                continue
            categories.append({"name": category["label"], "controls": controls})
        if not categories:
            continue
        refreshed, finished = monitored_catalogs.get(catalog.source, (set(), None))
        # A sync never writes a product's own status, so the provider does not vouch for one shown as passing.
        set_by_hand = any(
            control["is_product_specific"] and control["status"] == ControlStatus.Status.COMPLIANT
            for category in detail.value or []
            for control in category["controls"]
        )
        is_monitored = catalog.id in refreshed and not set_by_hand
        verified_at = finished if is_monitored else None
        # Never carry internal totals, scores, notes or non-passing statuses into
        # a public context. Counts here describe only the visible passing controls.
        data: dict[str, Any] = {
            "catalog": {
                "name": catalog.name,
                "version": catalog.version,
                "source": catalog.source,
                "source_label": catalog.get_source_display(),
                "is_synced": catalog.is_integration_owned,
                "is_monitored": is_monitored,
                "verified_at": verified_at,
            },
            "categories": categories,
            "passing_count": sum(len(category["controls"]) for category in categories),
        }
        if product is not None:
            data["product"] = {"id": product.id, "name": product.name}
        frameworks.append(data)
    if not frameworks:
        return ServiceResult.failure("No public passing controls", status_code=404)
    return ServiceResult.success(frameworks)
