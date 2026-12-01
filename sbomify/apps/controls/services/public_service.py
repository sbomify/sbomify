from __future__ import annotations

from datetime import timedelta
from typing import TYPE_CHECKING, Any

from django.utils import timezone

from sbomify.apps.controls.models import ControlCatalog, ControlStatus
from sbomify.apps.controls.services.status_service import get_controls_detail
from sbomify.apps.core.services.results import ServiceResult
from sbomify.apps.integrations.models import Integration

if TYPE_CHECKING:
    from sbomify.apps.core.models import Product
    from sbomify.apps.teams.models import Workspace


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


# The six-hour sync cadence plus one worker lease.
PUBLIC_MONITORING_MAX_AGE = timedelta(hours=6, minutes=30)


def _public_frameworks(team: Workspace, product: Product | None = None) -> ServiceResult[list[dict[str, Any]]]:
    # Tracking a framework is not consent to publish it. Both flags are required.
    now = timezone.now()
    monitored_providers = set(
        Integration.objects.filter(
            team=team,
            status=Integration.Status.CONNECTED,
            last_sync_status=Integration.SyncStatus.OK,
            last_sync_at__gte=now - PUBLIC_MONITORING_MAX_AGE,
            last_sync_at__lte=now,
        ).values_list("provider", flat=True)
    )
    catalogs = ControlCatalog.objects.filter(team=team, is_active=True, is_published=True)
    frameworks: list[dict[str, Any]] = []
    for catalog in catalogs:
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
            name = category["name"].replace("_", " ")
            categories.append({"name": name.capitalize() if name.isupper() else name, "controls": controls})
        if not categories:
            continue
        # Never carry internal totals, scores, notes or non-passing statuses into
        # a public context. Counts here describe only the visible passing controls.
        data: dict[str, Any] = {
            "catalog": {
                "name": catalog.name,
                "version": catalog.version,
                "source": catalog.source,
                "source_label": catalog.get_source_display(),
                "is_synced": catalog.is_integration_owned,
                "is_monitored": catalog.source in monitored_providers,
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
