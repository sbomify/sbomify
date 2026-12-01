from __future__ import annotations

from typing import TYPE_CHECKING, Any

from sbomify.apps.controls.models import ControlCatalog, ControlStatus
from sbomify.apps.controls.services.status_service import get_controls_detail, get_controls_summary
from sbomify.apps.core.services.results import ServiceResult

if TYPE_CHECKING:
    from sbomify.apps.core.models import Product
    from sbomify.apps.teams.models import Workspace


def get_public_frameworks(team: Workspace) -> list[dict[str, Any]]:
    """Build trust-center cards containing only passing controls, without scores."""
    result = get_public_controls_list(team)
    frameworks: list[dict[str, Any]] = []
    for summary in result.value or []:
        categories = []
        for category in summary["categories"]:
            controls = [
                {"control_id": control["control_id"], "title": control["title"]}
                for control in category.get("controls", [])
                if control["status"] == ControlStatus.Status.COMPLIANT
            ]
            if not controls:
                continue
            name = category["name"].replace("_", " ")
            categories.append({"name": name.capitalize() if name.isupper() else name, "controls": controls})
        if categories:
            frameworks.append(
                {
                    "catalog": summary["catalog"],
                    "categories": categories,
                    "passing_count": sum(len(category["controls"]) for category in categories),
                }
            )
    return frameworks


def get_public_controls(team: Workspace) -> ServiceResult[dict[str, Any]]:
    """Get public compliance controls summary for a team's first active catalog.

    Returns failure if no active catalog exists.
    Kept for backward compatibility — prefer get_public_controls_list for multi-catalog.
    """
    result = get_public_controls_list(team)
    if not result.ok or not result.value:
        return ServiceResult.failure("No active catalog", status_code=404)
    return ServiceResult.success(result.value[0])


def get_public_controls_list(team: Workspace) -> ServiceResult[list[dict[str, Any]]]:
    """Get public compliance controls for all active catalogs.

    Returns a list of catalog data dicts, each with catalog info, summary, and categories.
    """
    # Both flags, because they answer different questions. is_active is whether
    # the workspace tracks the framework at all; is_published is whether it has
    # asked for the score to appear on a page its customers read. Tracking SOC 2
    # internally is not consent to publish it, and a catalogue the workspace has
    # stopped tracking should not stay on the page because it was published once.
    # See the field notes on ControlCatalog.
    active_catalogs = list(ControlCatalog.objects.filter(team=team, is_active=True, is_published=True))
    if not active_catalogs:
        return ServiceResult.failure("No active catalog", status_code=404)

    results: list[dict[str, Any]] = []
    for catalog in active_catalogs:
        summary_result = get_controls_summary(team, catalog=catalog)
        if not summary_result.ok or summary_result.value is None:
            continue

        data: dict[str, Any] = {
            "catalog": {
                "name": catalog.name,
                "version": catalog.version,
                # Who keeps this catalogue up to date. A visitor reading a
                # score wants to know whether a human typed it or a compliance
                # tool is answering for it, so the public page says which.
                "source": catalog.source,
                "source_label": catalog.get_source_display(),
                "is_synced": catalog.is_integration_owned,
            },
            **summary_result.value,
        }

        # Enrich categories with individual controls for the public accordion
        detail_result = get_controls_detail(catalog)
        if detail_result.ok and detail_result.value:
            _merge_controls_into_categories(data["categories"], detail_result.value)

        results.append(data)

    if not results:
        return ServiceResult.failure("No controls data available", status_code=404)

    return ServiceResult.success(results)


def get_public_product_controls(product: Product) -> ServiceResult[dict[str, Any]]:
    """Get public compliance controls for a product (first active catalog).

    Kept for backward compatibility — prefer get_public_product_controls_list.
    """
    result = get_public_product_controls_list(product)
    if not result.ok or not result.value:
        return ServiceResult.failure("No active catalog", status_code=404)
    return ServiceResult.success(result.value[0])


def get_public_product_controls_list(product: Product) -> ServiceResult[list[dict[str, Any]]]:
    """Get public compliance controls for a product across all active catalogs.

    For each control: uses product-specific ControlStatus if it exists,
    otherwise falls back to the global (product=None) ControlStatus.
    """
    team = product.team
    active_catalogs = list(ControlCatalog.objects.filter(team=team, is_active=True, is_published=True))
    if not active_catalogs:
        return ServiceResult.failure("No active catalog", status_code=404)

    results: list[dict[str, Any]] = []
    for catalog in active_catalogs:
        summary_result = get_controls_summary(team, product=product, catalog=catalog)
        if not summary_result.ok or summary_result.value is None:
            continue

        data: dict[str, Any] = {
            "catalog": {
                "name": catalog.name,
                "version": catalog.version,
                # Who keeps this catalogue up to date. A visitor reading a
                # score wants to know whether a human typed it or a compliance
                # tool is answering for it, so the public page says which.
                "source": catalog.source,
                "source_label": catalog.get_source_display(),
                "is_synced": catalog.is_integration_owned,
            },
            "product": {
                "id": product.id,
                "name": product.name,
            },
            **summary_result.value,
        }

        detail_result = get_controls_detail(catalog, product=product)
        if detail_result.ok and detail_result.value:
            _merge_controls_into_categories(data["categories"], detail_result.value)

        results.append(data)

    if not results:
        return ServiceResult.failure("No controls data available", status_code=404)

    return ServiceResult.success(results)


def _merge_controls_into_categories(categories: list[dict[str, Any]], detail_groups: list[dict[str, Any]]) -> None:
    """Merge individual control data from detail groups into summary categories.

    Modifies categories in-place, adding a 'controls' list to each category
    with control_id, title, and status for the public accordion display.
    """
    # Build a lookup from group name to controls list
    detail_by_name: dict[str, list[dict[str, Any]]] = {}
    for group in detail_groups:
        detail_by_name[group["name"]] = [
            {
                "control_id": c["control_id"],
                "title": c["title"],
                "status": c["status"],
            }
            for c in group["controls"]
        ]

    for category in categories:
        category["controls"] = detail_by_name.get(category["name"], [])
