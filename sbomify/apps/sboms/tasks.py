"""Background work on stored artifacts."""

from __future__ import annotations

import dramatiq


@dramatiq.actor(queue_name="package_index", max_retries=3, time_limit=600000)
def sync_component_packages_task(component_id: str) -> None:
    """Bring one component's package index rows in line with what a search can return."""
    from sbomify.apps.sboms.package_index import sync_component_packages

    sync_component_packages(component_id)
