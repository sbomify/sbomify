"""Django signals for TEA cache invalidation.

Listens for post_save/post_delete on models that back TEA responses
and, once the change commits, invalidates all TEA cache entries for the
affected workspace. Whether TEA is on is not checked: the instance may hold
its workspace as it was before TEA was turned on, and asking the database
costs more than the one command an invalidation takes.

Uses string sender references ("app_label.ModelName") to avoid circular imports.
"""

from __future__ import annotations

from functools import partial
from typing import TYPE_CHECKING, Any

from django.core.exceptions import ObjectDoesNotExist
from django.db import transaction
from django.db.models.signals import post_delete, post_save

from sbomify.apps.tea.cache import invalidate_tea_cache
from sbomify.logging import getLogger

if TYPE_CHECKING:
    from sbomify.apps.teams.models import Workspace

log = getLogger(__name__)

# Models whose changes should trigger TEA cache invalidation.
# String references avoid circular imports; validated at test time.
# Both concrete and proxy models are listed because Django signals
# match on the exact sender class — saving via a proxy model won't
# trigger a signal registered on the concrete model.
_INVALIDATION_SENDERS = [
    "sboms.Product",
    "sboms.ProductIdentifier",
    "sboms.Component",
    "sboms.SBOM",
    "sboms.ProductCLEEvent",
    "sboms.ProductCLESupportDefinition",
    "sboms.ComponentCLEEvent",
    "sboms.ComponentCLESupportDefinition",
    "sboms.ReleaseCLEEvent",
    "sboms.ReleaseCLESupportDefinition",
    "sboms.ComponentReleaseCLEEvent",
    "sboms.ComponentReleaseCLESupportDefinition",
    "documents.Document",
    "core.Product",
    "core.Component",
    "core.Release",
    "core.ReleaseArtifact",
    "core.ComponentRelease",
    "core.ComponentReleaseArtifact",
    "teams.Workspace",
]


def _get_workspace(instance: Any) -> Workspace | None:
    """Resolve the workspace of various model instances.

    Each model type has a different path to it:
    - Workspace: the instance itself
    - Product, Component, ProductIdentifier: instance.team
    - SBOM, Document: instance.component.team
    - Release: instance.product.team
    - ReleaseArtifact: instance.release.product.team
    - ComponentReleaseArtifact: instance.component_release.component.team
    """
    try:
        # Team model itself
        model_name = type(instance).__name__
        if model_name == "Workspace":
            return instance  # type: ignore[no-any-return]

        # Direct team FK (Product, Component, ProductIdentifier)
        if hasattr(instance, "team_id") and hasattr(instance, "team"):
            return instance.team  # type: ignore[no-any-return]

        # SBOM / Document -> component -> team
        if hasattr(instance, "component_id"):
            return instance.component.team  # type: ignore[no-any-return]

        # Release -> product -> team
        if hasattr(instance, "product_id"):
            return instance.product.team  # type: ignore[no-any-return]

        # ComponentReleaseArtifact -> component_release -> component -> team
        if hasattr(instance, "component_release_id"):
            return instance.component_release.component.team  # type: ignore[no-any-return]

        # ReleaseArtifact -> release -> product -> team
        if hasattr(instance, "release_id"):
            return instance.release.product.team  # type: ignore[no-any-return]
    except (AttributeError, ObjectDoesNotExist):
        log.warning(
            "Failed to resolve workspace for %s (pk=%s): possible data integrity issue",
            type(instance).__name__,
            getattr(instance, "pk", "unknown"),
        )
        return None

    log.warning(
        "No team resolution path for %s (pk=%s) — TEA cache invalidation skipped",
        type(instance).__name__,
        getattr(instance, "pk", "unknown"),
    )
    return None


def _invalidate_handler(sender: Any, instance: Any, **kwargs: Any) -> None:
    """Generic handler: resolve the workspace and invalidate its TEA cache.

    At commit, not now: a request in between would read the old rows and cache
    them as the new generation.
    """
    workspace = _get_workspace(instance)
    if workspace is not None and workspace.key:
        transaction.on_commit(partial(invalidate_tea_cache, workspace.key))


# Register signals for all models using loop pattern.
# dispatch_uid prevents duplicate registration in dev autoreloader / test setups.
for _sender in _INVALIDATION_SENDERS:
    post_save.connect(_invalidate_handler, sender=_sender, dispatch_uid=f"tea_invalidate_save_{_sender}")
    post_delete.connect(_invalidate_handler, sender=_sender, dispatch_uid=f"tea_invalidate_delete_{_sender}")
