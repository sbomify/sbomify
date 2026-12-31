from __future__ import annotations

import contextvars
from collections.abc import Iterator
from contextlib import contextmanager
from typing import Any

from allauth.account.signals import user_signed_up
from django.core.exceptions import ValidationError
from django.db import transaction
from django.db.models.signals import m2m_changed, post_delete, post_migrate, post_save, pre_delete, pre_save
from django.dispatch import receiver

from sbomify.apps.core.services.stored_files import FILE_COLUMNS, note_files_of_deleted
from sbomify.logging import getLogger

logger = getLogger(__name__)


def _schedule_latest_release_updated(release: Any, product: Any) -> None:
    """Send ``release_updated`` for a latest release once the change commits.

    ``product`` must carry its workspace (``select_related("team")``) so this
    costs no query. Pages debounce the message, so the few one upload can send
    repaint once.
    """
    from sbomify.apps.core.utils import broadcast_to_workspace

    workspace_key = product.team.key
    if not workspace_key:
        return
    data = {"release_id": str(release.id), "product_id": str(product.id), "name": release.name}
    transaction.on_commit(
        lambda: broadcast_to_workspace(workspace_key=workspace_key, message_type="release_updated", data=data)
    )


@receiver(user_signed_up)
def queue_signed_up_event(sender: Any, request: Any, user: Any, **kwargs: Any) -> None:
    """Have the browser send ``user:signed_up`` once it has identified the new user."""
    from sbomify.apps.core.analytics import events
    from sbomify.apps.core.posthog_service import queue_client_event

    sociallogin = kwargs.get("sociallogin")
    signup_method = sociallogin.account.provider if sociallogin else "email"
    queue_client_event(request, events.USER_SIGNED_UP, {"signup_method": signup_method})


@receiver(post_save, sender="sboms.SBOM")
def update_latest_release_on_sbom_created(sender: Any, instance: Any, created: Any, **kwargs: Any) -> Any:
    """Update the latest release when a new SBOM artifact is created."""
    if not created:
        return

    _update_latest_release_for_sbom(instance)

    # Track every artifact upload for retention analytics. VEX/CBOM/HBOM rows
    # live in the same table; each ships under its own event so a VEX import or
    # an in-app triage save never reads as an SBOM upload in funnels.
    from sbomify.apps.core.analytics import events
    from sbomify.apps.core.posthog_service import capture

    event = {
        "vex": events.VEX_UPLOADED,
        "cbom": events.CBOM_UPLOADED,
        "hbom": events.HBOM_UPLOADED,
    }.get(instance.bom_type, events.SBOM_UPLOADED)
    team = getattr(instance.component, "team", None) if instance.component else None
    workspace_key = team.key if team else ""
    component_id = getattr(instance.component, "id", "")
    sbom_id = instance.id
    source = instance.source or ""
    groups = {"workspace": workspace_key} if workspace_key else None
    distinct_id = workspace_key or "system"
    transaction.on_commit(
        lambda: capture(
            distinct_id,
            event,
            {"component_id": component_id, "sbom_id": sbom_id, "source": source},
            groups=groups,
        )
    )


def _update_latest_release_for_sbom(sbom_instance: Any) -> Any:
    """Internal function to update latest release for SBOM with proper error handling."""
    # Import here to avoid circular imports
    from sbomify.apps.core.models import Component, Release

    # In-app triage VEX is a component-level overlay, never a release artifact:
    # pinning it would evict the imported (DT/manual) VEX from the release slot.
    from sbomify.apps.sboms.models import SBOM
    from sbomify.apps.vulnerability_scanning.vex import TRIAGE_SOURCE

    if sbom_instance.bom_type == SBOM.BomType.VEX.value and sbom_instance.source == TRIAGE_SOURCE:
        return

    try:
        # Get all products that contain this SBOM's component
        # Cast to core.Component proxy model to access get_products method
        component = Component.objects.get(id=sbom_instance.component.id)
        products = component.get_products().select_related("team")

        for product in products:
            # Get or create latest release for this product
            latest_release = Release.get_or_create_latest_release(product)

            # Add the SBOM to the latest release using the proper method that handles duplicates
            latest_release.add_artifact_to_latest_release(sbom_instance)
            _schedule_latest_release_updated(latest_release, product)

            logger.info(
                "Added SBOM %s to latest release %s for product %s",
                sbom_instance.id,
                latest_release.id,
                product.id,
            )
    except Exception:
        logger.error("Error updating latest release for SBOM %s", sbom_instance.id, exc_info=True)


@receiver(post_save, sender="documents.Document")
def update_latest_release_on_document_created(sender: Any, instance: Any, created: Any, **kwargs: Any) -> Any:
    """Update the latest release when a new Document artifact is created."""
    if not created:
        return

    _update_latest_release_for_document(instance)

    from sbomify.apps.core.posthog_service import capture

    team = getattr(instance.component, "team", None) if instance.component else None
    workspace_key = team.key if team else ""
    component_id = getattr(instance.component, "id", "")
    document_id = instance.id
    groups = {"workspace": workspace_key} if workspace_key else None
    distinct_id = workspace_key or "system"
    transaction.on_commit(
        lambda: capture(
            distinct_id, "document:uploaded", {"component_id": component_id, "document_id": document_id}, groups=groups
        )
    )


def _update_latest_release_for_document(document_instance: Any) -> Any:
    """Internal function to update latest release for Document with proper error handling."""
    # Import here to avoid circular imports
    from sbomify.apps.core.models import Component, Release

    try:
        # Get all products that contain this document's component
        # Cast to core.Component proxy model to access get_products method
        component = Component.objects.get(id=document_instance.component.id)
        products = component.get_products().select_related("team")

        for product in products:
            # Get or create latest release for this product
            latest_release = Release.get_or_create_latest_release(product)

            # Add the document to the latest release using the proper method that handles duplicates
            latest_release.add_artifact_to_latest_release(document_instance)
            _schedule_latest_release_updated(latest_release, product)

            logger.info(
                "Added Document %s to latest release %s for product %s",
                document_instance.id,
                latest_release.id,
                product.id,
            )
    except Exception:
        logger.error("Error updating latest release for Document %s", document_instance.id, exc_info=True)


# Attribute used on a Component instance to carry the snapshot of affected
# product IDs from ``pre_clear`` to ``post_clear`` for ``component.products.clear()``.
# Stored on the instance itself (not a module dict) so it's per-operation and
# auto-cleaned with the instance — no concurrency races between workers/threads
# clearing different Component instances, and no leak if ``post_clear`` never fires.
_PENDING_CLEAR_ATTR = "_sbomify_pending_clear_product_ids"


@receiver(
    m2m_changed,
    sender="sboms.ProductComponent",
    dispatch_uid="sbomify.core.signals.update_latest_release_on_product_components_changed",
)
def update_latest_release_on_product_components_changed(
    sender: Any, instance: Any, action: Any, pk_set: Any, reverse: Any, **kwargs: Any
) -> Any:
    """Refresh latest release artifacts when components are added/removed on a
    product directly via the new ``ProductComponent`` M2M.

    The M2M is declared on Component as ``products = ManyToManyField(Product,
    related_name="components")``. Django reports:

    - ``reverse=False`` when the change originates on the forward side
      (``component.products.add/remove/clear(...)``): ``instance`` is the
      Component and ``pk_set`` holds the Product PKs (None for ``post_clear``).
    - ``reverse=True`` when the change originates on the reverse side
      (``product.components.add/remove/clear(...)``): ``instance`` is the
      Product and ``pk_set`` holds the Component PKs.

    For ``post_clear`` on the forward side, ``pk_set`` is None and the M2M is
    already empty, so we snapshot the affected product IDs on ``pre_clear``
    (where the rows still exist) and consume the snapshot here. Without this,
    callers like ``component.products.clear()`` (used by ComponentScopeView and
    the transfer-component flow) would leave their old products with stale
    ``latest`` releases.
    """
    if action not in ("pre_clear", "post_add", "post_remove", "post_clear"):
        return
    from sbomify.apps.core.models import Product, Release

    if action == "pre_clear":
        if not reverse:
            # Forward-side pre_clear: snapshot products this component is about
            # to be detached from. Stored on the instance so it's per-operation.
            setattr(instance, _PENDING_CLEAR_ATTR, list(instance.products.values_list("id", flat=True)))
        # Reverse-side pre_clear has nothing to snapshot — instance is the
        # Product whose own ID we already know.
        return

    if reverse:
        product_ids: list[Any] = [instance.id]
    elif action == "post_clear":
        product_ids = getattr(instance, _PENDING_CLEAR_ATTR, []) or []
        # Drop the snapshot once consumed so a subsequent reload of the same
        # instance doesn't see stale data.
        if hasattr(instance, _PENDING_CLEAR_ATTR):
            delattr(instance, _PENDING_CLEAR_ATTR)
    else:
        product_ids = list(pk_set or ())

    if not product_ids:
        return

    # Single query for all affected products instead of one .get() per id —
    # bulk add/remove can pass dozens of PKs in pk_set.
    products_by_id = Product.objects.select_related("team").in_bulk(product_ids)
    for prod_id in product_ids:
        product = products_by_id.get(prod_id)
        if product is None:
            continue
        try:
            latest_release = Release.get_or_create_latest_release(product)
            latest_release.refresh_latest_artifacts()
            _schedule_latest_release_updated(latest_release, product)
            logger.info(
                "Refreshed latest release %s for product %s after component changes",
                latest_release.id,
                product.id,
            )
        except Exception:
            logger.error("Error refreshing latest release for product %s", prod_id, exc_info=True)


@receiver(post_save, sender="core.ReleaseArtifact")
def bump_collection_version_on_artifact_added(sender: Any, instance: Any, created: Any, **kwargs: Any) -> Any:
    """Bump the collection version when a new artifact is added to a release."""
    if not created:
        return

    from sbomify.apps.core.models import Release, _suppress_collection_signals

    if _suppress_collection_signals.get(False):
        return

    try:
        release = Release.objects.get(pk=instance.release_id)
        # Only bump if the release already has other artifacts (not the first one).
        # Note: count() includes the just-saved artifact, so > 1 means "had existing artifacts".
        if release.artifacts.count() > 1:
            release.bump_collection_version(Release.CollectionUpdateReason.ARTIFACT_ADDED)
    except Release.DoesNotExist:
        pass
    except Exception:
        logger.error("Error bumping collection version for release %s", instance.release_id, exc_info=True)


@receiver(post_save, sender="core.ReleaseArtifact")
def pin_latest_vex_on_sbom_artifact_added(sender: Any, instance: Any, created: Any, **kwargs: Any) -> Any:
    """When a component's SBOM is pinned to a release, pin the VEX written for its version.

    Covers every path that attaches SBOM artifacts (the Add Artifact dialog,
    the GitHub action's release tagging, latest-release maintenance) so a
    release carries the exploitability statements made for the build it ships
    without a manual pin. A VEX written for another version is never pinned:
    its statements were verified against a different build. A *manually*
    pinned VEX is a deliberate snapshot: it evicts any auto pin for the same
    component and is never replaced automatically. Acts only on
    bom_type='sbom' and manual bom_type='vex' rows — the auto pin this creates
    matches neither branch, so it can't recurse.
    """
    if not created or not instance.sbom_id:
        return

    from sbomify.apps.core.models import _suppress_collection_signals

    # Bulk operations (refresh_latest_artifacts, add_artifact_to_latest_release)
    # manage every artifact slot themselves, VEX included; auto-pinning here
    # mid-bulk would race their own VEX create into a (release, sbom) unique
    # violation and abort the surrounding transaction.
    if _suppress_collection_signals.get(False):
        return

    try:
        from sbomify.apps.core.services.vex_pins import sync_vex_pins
        from sbomify.apps.sboms.models import SBOM

        sbom = SBOM.objects.select_related("component").filter(id=instance.sbom_id).first()
        if sbom is None:
            return
        if sbom.bom_type == SBOM.BomType.SBOM.value:
            sync_vex_pins(instance.release, sbom.component)
        elif sbom.bom_type == SBOM.BomType.VEX.value and not instance.auto_pinned:
            # A hand-pinned VEX supersedes whatever sbomify auto-pinned for
            # this component on this release.
            instance.release.artifacts.filter(
                sbom__component=sbom.component,
                sbom__bom_type=SBOM.BomType.VEX.value,
                auto_pinned=True,
            ).exclude(pk=instance.pk).delete()
    except Exception:
        logger.error("Error auto-pinning VEX for release %s", instance.release_id, exc_info=True)


@receiver(post_delete, sender="core.ReleaseArtifact")
def bump_collection_version_on_artifact_removed(sender: Any, instance: Any, **kwargs: Any) -> Any:
    """Bump the collection version when an artifact is removed from a release."""
    from sbomify.apps.core.models import Release, _suppress_collection_signals

    if _suppress_collection_signals.get(False):
        return

    try:
        release = Release.objects.get(pk=instance.release_id)
        release.bump_collection_version(Release.CollectionUpdateReason.ARTIFACT_REMOVED)
    except Release.DoesNotExist:
        pass
    except Exception:
        logger.error("Error bumping collection version for release %s", instance.release_id, exc_info=True)


@receiver(post_delete, sender="core.ReleaseArtifact")
def sync_vex_pins_on_sbom_artifact_removed(sender: Any, instance: Any, **kwargs: Any) -> Any:
    """When a component's SBOM leaves a release, drop the VEX pinned for its version.

    Without this the release would keep listing a VEX written for a build it no
    longer ships. Bulk operations manage their own VEX slots, as on the way in.
    """
    from sbomify.apps.core.models import Release, _suppress_collection_signals

    if _suppress_collection_signals.get(False) or not instance.sbom_id:
        return

    try:
        from sbomify.apps.core.services.vex_pins import sync_vex_pins
        from sbomify.apps.sboms.models import SBOM

        sbom = SBOM.objects.select_related("component").filter(id=instance.sbom_id).first()
        release = Release.objects.filter(pk=instance.release_id).first()
        if sbom is None or release is None or sbom.bom_type != SBOM.BomType.SBOM.value:
            return
        sync_vex_pins(release, sbom.component)
    except Exception:
        logger.error("Error syncing VEX pins for release %s", instance.release_id, exc_info=True)


@receiver(post_save, sender="sboms.SBOM")
def auto_create_component_release_on_sbom_save(sender: Any, instance: Any, created: Any, **kwargs: Any) -> Any:
    """Auto-create a ComponentRelease and link the SBOM when a new SBOM is created.

    Intentionally create-only: SBOM identity fields (component, version, qualifiers)
    are immutable after creation per ADR-004, so update handling is not needed.
    """
    if not created:
        return

    from django.db import IntegrityError, transaction

    from sbomify.apps.core.models import ComponentRelease, ComponentReleaseArtifact
    from sbomify.apps.core.purl import canonicalize_qualifiers

    # Canonicalize qualifiers before lookup to match what save() stores
    qualifiers = canonicalize_qualifiers(instance.qualifiers) if instance.qualifiers else {}

    try:
        with transaction.atomic():
            cr, cr_created = ComponentRelease.objects.get_or_create(
                component=instance.component,
                version=instance.version,
                qualifiers=qualifiers,
            )
            _artifact, artifact_created = ComponentReleaseArtifact.objects.get_or_create(
                component_release=cr,
                sbom=instance,
            )
            # Bump collection version if the ComponentRelease already existed and a new artifact was linked
            if not cr_created and artifact_created:
                cr.bump_collection_version(ComponentRelease.CollectionUpdateReason.ARTIFACT_ADDED)
    except IntegrityError:
        # Concurrent SBOM create for the same (component, version, qualifiers) can hit the
        # unique constraint. Retry by fetching the existing ComponentRelease and linking.
        logger.info(
            "IntegrityError for SBOM %s — retrying with existing ComponentRelease",
            instance.id,
        )
        try:
            cr = ComponentRelease.objects.get(
                component=instance.component,
                version=instance.version,
                qualifiers=qualifiers,
            )
            _artifact, artifact_created = ComponentReleaseArtifact.objects.get_or_create(
                component_release=cr,
                sbom=instance,
            )
            if artifact_created:
                cr.bump_collection_version(ComponentRelease.CollectionUpdateReason.ARTIFACT_ADDED)
        except Exception:
            logger.error("Retry failed for SBOM %s", instance.id, exc_info=True)
    except Exception:
        logger.error("Error auto-creating ComponentRelease for SBOM %s", instance.id, exc_info=True)


def _goes_with_its_component(model: Any, origin: Any) -> bool:
    """Whether the SBOM or document being deleted is part of a larger delete, the one ``origin`` started.

    Nothing but its component takes one along.
    """
    return getattr(origin, "model", type(origin)) is not model


@receiver(pre_delete, sender="sboms.SBOM")
@receiver(pre_delete, sender="documents.Document")
def lock_latest_release_places_before_delete(sender: Any, instance: Any, origin: Any, **kwargs: Any) -> None:
    """Django sends every ``pre_delete`` before the delete changes a row, so uploads and deletes lock in one order."""
    from sbomify.apps.core.models import lock_latest_release_places

    if not _goes_with_its_component(sender, origin):
        lock_latest_release_places(instance.component_id)


def _fill_latest_release_slot(field: str, slot: Any, origin: Any) -> None:
    """Have the newest artifact left in ``slot`` take its place in the latest releases that do not hold it.

    ``slot`` is the component's artifacts of the one kind a latest release holds
    one of, and ``field`` the ``ReleaseArtifact`` column they are pinned in. A
    component takes the whole slot along, so then there is nothing to ask.
    """
    from sbomify.apps.core.models import Release, ReleaseArtifact

    if _goes_with_its_component(slot.model, origin):
        return

    try:
        with transaction.atomic():
            newest = slot.order_by("-created_at", "-id").first()
            if newest is None:
                return
            releases = (
                Release.objects.filter(is_latest=True, product__components=newest.component_id)
                .exclude(pk__in=ReleaseArtifact.objects.filter(**{field: newest}).values("release_id"))
                .select_related("product__team")
                .order_by("product_id")
            )
            for release in releases:
                release.add_artifact_to_latest_release(newest)
                _schedule_latest_release_updated(release, release.product)
    except Exception:
        logger.error("Error filling the latest release slot of a deleted artifact", exc_info=True)


@receiver(post_delete, sender="sboms.SBOM")
def previous_sbom_takes_the_latest_release_slot(sender: Any, instance: Any, origin: Any, **kwargs: Any) -> None:
    """A VEX is pinned by the version it was written for, and ``schedule_vex_reapply`` re-pins those."""
    from sbomify.apps.sboms.models import SBOM

    if instance.bom_type != SBOM.BomType.VEX.value:
        _fill_latest_release_slot(
            "sbom",
            SBOM.objects.filter(component_id=instance.component_id, format=instance.format, bom_type=instance.bom_type),
            origin,
        )


@receiver(post_delete, sender="documents.Document")
def previous_document_takes_the_latest_release_slot(sender: Any, instance: Any, origin: Any, **kwargs: Any) -> None:
    from sbomify.apps.documents.models import Document

    _fill_latest_release_slot(
        "document",
        Document.objects.filter(component_id=instance.component_id, document_type=instance.document_type),
        origin,
    )


@receiver(post_delete, sender="sboms.SBOM")
def cleanup_component_release_on_sbom_delete(sender: Any, instance: Any, **kwargs: Any) -> Any:
    """Clean up ComponentRelease when an SBOM is deleted.

    Note: By the time post_delete fires, Django's CASCADE has already removed
    the ComponentReleaseArtifact row linking this SBOM, so artifacts.exists()
    correctly reflects remaining artifacts from other SBOMs.
    """
    from sbomify.apps.core.models import ComponentRelease
    from sbomify.apps.core.purl import canonicalize_qualifiers

    # Canonicalize qualifiers before lookup to match what save() stores
    qualifiers = canonicalize_qualifiers(instance.qualifiers) if instance.qualifiers else {}

    try:
        cr = ComponentRelease.objects.get(
            component=instance.component,
            version=instance.version,
            qualifiers=qualifiers,
        )
        if cr.artifacts.exists():
            cr.bump_collection_version(ComponentRelease.CollectionUpdateReason.ARTIFACT_REMOVED)
        else:
            cr.delete()
    except ComponentRelease.DoesNotExist:
        pass
    except Exception:
        logger.error("Error cleaning up ComponentRelease for SBOM %s", instance.id, exc_info=True)


def _bump_document_releases(component_id: Any, version: str, reason: Any) -> None:
    """A document is in the collection of every component release of its component and version."""
    from sbomify.apps.core.models import ComponentRelease

    try:
        for release in ComponentRelease.objects.filter(component_id=component_id, version=version):
            release.bump_collection_version(reason)
    except Exception:
        logger.error("Error bumping collections for component %s version %s", component_id, version, exc_info=True)


@receiver(pre_save, sender="documents.Document")
def remember_document_version(sender: Any, instance: Any, update_fields: Any = None, **kwargs: Any) -> None:
    """An edited version moves the document to another release, so post_save needs the one it left."""
    instance._version_before_save = None
    if instance._state.adding or (update_fields is not None and "version" not in update_fields):
        return
    instance._version_before_save = sender.objects.filter(pk=instance.pk).values_list("version", flat=True).first()


@receiver(post_save, sender="documents.Document")
def bump_collection_version_on_document_saved(sender: Any, instance: Any, created: Any, **kwargs: Any) -> None:
    from sbomify.apps.core.models import ComponentRelease

    if created:
        _bump_document_releases(
            instance.component_id, instance.version, ComponentRelease.CollectionUpdateReason.ARTIFACT_ADDED
        )
        return
    previous = getattr(instance, "_version_before_save", None)
    if previous is not None and previous != instance.version:
        _bump_document_releases(
            instance.component_id, previous, ComponentRelease.CollectionUpdateReason.ARTIFACT_REMOVED
        )
        _bump_document_releases(
            instance.component_id, instance.version, ComponentRelease.CollectionUpdateReason.ARTIFACT_ADDED
        )


@receiver(post_delete, sender="documents.Document")
def bump_collection_version_on_document_deleted(sender: Any, instance: Any, **kwargs: Any) -> None:
    from sbomify.apps.core.models import ComponentRelease

    _bump_document_releases(
        instance.component_id, instance.version, ComponentRelease.CollectionUpdateReason.ARTIFACT_REMOVED
    )


@receiver(
    m2m_changed,
    sender="sboms.ProductComponent",
    dispatch_uid="sbomify.core.signals.reject_cross_tenant_product_component_links",
)
def reject_cross_tenant_product_component_links(
    sender: Any, instance: Any, action: Any, pk_set: Any, reverse: Any, **kwargs: Any
) -> Any:
    """Block any ``ProductComponent`` row that would link a Product and a
    Component owned by different teams.

    The M2M is declared on Component as
    ``products = ManyToManyField(Product, related_name="components")``.
    Django reports:

    - ``reverse=False`` for the forward call site
      ``component.products.add(...)`` — ``instance`` is the Component and
      ``pk_set`` holds the Product PKs being attached.
    - ``reverse=True`` for the reverse call site
      ``product.components.add(...)`` — ``instance`` is the Product and
      ``pk_set`` holds the Component PKs being attached.

    NB: ``ProductComponent.objects.create(product=..., component=...)``
    bypasses ``m2m_changed`` entirely, so the through-model itself also
    enforces the tenancy invariant via ``ProductComponent.clean()`` /
    ``full_clean()`` (see ``sboms/models.py``). This receiver is the M2M
    boundary; ``clean()`` is the through-model boundary.
    """
    if action != "pre_add" or not pk_set:
        return

    # Imported lazily to avoid circular imports during Django app loading.
    # core/apps.py loads this module from ``ready()``, after every app has
    # registered, so this is safe; but core/signals -> sboms/models is a
    # cycle we keep deferred to make module-level testing/import order
    # robust under reload (Gunicorn prefork, Dramatiq worker init).
    from sbomify.apps.sboms.models import Component, Product

    pk_list = list(pk_set)

    if reverse:
        # Reverse call site: product.components.add(*component_pks).
        product_team_id = instance.team_id
        team_ids_by_component = dict(Component.objects.filter(pk__in=pk_list).values_list("id", "team_id"))
        for component_id in pk_list:
            component_team_id = team_ids_by_component.get(component_id)
            if component_team_id is not None and component_team_id != product_team_id:
                raise ValidationError(
                    f"Cross-tenant ProductComponent rejected: product team={product_team_id}, "
                    f"component team={component_team_id}"
                )
    else:
        # Forward call site: component.products.add(*product_pks).
        component_team_id = instance.team_id
        team_ids_by_product = dict(Product.objects.filter(pk__in=pk_list).values_list("id", "team_id"))
        for product_id in pk_list:
            product_team_id = team_ids_by_product.get(product_id)
            if product_team_id is not None and product_team_id != component_team_id:
                raise ValidationError(
                    f"Cross-tenant ProductComponent rejected: component team={component_team_id}, "
                    f"product team={product_team_id}"
                )


class _ReleasesToTell:
    """The SBOMs and releases one transaction moved, told once it commits: one query, one message per release."""

    def __init__(self) -> None:
        self.sbom_ids: set[Any] = set()
        self.release_ids: set[Any] = set()

    def add(self, sbom_ids: list[Any], release_ids: list[Any] | None) -> None:
        self.sbom_ids.update(sbom_ids)
        self.release_ids.update(release_ids or [])

    def __call__(self) -> None:
        from django.db.models import Q

        from sbomify.apps.core.models import Release
        from sbomify.apps.core.services.release_lifecycle import broadcast_releases_updated

        releases = (
            Release.objects.filter(Q(artifacts__sbom_id__in=self.sbom_ids) | Q(pk__in=self.release_ids))
            .select_related("product__team")
            .distinct()
        )
        for release in releases:
            broadcast_releases_updated(release.product, [release])


_releases_told_together: contextvars.ContextVar[_ReleasesToTell | None] = contextvars.ContextVar(
    "_releases_told_together", default=None
)


@contextmanager
def releases_told_together() -> Iterator[None]:
    """Tell each release once for everything this block changes.

    A create has no delete to share a notice with, so a block that rewrites
    many pins one row at a time, like a latest release's refresh, would query
    and broadcast once per row. The notice is queued as the block ends, in
    whatever transaction is open, so it goes if that transaction rolls back.
    """
    if _releases_told_together.get() is not None:
        yield
        return
    pending = _ReleasesToTell()
    token = _releases_told_together.set(pending)
    try:
        yield
    finally:
        _releases_told_together.reset(token)
        if pending.sbom_ids or pending.release_ids:
            transaction.on_commit(pending, robust=True)


def _tell_releases_shipping(sbom_ids: list[Any], also: list[Any] | None = None, origin: Any = None) -> None:
    """Once this commits, send ``release_updated`` to every release still shipping these SBOMs, and ``also``.

    Whether a retired release's SBOMs are still scanned is decided by the
    other releases shipping them, by the live releases linking to it and by
    the newest SBOM of each component, so a change to any of them moves what
    its open page says. ``origin`` is the delete the change came from: every
    call one cascade makes adds to the one notice it queued, so a delete
    taking many shared SBOMs with it tells each release once. A notice no
    longer queued, because it ran or rolled back, is never added to. Inside
    ``releases_told_together`` every call adds to that block's notice.
    """
    together = _releases_told_together.get()
    if together is not None:
        together.add(sbom_ids, also)
        return
    pending = getattr(origin, "_releases_to_tell", None)
    queued = transaction.get_connection().run_on_commit
    if pending is not None and any(func is pending for _, func, _ in queued):
        pending.add(sbom_ids, also)
        return
    pending = _ReleasesToTell()
    pending.add(sbom_ids, also)
    if origin is not None:
        origin._releases_to_tell = pending
    transaction.on_commit(pending, robust=True)


@receiver(post_save, sender="core.ReleaseArtifact")
@receiver(post_delete, sender="core.ReleaseArtifact")
def tell_releases_sharing_an_sbom(sender: Any, instance: Any, **kwargs: Any) -> None:
    """A release gaining or losing an SBOM, or being deleted, can start or stop it being scanned for the others.

    The release itself is told too: losing its one untracked SBOM can leave the
    rest of a retired release fully monitored, and an SBOM's own delete sends
    only ``sbom_deleted``.
    """
    if instance.sbom_id and kwargs.get("created", True):
        _tell_releases_shipping([instance.sbom_id], also=[instance.release_id], origin=kwargs.get("origin"))


@receiver(post_delete, sender="core.ReleaseLink")
def tell_releases_a_removed_link_kept_scanned(sender: Any, instance: Any, **kwargs: Any) -> None:
    """A live release linking to another kept it scanned, and the releases it links on, and those sharing their SBOMs.

    Deleting the linking release takes the link with it, even when it ships no
    SBOM of its own.
    """
    from sbomify.apps.core.models import ReleaseArtifact
    from sbomify.apps.core.services.release_lifecycle import releases_linked_from

    reached = [instance.linked_release_id, *releases_linked_from([instance.linked_release_id])]
    shipped = list(
        ReleaseArtifact.objects.filter(release_id__in=reached, sbom__isnull=False).values_list("sbom_id", flat=True)
    )
    _tell_releases_shipping(shipped, also=reached, origin=kwargs.get("origin"))


@receiver(post_save, sender="sboms.SBOM")
def tell_releases_shipping_the_replaced_newest(sender: Any, instance: Any, created: bool, **kwargs: Any) -> None:
    """A new SBOM takes over as its component's newest of that format, which kept the one before it scanned."""
    from sbomify.apps.sboms.models import SBOM

    if not created or instance.bom_type != SBOM.BomType.SBOM.value:
        return
    replaced = (
        SBOM.objects.filter(component_id=instance.component_id, format=instance.format, bom_type=SBOM.BomType.SBOM)
        .exclude(pk=instance.pk)
        .order_by("-created_at", "-id")
        .values_list("pk", flat=True)
        .first()
    )
    if replaced:
        _tell_releases_shipping([replaced])


@receiver(post_delete, sender="sboms.SBOM")
def tell_releases_shipping_the_new_newest(sender: Any, instance: Any, **kwargs: Any) -> None:
    """Deleting a component's newest SBOM of a format makes the one before it the newest, scanned again."""
    from sbomify.apps.sboms.models import SBOM

    if instance.bom_type != SBOM.BomType.SBOM.value:
        return
    newest = (
        SBOM.objects.filter(component_id=instance.component_id, format=instance.format, bom_type=SBOM.BomType.SBOM)
        .order_by("-created_at", "-id")
        .values_list("pk", "created_at")
        .first()
    )
    if newest and newest[1] <= instance.created_at:
        _tell_releases_shipping([newest[0]])


def delete_files_of_deleted_record(sender: Any, instance: Any, origin: Any = None, **kwargs: Any) -> None:
    note_files_of_deleted(instance, origin)


for _label in FILE_COLUMNS:
    post_delete.connect(
        delete_files_of_deleted_record, sender=_label, dispatch_uid=f"sbomify.core.signals.delete_files:{_label}"
    )


@receiver(post_save, sender="core.User")
@receiver(post_save, sender="teams.Workspace")
@receiver(post_save, sender="sboms.Product")
@receiver(post_save, sender="core.Product")
@receiver(post_save, sender="sboms.Component")
@receiver(post_save, sender="core.Component")
def report_usage_on_create(sender: Any, instance: Any, created: bool, **kwargs: Any) -> None:
    """Report the installation's size when a user, workspace, product or component is added.

    ``core.Product`` and ``core.Component`` are proxies, and a save through a
    proxy sends the signal from the proxy, so both senders are needed.
    """
    if not created or kwargs.get("raw"):
        return

    from sbomify.apps.core.tasks import schedule_installation_usage_report

    schedule_installation_usage_report()


@receiver(post_delete, sender="core.User")
@receiver(post_delete, sender="teams.Workspace")
@receiver(post_delete, sender="sboms.Product")
@receiver(post_delete, sender="core.Product")
@receiver(post_delete, sender="sboms.Component")
@receiver(post_delete, sender="core.Component")
def report_usage_on_delete(sender: Any, instance: Any, **kwargs: Any) -> None:
    """Report the installation's size when a user, workspace, product or component is removed."""
    from sbomify.apps.core.tasks import schedule_installation_usage_report

    schedule_installation_usage_report()


@receiver(post_migrate)
def report_usage_on_migrate(sender: Any, **kwargs: Any) -> None:
    """Report the installation's size on every deploy, so one nobody edits still reports."""
    if getattr(sender, "label", None) != "core":
        return

    from sbomify.apps.core.tasks import schedule_installation_usage_report

    schedule_installation_usage_report()
