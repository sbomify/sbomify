"""A plan's limit on active releases, and the archiving that keeps a workspace inside it.

Active is ``tracked_releases()``: what sbomify still monitors. ``latest`` never
counts, is never archived and never refused.

The limit never refuses a write. A create or a reactivation that takes the
workspace over it archives the oldest active release that a newer release
replaces: one with a live supersession edge whose successor was not withdrawn.
The newest release of each line is never touched, however old. When every
active release is the newest of its line the write goes through over the
limit, because refusing it would fail a CI pipeline, and the billing banner
says so. Archiving writes no supersession edge and no lifecycle event: it says
nothing about support.

A write archives only what it added over ``max(count before it, limit)``, so a
workspace already over a limit set later keeps its count instead of losing
releases the day the limit appears.

There is no workspace lock. Callers already hold their product lock, and the
billing and link code take the workspace lock first, so taking it here would
invite a deadlock. Each transaction archives only its own excess, counted in
its own snapshot, and locks its victims, so two concurrent writers never
archive the same release. ``SKIP LOCKED`` makes the second take the next one
instead of waiting for the first to commit.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from functools import partial
from typing import Any

from django.db import transaction
from django.db.models import Exists, OuterRef, QuerySet, Subquery
from django.urls import reverse
from django.utils import timezone

from sbomify.apps.audit.signals import record_update
from sbomify.apps.billing.config import is_billing_enabled
from sbomify.apps.billing.email_notifications import notify_releases_archived
from sbomify.apps.billing.models import BillingPlan
from sbomify.apps.core.models import Release, ReleaseSupersession
from sbomify.apps.core.services.release_lifecycle import (
    after_lifecycle_change,
    audit,
    broadcast_dependents,
    broadcast_releases_updated,
    tracked_releases,
)
from sbomify.apps.teams.models import Workspace


def release_limit(team_id: Any) -> int | None:
    """The workspace's plan limit on active releases, or None for no limit."""
    if not is_billing_enabled():
        return None
    plan_key = Workspace.objects.filter(pk=team_id).values("billing_plan")[:1]
    return BillingPlan.objects.filter(key=Subquery(plan_key)).values_list("max_active_releases", flat=True).first()


def _active(team_id: Any) -> QuerySet[Release]:
    return tracked_releases(Release.objects.filter(product__team_id=team_id, is_latest=False))


def active_release_count(team_id: Any) -> int:
    return _active(team_id).count()


def evictable_releases(team_id: Any) -> QuerySet[Release]:
    """Active releases a newer release replaces. A withdrawn successor hands its line back."""
    replaced = ReleaseSupersession.objects.live().filter(
        from_release=OuterRef("pk"), to_release__withdrawn_at__isnull=True
    )
    return _active(team_id).filter(Exists(replaced))


def over_release_limit(team_id: Any) -> tuple[int, int] | None:
    """The active count and the limit when the workspace is over it, else None."""
    limit = release_limit(team_id)
    if limit is None:
        return None
    count = active_release_count(team_id)
    return (count, limit) if count > limit else None


@contextmanager
def enforce_release_limit(team_id: Any, *, protect: str | None = None) -> Iterator[None]:
    """Around a write that can make releases active, archive what it takes the workspace over its limit.

    Enter it inside the write's transaction, before the write. ``protect`` is a
    release the write is about, which is never its own victim: reactivating a
    release must not archive it again in the same click.
    """
    limit = release_limit(team_id)
    before = active_release_count(team_id) if limit is not None else 0
    yield
    if limit is not None and not transaction.get_rollback():
        _evict(team_id, limit, max(before, limit), protect)


def _evict(team_id: Any, limit: int, floor: int, protect: str | None) -> None:
    active = active_release_count(team_id)
    if active <= floor:
        return
    candidates = evictable_releases(team_id)
    if protect is not None:
        candidates = candidates.exclude(pk=protect)
    victims = list(
        candidates.select_for_update(skip_locked=True, of=("self",))
        .select_related("product__team")
        .order_by("released_at", "created_at", "pk")[: active - floor]
    )
    if not victims:
        return

    now = timezone.now()
    Release.objects.filter(pk__in=[victim.pk for victim in victims]).update(
        archived_at=now, archived_reason=Release.ArchivedReason.PLAN_LIMIT
    )
    reason = Release.ArchivedReason.PLAN_LIMIT.value
    for victim in victims:
        victim.archived_at, victim.archived_reason = now, Release.ArchivedReason.PLAN_LIMIT
        record_update(victim, {"archived_at": None}, system={"reason": reason, "limit": limit, "active": active})
        audit("archive", victim, None, actor_kind="system", reason=reason, limit=limit, active=active)
        broadcast_releases_updated(victim.product, [victim])
    broadcast_dependents([victim.pk for victim in victims])
    after_lifecycle_change(victims[0].product_id)
    archived = [
        {
            "name": f"{victim.product.name} {victim.name}",
            "path": reverse("core:release_details", kwargs={"product_id": victim.product_id, "release_id": victim.pk}),
        }
        for victim in victims
    ]
    transaction.on_commit(partial(notify_releases_archived, team_id, archived, limit), robust=True)
