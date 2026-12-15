"""Background syncs.

A sync is one request per control against someone else's API, so it never runs
in the request cycle, not even behind the "Sync now" button: that button
queues this and returns.
"""

from __future__ import annotations

from datetime import timedelta

import dramatiq
from django.db.models import Q
from django.utils import timezone

from sbomify.apps.integrations.models import Integration
from sbomify.apps.integrations.providers import PROVIDERS
from sbomify.apps.integrations.services.sync import SYNC_LEASE, SYNC_STALE, run_sync
from sbomify.apps.teams.broadcasts import broadcast_on_commit
from sbomify.logging import getLogger
from sbomify.task_utils import record_task_breadcrumb

logger = getLogger(__name__)

# How stale a connection may get before the scheduler picks it up. Compliance
# state moves in days, so six hours is well inside what a trust center needs
# and well outside anything a provider would call chatty.
SYNC_INTERVAL = timedelta(hours=6)

# How much younger than SYNC_INTERVAL a connection may be and still count as
# due. The scheduler ticks every SYNC_INTERVAL, but last_sync_at is written
# when a run finishes, minutes after the tick that started it. Without slack
# the next tick finds it a few minutes short of six hours, skips it, and
# syncs land twelve hours apart. One lease covers the longest run plus a
# queue wait, and is still far short of the interval, so no connection is
# synced twice per tick.
SYNC_SLACK = SYNC_LEASE + timedelta(minutes=30)


def _claim(integration_id: str) -> Integration | None:
    """Take this connection for this run, or decline it.

    Three things queue a sync, the button, the OAuth callback and the six-hour
    scheduler, so the same connection can be queued several times over while a
    run is still going. Two runs against one account duplicate every per-control
    request and let the slower one write its older answers last. The claim is a
    single conditional update, so the database picks the winner and the losers
    return without touching anything.

    It is also where a disconnect takes effect: the row is gone or no longer
    connected by the time the worker starts, nothing is claimed, and queued work
    stops rather than syncing an account nobody is connected to any more.

    The row is read before it is claimed, and the claim is keyed to the
    credential read. A reconnect landing in between moves ``connected_at``, so
    the claim matches nothing and the run the reconnect queued takes the
    connection, rather than both runs syncing the new credential.
    """
    # A live run writes a heartbeat at least every minute, so a claim that
    # has been quiet for SYNC_STALE belongs to a worker that is gone. Waiting
    # out the full lease instead would decline every Sync now for half an hour
    # after a deploy killed a run.
    expired = timezone.now() - SYNC_STALE
    claimable = Integration.objects.filter(id=integration_id, status=Integration.Status.CONNECTED).filter(
        ~Q(last_sync_status=Integration.SyncStatus.RUNNING) | Q(updated_at__lt=expired)
    )
    integration = claimable.select_related("team").first()
    if integration is None:
        return None
    claimed = claimable.filter(connected_at=integration.connected_at).update(
        last_sync_status=Integration.SyncStatus.RUNNING, updated_at=timezone.now(), sync_queued_at=None
    )
    if not claimed:
        return None
    integration.last_sync_status = Integration.SyncStatus.RUNNING
    return integration


@dramatiq.actor(queue_name="integrations", max_retries=0, time_limit=1_800_000)
def sync_integration(integration_id: str) -> None:
    """Sync one connection. Retries are the scheduler's job, not dramatiq's.

    ``max_retries=0`` because a failure here is almost always the provider
    being unreachable or a credential being gone, and the next scheduled run
    is a better answer to both than three immediate attempts.
    """
    # Read before the claim, so a decline clears only the mark this message
    # could have set. A reconnect landing between the read and the claim
    # moves connected_at and queues a replacement run with a fresh mark, and
    # clearing that one would make the card say nothing is happening while
    # the replacement is still waiting for a worker.
    seen = Integration.objects.filter(id=integration_id).values("connected_at", "sync_queued_at").first()
    integration = _claim(integration_id)
    if integration is None:
        if seen is not None:
            Integration.objects.filter(
                id=integration_id, connected_at=seen["connected_at"], sync_queued_at=seen["sync_queued_at"]
            ).update(sync_queued_at=None)
        logger.info("Integration %s is gone, disconnected or already syncing, skipping", integration_id)
        return

    record_task_breadcrumb(
        "sync_integration",
        "start",
        data={"integration_id": integration_id, "provider": integration.provider},
    )
    result = run_sync(integration)
    if not result.ok:
        logger.warning(
            "Sync of %s for workspace %s failed: %s", integration.provider, integration.team.key, result.error
        )
    # The error text stays on the settings page, which only admins open; every
    # member hears this, so it carries the outcome and nothing else.
    broadcast_on_commit(
        integration.team.key,
        "integration_synced",
        {
            "integration_id": str(integration.id),
            "provider": integration.provider,
            "status": "ok" if result.ok else "failed",
            "scope": "integrations",
        },
    )


def queue_sync(integration_id: str) -> None:
    """Queue a sync, and mark the connection as waiting for one.

    The mark is what lets the settings page say "Syncing" straight away,
    instead of showing the last finished run until a worker claims this one.
    It does not touch ``updated_at``, which is the claim's lease clock.
    """
    Integration.objects.filter(id=integration_id).update(sync_queued_at=timezone.now())
    sync_integration.send(integration_id)
    # An Integrations tab already open and idle does not poll, and would only
    # hear about this sync when it finished. Telling it now lets it switch to
    # syncing, and start the poll that covers a run that never reports back,
    # whoever queued it: the scheduler, another admin, or a connect.
    row = Integration.objects.filter(id=integration_id).values("team__key", "provider").first()
    if row is not None:
        broadcast_on_commit(
            row["team__key"],
            "integration_sync_queued",
            {"integration_id": str(integration_id), "provider": row["provider"], "scope": "integrations"},
        )


@dramatiq.actor(queue_name="integrations", max_retries=0, time_limit=300_000)
def sync_due_integrations() -> None:
    """Queue a sync for every connection that has gone stale.

    Connections needing a reconnect are skipped: there is no credential to
    try, so queueing them would only refill the failure log every six hours.
    So are providers with nothing to sync: sbomify only writes to Slack.
    """
    cutoff = timezone.now() - SYNC_INTERVAL + SYNC_SLACK
    syncing = [provider.key for provider in PROVIDERS if provider.syncs]
    due = Integration.objects.filter(status=Integration.Status.CONNECTED, provider__in=syncing).exclude(
        last_sync_at__gt=cutoff
    )

    queued = 0
    for integration_id in due.values_list("id", flat=True):
        queue_sync(integration_id)
        queued += 1

    record_task_breadcrumb("sync_due_integrations", "queued", data={"count": queued})
    logger.info("Queued %d integration syncs", queued)
