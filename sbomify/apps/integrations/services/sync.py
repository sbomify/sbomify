"""Run a provider's sync and record what happened to it.

The provider-specific work is behind ``ProviderSpec.sync_path``; everything
here is the bookkeeping every provider needs and none of them should repeat:
mark the run, catch the two failure shapes, and leave the connection in a
state the settings page can explain.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Any

from django.utils import timezone
from django.utils.module_loading import import_string
from dramatiq.middleware import Interrupt

from sbomify.apps.core.domain.exceptions import ExternalServiceError
from sbomify.apps.core.services.results import ServiceResult
from sbomify.apps.integrations.exceptions import ProviderAuthError
from sbomify.apps.integrations.models import Integration
from sbomify.apps.integrations.providers import get_provider
from sbomify.logging import getLogger

logger = getLogger(__name__)

# How long a claim on a connection stays good. This is the sync actor's own time
# limit: past it dramatiq has killed the run, so a claim still standing belongs
# to a worker that is no longer there and the next run may take it.
SYNC_LEASE = timedelta(minutes=30)

# How long a running sync may go without a heartbeat before the settings page
# stops calling it running. The lease above is how long a claim blocks another
# worker, and it has to cover the longest run. This is how quickly a person
# looking at the page learns a run has died, and that should be minutes: a
# deploy that restarts the workers kills any run in flight.
SYNC_STALE = timedelta(minutes=10)

# How long a queued sync may wait for a worker before the settings page stops
# saying it is syncing. A worker normally claims a message within seconds, so
# ten minutes of nothing means nothing is consuming the queue.
SYNC_QUEUE_GRACE = timedelta(minutes=10)

# How often a running sync writes its heartbeat, at most. Well inside
# SYNC_STALE, and rare enough to cost nothing next to one request per control.
HEARTBEAT_INTERVAL = timedelta(minutes=1)


def run_sync(integration: Integration) -> ServiceResult[dict[str, Any]]:
    """Sync one connection, start to finish, and never raise.

    A sync is a background job reading someone else's API, so every way it can
    go wrong ends as a recorded failure rather than an exception: the caller is
    a task or a button, and neither has anywhere useful to put a traceback.
    """
    provider = get_provider(integration.provider)
    if provider is None:
        return ServiceResult.failure(f"Unknown provider: {integration.provider}", status_code=400)
    if not provider.syncs:
        return ServiceResult.failure(f"{provider.name} has nothing to sync", status_code=400)

    # Keyed to the generation like every other write here. `_claim` has already
    # set RUNNING for the task path; this is for a direct caller. Unconditional
    # it was a way to undo a reconnect: `save_connection` clears the claim so
    # the queued replacement can take it, and a stale worker writing RUNNING
    # through its old instance would block that replacement for the lease, or
    # later overwrite the newer run's OK.
    _record(integration, last_sync_status=Integration.SyncStatus.RUNNING)

    try:
        result: ServiceResult[dict[str, Any]] = import_string(provider.sync_path)(integration)
    except ProviderAuthError as exc:
        if provider.asks_for_credentials and integration.status != Integration.Status.REVOKED:
            # The workspace's application still minted this run's token, or
            # ``access_token`` would have marked the row revoked. A provider
            # that keeps one live token per application (Vanta) refuses it
            # the moment anything else mints another from the same app, so
            # this is a token that was replaced, not credentials that died.
            # Forgetting its expiry makes it stale, so the next run mints a
            # fresh one; if the app really is gone, that mint is refused and
            # revokes the row.
            message = (
                f"{provider.name} stopped accepting sbomify's token partway through. Something else may be "
                f"using the same {provider.name} application. The next sync tries again with a new token."
            )
            _record(
                integration,
                token_expires_at=None,
                last_sync_status=Integration.SyncStatus.FAILED,
                last_sync_error=message,
            )
            return ServiceResult.failure(message, status_code=exc.status_code)
        # A refused refresh has already been marked by
        # ``connections.access_token``, but a 401 or 403 from an API call
        # mid-sync has not, and it means the same thing: nothing syncs until
        # someone reconnects. Keyed to the generation like every write here, so
        # a reconnect since this run started stays connected.
        _record(
            integration,
            status=Integration.Status.REVOKED,
            last_sync_status=Integration.SyncStatus.FAILED,
            last_sync_error=exc.detail,
        )
        return ServiceResult.failure(exc.detail, status_code=exc.status_code)
    except ExternalServiceError as exc:
        _record_failure(integration, exc.detail)
        return ServiceResult.failure(exc.detail, status_code=exc.status_code)
    except Exception:  # noqa: BLE001 - a broken sync must not poison the task queue
        logger.exception("Sync failed for %s on workspace %s", integration.provider, integration.team_id)
        message = f"{provider.name} sync failed unexpectedly."
        _record_failure(integration, message)
        return ServiceResult.failure(message, status_code=500)
    except Interrupt:  # the worker's time limit, which is not an Exception
        logger.exception("Sync stopped for %s on workspace %s", integration.provider, integration.team_id)
        message = f"{provider.name} sync was stopped before it finished. The next sync tries again."
        _record_failure(integration, message)
        return ServiceResult.failure(message, status_code=500)

    if not result.ok:
        _record_failure(integration, result.error or "Sync failed")
        return result

    _record(
        integration,
        last_sync_status=Integration.SyncStatus.OK,
        last_sync_at=timezone.now(),
        last_sync_error="",
        last_sync_summary=result.value or {},
    )
    return result


def heartbeat(integration: Integration) -> None:
    """Tell the settings page this run is still alive.

    Moves ``updated_at`` on a row this run has claimed, at most once per
    HEARTBEAT_INTERVAL. Keyed like every write here, so a run that a reconnect
    has superseded cannot keep the replacement's card looking busy. It also
    renews the claim's lease, which is right: a worker that is still writing
    still owns its run.
    """
    now = timezone.now()
    last = getattr(integration, "_last_heartbeat", None)
    if last is not None and now - last < HEARTBEAT_INTERVAL:
        return
    integration._last_heartbeat = now  # type: ignore[attr-defined]
    Integration.objects.filter(
        pk=integration.pk, connected_at=integration.connected_at, last_sync_status=Integration.SyncStatus.RUNNING
    ).update(updated_at=now)


def _record_failure(integration: Integration, message: str) -> None:
    _record(integration, last_sync_status=Integration.SyncStatus.FAILED, last_sync_error=message)


def _record(integration: Integration, **fields: Any) -> None:
    """Write this run's outcome, unless a reconnect has superseded the run.

    ``connected_at`` moves when somebody reconnects, and the callback queues a
    run against the new credential. This run read the old one, so its answer is
    about an account that may not be the connected one any more, and the row
    keeps what the newer run has to say instead.

    A disconnect lands here too: the row is gone, nothing matches, and the run
    ends quietly rather than on a write against a deleted row.
    """
    for field, value in fields.items():
        setattr(integration, field, value)

    Integration.objects.filter(pk=integration.pk, connected_at=integration.connected_at).update(
        updated_at=timezone.now(), **fields
    )
