"""Background tasks for core app."""

from __future__ import annotations

from typing import Any

import dramatiq
from django.core.cache import cache
from django.db import transaction

from sbomify.logging import getLogger

logger = getLogger(__name__)

#: Set while a usage report is queued, so a burst of changes sends one report.
USAGE_REPORT_PENDING_KEY = "installation_usage_report_pending"
#: How long a change waits before the report goes out. Every change made in
#: that window lands in the same report, since the counts are read on send.
USAGE_REPORT_DELAY_MS = 5 * 60 * 1000
#: Outlives the delay, so a report a worker never runs does not block the next one forever.
USAGE_REPORT_PENDING_TIMEOUT = 30 * 60


def schedule_installation_usage_report() -> None:
    """Queue a usage report once the current transaction commits, unless one is already queued."""
    from sbomify.apps.core import posthog_service

    if not posthog_service.is_telemetry_enabled():
        return

    def _send() -> None:
        try:
            if cache.add(USAGE_REPORT_PENDING_KEY, True, USAGE_REPORT_PENDING_TIMEOUT):
                report_installation_usage.send_with_options(delay=USAGE_REPORT_DELAY_MS)
        except Exception:
            logger.exception("Failed to queue the installation usage report")

    transaction.on_commit(_send)


# Dramatiq's own backoff spreads twenty retries over about a month, so there is time
# to grant a permission that was missing. A queue of its own: a worker from before this
# task does not read it, so a deploy drops nothing.
@dramatiq.actor(queue_name="keycloak_access", max_retries=20, on_retry_exhausted="report_abandoned_cleanup")
def end_keycloak_access(action: str, uid: str) -> None:
    """Disable or delete the Keycloak user of a deleted account. ``action`` is "disable" or "delete".

    Can run twice, and long after the account is gone from here.
    """
    from allauth.socialaccount.models import SocialAccount

    from keycloak import KeycloakError
    from sbomify.apps.core.keycloak_utils import KeycloakManager

    # Restored within the grace period, or signed up again after it.
    if SocialAccount.objects.filter(provider="keycloak", uid=uid, user__deleted_at__isnull=True).exists():
        logger.warning("Keycloak user %s has an account again, so it stays as it is", uid)
        return

    manager = KeycloakManager()
    try:
        if action == "delete":
            manager.delete_user(uid)
        else:
            manager.disable_user(uid)
    except KeycloakError as e:
        logger.error(
            "Could not %s Keycloak user %s, will try again: %s. Keycloak answers 401 or 403 until the client's "
            "service account may manage users, see docs/deployment.md.",
            action,
            uid,
            e,
        )
        raise


@dramatiq.actor(queue_name="default", max_retries=3)
def report_abandoned_cleanup(message: dict[str, Any], retry_info: dict[str, Any]) -> None:
    """Say that a clean-up at another service ran out of retries, since nothing here will try it again.

    For ``on_retry_exhausted``. The actor's last argument has to name what was
    left undone, in words fit for a log.
    """
    logger.critical(
        "%s gave up on %s after %s retries. Finish it by hand.",
        message["actor_name"],
        message["args"][-1],
        retry_info["max_retries"],
    )


@dramatiq.actor(queue_name="installation_usage", max_retries=1, time_limit=300000)
def report_installation_usage() -> Any:
    """Send the telemetry project the size of this installation: users, workspaces, products, components."""
    from django.contrib.auth import get_user_model

    from sbomify.apps.core import posthog_service
    from sbomify.apps.core.analytics import events
    from sbomify.apps.plugins.utils import get_sbomify_version
    from sbomify.apps.sboms.models import Component, Product
    from sbomify.apps.teams.models import Workspace

    # Cleared before counting, so a change made while this runs queues the next report.
    cache.delete(USAGE_REPORT_PENDING_KEY)

    if not posthog_service.is_telemetry_enabled():
        return

    installation_id = posthog_service.get_installation_id()
    if not installation_id:
        logger.warning("Skipping installation usage report: no installation id")
        return

    properties = {
        "user_count": get_user_model().objects.count(),
        "workspace_count": Workspace.objects.count(),
        "product_count": Product.objects.count(),
        "component_count": Component.objects.count(),
        "sbomify_version": get_sbomify_version(),
    }
    posthog_service.capture_telemetry(
        installation_id,
        events.INSTALLATION_USAGE_REPORTED,
        properties,
        groups={"installation": installation_id},
    )
    logger.info("Installation usage reported: %s", properties)
