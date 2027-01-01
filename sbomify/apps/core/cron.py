"""Periodic tasks for core app."""

from __future__ import annotations

from typing import Any

import dramatiq
from dramatiq_crontab import cron

from sbomify.logging import getLogger

logger = getLogger(__name__)


SESSION_PURGE_BATCH_SIZE = 1000


@cron("45 3 * * *")  # type: ignore[untyped-decorator]  # Daily at 3:45 AM UTC
@dramatiq.actor(queue_name="session_purge_cron", max_retries=1, time_limit=1800000)
def purge_expired_sessions() -> None:
    """Delete the sessions that have expired, which Django leaves in the table.

    In small steps, so that a large backlog never holds a long lock. A run that
    is cut short keeps what it deleted, and the next one goes on from there.
    """
    from django.contrib.sessions.models import Session
    from django.utils import timezone

    expired = Session.objects.filter(expire_date__lt=timezone.now())
    purged = 0
    while keys := list(expired.values_list("pk", flat=True)[:SESSION_PURGE_BATCH_SIZE]):
        # Asked again on the way out: a session renewed in between has not expired.
        purged += expired.filter(pk__in=keys).delete()[0]
    logger.info("session_purge deleted=%d", purged)


@cron("0 3 * * *")  # type: ignore[untyped-decorator]  # Daily at 3:00 AM UTC
@dramatiq.actor(queue_name="user_purge_cron", max_retries=1, time_limit=300000)
def purge_soft_deleted_users() -> Any:
    """
    Permanently delete users whose soft-delete grace period has expired.

    Runs daily. Finds users where is_active=False, deleted_at is set,
    and deleted_at is older than SOFT_DELETE_GRACE_DAYS (14 days).
    """
    from datetime import timedelta

    from django.contrib.auth import get_user_model
    from django.utils import timezone

    from sbomify.apps.core.services.account_deletion import SOFT_DELETE_GRACE_DAYS, hard_delete_user

    User = get_user_model()

    cutoff = timezone.now() - timedelta(days=SOFT_DELETE_GRACE_DAYS)
    users_to_purge = User.objects.filter(
        is_active=False,
        deleted_at__isnull=False,
        deleted_at__lte=cutoff,
    )

    if not users_to_purge.exists():
        logger.info("No soft-deleted users to purge")
        return

    purged = 0
    errors = 0
    for user in users_to_purge.iterator():
        try:
            if hard_delete_user(user):
                purged += 1
            else:
                errors += 1
        except Exception:
            logger.exception("Failed to hard-delete user %s", user.id)
            errors += 1

    logger.info("Purge complete: purged=%d, errors=%d", purged, errors)
