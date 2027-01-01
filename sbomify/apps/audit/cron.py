"""Periodic tasks for the audit log."""

from __future__ import annotations

import dramatiq
from dramatiq_crontab import cron

from sbomify.logging import getLogger

logger = getLogger(__name__)


@cron("30 3 * * *")  # type: ignore[untyped-decorator]  # Daily at 3:30 AM UTC
@dramatiq.actor(queue_name="audit_retention_cron", max_retries=1, time_limit=1800000)
def purge_expired_audit_events() -> None:
    """Delete audit events past their workspace's retention window."""
    from .services import purge_expired

    deleted = purge_expired()
    logger.info("audit_retention_purge deleted=%d", deleted)


@cron("0 4 * * Sun")  # type: ignore[untyped-decorator]  # Sundays at 4:00 AM UTC
@dramatiq.actor(queue_name="audit_retention_cron", max_retries=1, time_limit=1800000)
def verify_audit_chains() -> None:
    """Log an error for every workspace whose hash chain shows an event changed or removed by hand."""
    from .db import verify_chain
    from .models import AuditChainHead, AuditEvent

    # Both tables: a chain whose head was removed is named by its events alone.
    heads = AuditChainHead.objects.values_list("workspace_id")
    for (workspace_id,) in heads.union(AuditEvent.objects.order_by().values_list("workspace_id")):
        report = verify_chain(workspace_id)
        if not report.ok:
            logger.error(
                "audit_chain_broken workspace=%s entries=%s problems=%s",
                workspace_id,
                report.broken[:20],
                report.problems,
            )
