"""Scheduled bug bounty work: the morning digest, closing reports nobody answered, and retention."""

import dramatiq
from dramatiq_crontab import cron

from sbomify.logging import getLogger

from .notify import send_digests
from .services import close_silent_reports, delete_expired

logger = getLogger(__name__)


# 08:00 UTC, the hour of the vulnerability digest.
@cron("0 8 * * *")  # type: ignore[untyped-decorator]
@dramatiq.actor(queue_name="security_reports_cron", max_retries=0, time_limit=300000)
def send_report_digests() -> None:
    """Email each person who can triage a workspace's reports what waits there."""
    send_digests()


@cron("30 3 * * *")  # type: ignore[untyped-decorator]
@dramatiq.actor(queue_name="security_reports_cron", max_retries=0, time_limit=300000)
def auto_close_silent_reports() -> None:
    """Close each report whose researcher has not answered the team's question in 30 days."""
    logger.info("security_reports_auto_close closed=%d", close_silent_reports())


@cron("45 3 * * *")  # type: ignore[untyped-decorator]
@dramatiq.actor(queue_name="security_reports_cron", max_retries=0, time_limit=300000)
def delete_expired_reports() -> None:
    """Delete closed reports past their workspace's retention period."""
    logger.info("security_reports_retention deleted=%d", delete_expired())
