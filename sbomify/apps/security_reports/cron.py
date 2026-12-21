"""Scheduled bug bounty work: the morning digest."""

import dramatiq
from dramatiq_crontab import cron

from .notify import send_digests


# 08:00 UTC, the hour of the vulnerability digest.
@cron("0 8 * * *")  # type: ignore[untyped-decorator]
@dramatiq.actor(queue_name="security_reports_cron", max_retries=0, time_limit=300000)
def send_report_digests() -> None:
    """Email each person who can triage a workspace's reports what waits there."""
    send_digests()
