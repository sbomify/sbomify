from django.apps import AppConfig


class SecurityReportsConfig(AppConfig):
    default_auto_field = "django.db.models.BigAutoField"
    name = "sbomify.apps.security_reports"
    label = "security_reports"

    def ready(self) -> None:
        """Register the digest's actor, or the scheduler queues it into a worker that has never heard of it."""
        from . import cron  # noqa: F401
