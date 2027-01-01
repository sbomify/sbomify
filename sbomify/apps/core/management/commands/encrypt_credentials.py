"""Write every stored credential again with the current encryption key.

Run it once after setting ``CREDENTIAL_ENCRYPTION_KEY``, and again after
replacing the key. It is safe to repeat and safe while sbomify is running.
"""

from __future__ import annotations

from typing import Any

from allauth.socialaccount.models import SocialToken
from django.apps import apps
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from sbomify.apps.core.credentials import EncryptedTextField, UnreadableCredential


class Command(BaseCommand):
    help = "Encrypt the stored credentials of connected services with CREDENTIAL_ENCRYPTION_KEY."

    def add_arguments(self, parser: Any) -> None:
        parser.add_argument(
            "--decrypt",
            action="store_true",
            help="Store them unencrypted again, before going back to a release that cannot read them. "
            "Move the key to CREDENTIAL_ENCRYPTION_KEY_FALLBACK first.",
        )

    def handle(self, *args: Any, **options: Any) -> None:
        # Nothing reads these. A release that still saved them may have run
        # again since the migration that deleted them, in a rollout or a rollback.
        # Before the checks, so an installation without a key can delete them too.
        SocialToken.objects.all().delete()

        if options["decrypt"] and settings.CREDENTIAL_ENCRYPTION_KEY:
            raise CommandError("Move CREDENTIAL_ENCRYPTION_KEY to CREDENTIAL_ENCRYPTION_KEY_FALLBACK before --decrypt.")
        if not options["decrypt"] and not settings.CREDENTIAL_ENCRYPTION_KEY:
            raise CommandError("CREDENTIAL_ENCRYPTION_KEY is not set.")

        written = unreadable = 0
        for model in apps.get_models():
            names = [f.attname for f in model._meta.local_concrete_fields if isinstance(f, EncryptedTextField)]
            if not names:
                continue
            rows = model._base_manager.all()
            for pk in list(rows.values_list("pk", flat=True)):
                # Locked, so a token that is being refreshed is not put back to its old value.
                with transaction.atomic():
                    stored = rows.select_for_update().filter(pk=pk).values(*names).first()
                    if stored is None:
                        continue
                    rows.filter(pk=pk).update(**stored)
                written += 1
                unreadable += any(isinstance(value, UnreadableCredential) for value in stored.values())

        self.stdout.write(f"Wrote {written - unreadable} rows.")
        if unreadable:
            raise CommandError(
                f"{unreadable} rows hold a credential that none of the configured keys can read. They were left as "
                "they are. Set the key they were encrypted with, or enter those credentials again."
            )
