"""Command to migrate users from Django to Keycloak."""

from __future__ import annotations

import logging
import os
import secrets
import string
from typing import Any

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from sbomify.apps.core.keycloak_utils import KeycloakManager
from sbomify.apps.core.models import User
from sbomify.apps.ops.services.populations import people

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    """Command to migrate users from Django to Keycloak."""

    help = "Migrate existing users from Django to Keycloak"

    def add_arguments(self, parser: Any) -> Any:
        """Add command arguments."""
        parser.add_argument(
            "--send-reset-emails",
            action="store_true",
            help="Send password reset emails to migrated users",
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Perform a dry run without actually creating users in Keycloak",
        )
        parser.add_argument(
            "--user-email",
            type=str,
            help="Migrate a specific user by email",
        )
        parser.add_argument(
            "--skip-realm-setup",
            action="store_true",
            help="Skip checking and creating realm and client",
        )

    def handle(self, *args: Any, **options: Any) -> Any:
        """Run the command."""
        dry_run = options["dry_run"]
        send_reset_emails = options["send_reset_emails"]
        specific_email = options["user_email"]
        skip_realm_setup = options["skip_realm_setup"]

        if dry_run:
            self.stdout.write(self.style.WARNING("Running in dry run mode. No changes will be made in Keycloak."))

        if (
            not skip_realm_setup
            and not dry_run
            and not (settings.KEYCLOAK_ADMIN_USERNAME and settings.KEYCLOAK_ADMIN_PASSWORD)
        ):
            raise CommandError(
                "Setting up the realm needs a Keycloak administrator. Set KEYCLOAK_ADMIN_USERNAME and "
                "KEYCLOAK_ADMIN_PASSWORD, or pass --skip-realm-setup."
            )

        # Initialize Keycloak manager
        try:
            keycloak_manager = KeycloakManager()
        except Exception as e:
            raise CommandError(f"Failed to initialize Keycloak manager: {str(e)}")

        # Check and create realm and client if needed
        if not skip_realm_setup and not dry_run:
            try:
                self.setup_keycloak_realm_and_client(keycloak_manager)
            except Exception as e:
                raise CommandError(f"Failed to setup Keycloak realm and client: {str(e)}")

        # Get users to migrate
        users = people()
        if specific_email:
            users = users.filter(email__iexact=specific_email)
            ids = sorted(users.values_list("id", flat=True))
            if not ids:
                raise CommandError(f"User with email {specific_email} not found")
            if len(ids) > 1:
                raise CommandError(f"Accounts {ids} share the email {specific_email}; resolve them first")

        self.stdout.write(f"Found {users.count()} users to migrate")

        success_count = 0
        existing_count = 0
        error_count = 0

        # Migrate users
        for user in users:
            try:
                if self.migrate_user(user, keycloak_manager, dry_run, send_reset_emails):
                    success_count += 1
                else:
                    existing_count += 1
            except Exception as e:
                error_count += 1
                self.stdout.write(self.style.ERROR(f"Failed to migrate user {user.email}: {str(e)}"))
                logger.error(f"Failed to migrate user {user.email}: {str(e)}")

        # Report results
        self.stdout.write(
            self.style.SUCCESS(
                f"Migration completed. {success_count} users migrated successfully, "
                f"{existing_count} already in Keycloak, {error_count} failed."
            )
        )

    def setup_keycloak_realm_and_client(self, keycloak_manager: KeycloakManager) -> None:
        """Check and create Keycloak realm and client if they don't exist."""
        self.stdout.write("Checking Keycloak realm and client configuration...")

        # Ensure realm and client exist
        client_secret = keycloak_manager.ensure_realm_and_client()

        # If client secret is different from the one in settings, update it
        if client_secret and client_secret != settings.KEYCLOAK_CLIENT_SECRET:
            self.stdout.write(
                self.style.WARNING(
                    "Client secret in Keycloak is different from KEYCLOAK_CLIENT_SECRET in settings. "
                    "Copy it from the client's Credentials tab in the Keycloak admin console."
                )
            )

            # Try to update the .env file if possible
            env_file_path = os.path.join(settings.BASE_DIR, ".env")
            if os.path.exists(env_file_path):
                try:
                    self.update_env_file(env_file_path, "KEYCLOAK_CLIENT_SECRET", client_secret)
                    self.stdout.write(self.style.SUCCESS("Updated KEYCLOAK_CLIENT_SECRET in .env file"))
                except Exception as e:
                    self.stdout.write(
                        self.style.WARNING(
                            f"Failed to update .env file: {str(e)}. Please update KEYCLOAK_CLIENT_SECRET manually"
                        )
                    )
            else:
                self.stdout.write(self.style.WARNING(".env file not found. Please manually update your configuration"))

        self.stdout.write(self.style.SUCCESS("Keycloak realm and client are properly configured"))

    def update_env_file(self, file_path: str, key: str, value: str) -> None:
        """Update a value in .env file."""
        with open(file_path, "r") as file:
            lines = file.readlines()

        key_exists = False
        for i, line in enumerate(lines):
            if line.startswith(f"{key}="):
                lines[i] = f"{key}={value}\n"
                key_exists = True
                break

        if not key_exists:
            lines.append(f"{key}={value}\n")

        with open(file_path, "w") as file:
            file.writelines(lines)

    def migrate_user(
        self, user: User, keycloak_manager: KeycloakManager, dry_run: bool, send_reset_email: bool
    ) -> bool:
        """Migrate a user to Keycloak. Returns False for one who is already there."""
        if not user.email:
            self.stdout.write(self.style.WARNING(f"Skipping user {user.username} - no email address"))
            return True

        self.stdout.write(f"Migrating user {user.username} ({user.email})")

        # In dry run mode, just log what would happen
        if dry_run:
            self.stdout.write(f"  Would create user {user.username} ({user.email}) in Keycloak")
            if send_reset_email:
                self.stdout.write(f"  Would send password reset email to {user.email}")
            return True

        # Create user in Keycloak
        user_id, created = keycloak_manager.create_user(
            username=user.username,
            email=user.email,
            first_name=user.first_name,
            last_name=user.last_name,
        )
        if not created:
            # They may sign in with a password of their own, which is not ours to replace.
            self.stdout.write(f"  {user.email} is already in Keycloak, left unchanged")
            return False

        self.stdout.write(self.style.SUCCESS(f"  Created user {user.username} in Keycloak with ID {user_id}"))

        # Set a random temporary password (required by Keycloak)
        random_password = self.generate_random_password()
        keycloak_manager.set_temporary_password(user_id, random_password, True)

        # In development mode, indicate that password was set without showing it
        if settings.DEBUG:
            self.stdout.write(
                self.style.WARNING(
                    f"  DEV MODE: Temporary password set for {user.username} (password not displayed for security)"
                )
            )

        # Send password reset email if requested
        if send_reset_email:
            success = keycloak_manager.request_password_reset_email(user.email)
            if success:
                self.stdout.write(self.style.SUCCESS(f"  Sent password reset email to {user.email}"))
            else:
                self.stdout.write(self.style.ERROR(f"  Failed to send password reset email to {user.email}"))
        return True

    def generate_random_password(self, length: int = 16) -> str:
        """Generate a random password."""
        alphabet = string.ascii_letters + string.digits + string.punctuation
        return "".join(secrets.choice(alphabet) for _ in range(length))
