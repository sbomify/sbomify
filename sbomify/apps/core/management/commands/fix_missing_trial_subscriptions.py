"""
Management command to start the trials that failed because the owner had no email address.

Sign-up once created a user without the email address the identity provider sent.
Stripe refused the trial, and the workspace was left without plan limits. Every
other way to create a workspace writes limits, free ones included, so workspaces
without limits whose owner has no email address are the ones this command repairs.
Those whose owner has an email address by now are listed, and repaired with --user-id.

It can take the address from the owner's social account and then start the trial.
It only shows what it would do unless --apply is given.
"""

from __future__ import annotations

from typing import Any

from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.core.management.base import BaseCommand, CommandError
from django.core.validators import validate_email
from django.db.models import Q

from sbomify.apps.billing.config import is_billing_enabled
from sbomify.apps.teams.models import Member, Workspace
from sbomify.apps.teams.utils import setup_trial_subscription

User = get_user_model()


class Command(BaseCommand):
    help = "Start the trials that failed because the workspace owner had no email address"

    def add_arguments(self, parser: Any) -> None:
        mode = parser.add_mutually_exclusive_group()
        mode.add_argument(
            "--dry-run",
            action="store_true",
            help="Show what would be done without making changes. This is the default",
        )
        mode.add_argument(
            "--apply",
            action="store_true",
            help="Make the changes",
        )
        parser.add_argument(
            "--fix-emails",
            action="store_true",
            help="Set a missing email address from the owner's social accounts",
        )
        parser.add_argument(
            "--create-subscriptions",
            action="store_true",
            help="Start the missing trial where the owner has an email address",
        )
        parser.add_argument(
            "--user-id",
            type=int,
            help="Only this owner, who may have an email address by now",
        )

    def handle(self, *args: Any, **options: Any) -> None:
        apply: bool = options["apply"]
        fix_emails: bool = options["fix_emails"]
        create_subscriptions: bool = options["create_subscriptions"]
        user_id: int | None = options["user_id"]

        if not is_billing_enabled():
            self.stdout.write(self.style.WARNING("Billing is not enabled. No subscriptions will be created."))
            return

        if not fix_emails and not create_subscriptions:
            self.stdout.write(self.style.WARNING("Please specify --fix-emails and/or --create-subscriptions."))
            return

        workspaces = Workspace.objects.filter(
            Q(billing_plan__isnull=True) | Q(billing_plan=Workspace.Plan.COMMUNITY), billing_plan_limits__isnull=True
        )
        owners = Member.objects.filter(
            team__in=workspaces, role="owner", user__is_active=True, user__deleted_at__isnull=True
        )
        owners = owners.select_related("user", "team").order_by("pk")
        if user_id is None:
            selected = owners.filter(user__email="")
        elif User.objects.filter(pk=user_id).exists():
            selected = owners.filter(user_id=user_id)
        else:
            raise CommandError(f"User with ID {user_id} not found")

        emails = trials = failures = 0
        settled: set[int] = set()
        # One object per owner, so an address found for one workspace holds for the next.
        users: dict[int, Any] = {}

        for owner in selected:
            user, workspace = users.setdefault(owner.user_id, owner.user), owner.team
            # A co-owner had it, or it got a plan while this ran.
            if workspace.pk in settled or not workspaces.filter(pk=workspace.pk).exists():
                continue

            self.stdout.write(f"\nWorkspace {workspace.name} ({workspace.key}), owner {user.username} (ID: {user.pk})")

            if not user.email and fix_emails and (email := self.recovered_email(user)):
                self.stdout.write(f"  {'Setting' if apply else 'Would set'} the owner's email address to {email}")
                user.email = email
                if apply:
                    user.save(update_fields=["email"])
                emails += 1

            if not user.email:
                self.stdout.write(self.style.WARNING("  Skipped: the owner has no email address"))
                continue

            if not create_subscriptions:
                continue

            settled.add(workspace.pk)
            self.stdout.write(f"  {'Starting' if apply else 'Would start'} a Business trial, billed to {user.email}")
            if not apply or setup_trial_subscription(user, workspace):
                trials += 1
            else:
                failures += 1
                self.stdout.write(self.style.ERROR("  Failed, see the log. The workspace is on the Community plan now"))

        if user_id is None:
            # Nothing says why these have no limits, so a person decides.
            for owner in owners.exclude(user__email="").exclude(team__in=settled):
                self.stdout.write(
                    self.style.WARNING(
                        f"\nNot selected: workspace {owner.team.name} ({owner.team.key}) has no plan limits, but its "
                        f"owner has an email address. If its trial failed, use --user-id={owner.user_id}"
                    )
                )

        self.stdout.write(f"\nEmail addresses: {emails}. Trials: {trials}. Failures: {failures}.")
        if not apply:
            self.stdout.write(self.style.WARNING("DRY RUN: no changes were made. Use --apply to make them."))

    def recovered_email(self, user: Any) -> str:
        """The first valid address in the user's social accounts that no other account has, or ""."""
        for social_account in user.socialaccount_set.order_by("pk"):
            data = social_account.extra_data or {}
            # OpenID Connect claims are at the top in older rows, one level down in newer ones.
            for claims in (data, data.get("userinfo") or {}, data.get("id_token") or {}):
                for field in ("email", "emailAddress", "mail"):
                    email = str(claims.get(field) or "").strip().lower()
                    try:
                        validate_email(email)
                    except ValidationError:
                        continue
                    if not User.objects.filter(email__iexact=email).exclude(pk=user.pk).exists():
                        return email
                    self.stdout.write(self.style.WARNING(f"  {email} belongs to another account"))
        return ""
