"""
Signal handlers for tracking onboarding progress.
"""

from __future__ import annotations

from typing import Any

from django.db import transaction
from django.db.models.signals import post_save
from django.dispatch import receiver

from sbomify.apps.core.models import Component, User
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.teams.models import Workspace
from sbomify.logging import getLogger

from .models import OnboardingStatus

logger = getLogger(__name__)


@receiver(post_save, sender=User)
def create_onboarding_status(sender: type[Any], instance: User, created: bool, **kwargs: Any) -> None:
    """
    Create an OnboardingStatus record when a new user is created and queue welcome email.

    Args:
        sender: The User model class
        instance: The User instance that was saved
        created: Whether this is a new user
        **kwargs: Additional keyword arguments
    """
    if created:
        # Synthetic OIDC bot identities are not people: they have no inbox
        # (``@sbomify.local`` is non-routable) and nothing to onboard. Skip
        # both the status row and the welcome email rather than queueing a
        # task that can only fail at the mailer.
        from sbomify.apps.oidc.services import is_synthetic_bot_user

        if is_synthetic_bot_user(instance):
            logger.debug("Skipping onboarding for synthetic bot user %s", instance.id)
            return

        try:
            OnboardingStatus.objects.create(user=instance)
            logger.info("Created onboarding status for user %s", instance.id)
        except Exception as e:
            logger.error("Failed to create onboarding status for user %s: %s", instance.id, e, exc_info=True)
            return

        try:
            from .tasks import queue_welcome_email

            task_id = queue_welcome_email(instance)
            logger.info("Queued welcome email task %s for user %s", task_id, instance.id)
        except Exception as e:
            logger.error("Failed to queue welcome email for user %s: %s", instance.id, e, exc_info=True)


@receiver(post_save, sender=Component)
def track_first_component_creation(sender: type[Any], instance: Component, created: bool, **kwargs: Any) -> None:
    """
    Track when a workspace gets its first BOM component.

    Only tracks BOM components for PRIMARY workspace owners to avoid duplicate notifications.

    Args:
        sender: The Component model class
        instance: The Component instance that was saved
        created: Whether this is a new component
        **kwargs: Additional keyword arguments
    """
    if created and instance.team and instance.component_type == Component.ComponentType.BOM:
        try:
            from sbomify.apps.teams.models import Member

            other_bom_components = Component.objects.filter(
                team=instance.team, component_type=Component.ComponentType.BOM
            ).exclude(pk=instance.pk)

            if not other_bom_components.exists():  # This is the first BOM component in the workspace
                # Get PRIMARY owners only (avoid multiple notifications)
                primary_owners = Member.objects.filter(
                    team=instance.team,
                    role="owner",
                    is_default_team=True,  # Only their primary workspace
                ).select_related("user")

                for member in primary_owners:
                    onboarding_status, _ = OnboardingStatus.objects.get_or_create(user=member.user)
                    onboarding_status.mark_component_created()
                    logger.info("Marked first BOM component creation for workspace owner %s", member.user.id)

                from sbomify.apps.core.posthog_service import capture

                component_id = instance.id
                workspace_key = instance.team.key
                distinct_id = workspace_key or "system"
                groups = {"workspace": workspace_key} if workspace_key else None
                transaction.on_commit(
                    lambda: capture(
                        distinct_id,
                        "component:first_created",
                        {"component_id": component_id},
                        groups=groups,
                    )
                )

        except Exception as e:
            logger.error("Failed to track BOM component creation: %s", e, exc_info=True)


@receiver(post_save, sender=SBOM)
def track_first_bom_artifact_upload(sender: type[Any], instance: SBOM, created: bool, **kwargs: Any) -> None:
    """
    Track when a workspace gets its first BOM artifact (SBOM, VEX, CBOM, etc.).

    Only tracks for PRIMARY workspace owners to avoid duplicate notifications.

    Args:
        sender: The SBOM model class
        instance: The SBOM instance that was saved
        created: Whether this is a new BOM artifact
        **kwargs: Additional keyword arguments
    """
    if created and instance.component and instance.component.team:
        try:
            from sbomify.apps.teams.models import Member

            other_boms = SBOM.objects.filter(component__team=instance.component.team).exclude(pk=instance.pk)

            if not other_boms.exists():  # This is the first BOM artifact in the workspace
                # Get PRIMARY owners only (avoid multiple notifications)
                primary_owners = Member.objects.filter(
                    team=instance.component.team,
                    role="owner",
                    is_default_team=True,  # Only their primary workspace
                ).select_related("user")

                for member in primary_owners:
                    onboarding_status, _ = OnboardingStatus.objects.get_or_create(user=member.user)
                    onboarding_status.mark_sbom_uploaded()
                    logger.info("Marked first BOM artifact upload for workspace owner %s", member.user.id)

                from sbomify.apps.core.posthog_service import capture

                team = instance.component.team
                component_id = instance.component.id
                workspace_key = team.key
                distinct_id = workspace_key or "system"
                groups = {"workspace": workspace_key} if workspace_key else None
                transaction.on_commit(
                    lambda: capture(
                        distinct_id,
                        "bom_artifact:first_uploaded",
                        {"component_id": component_id},
                        groups=groups,
                    )
                )

        except Exception as e:
            logger.error("Failed to track BOM artifact upload: %s", e, exc_info=True)


@receiver(post_save, sender=Workspace)
def track_wizard_completion(sender: type[Any], instance: Workspace, created: bool, **kwargs: Any) -> None:
    """
    Track when a user completes the onboarding wizard (team setup).

    Args:
        sender: The Team model class
        instance: The Team instance that was saved
        created: Whether this is a new team
        **kwargs: Additional keyword arguments
    """
    if not created and instance.has_completed_wizard:
        try:
            # Get the team owners not marked yet. This runs on every save of a workspace.
            from sbomify.apps.teams.models import Member

            team_owners = (
                Member.objects.filter(team=instance, role="owner")
                .exclude(user__onboarding_status__has_completed_wizard=True)
                .select_related("user")
            )

            any_transitioned = False
            for member in team_owners:
                onboarding_status, _ = OnboardingStatus.objects.get_or_create(user=member.user)
                if not onboarding_status.has_completed_wizard:
                    onboarding_status.mark_wizard_completed()
                    any_transitioned = True
                    logger.info("Marked wizard completion for user %s", member.user.id)

            if any_transitioned:
                from sbomify.apps.core.posthog_service import capture

                workspace_key = instance.key
                distinct_id = workspace_key or "system"
                groups = {"workspace": workspace_key} if workspace_key else None
                transaction.on_commit(lambda: capture(distinct_id, "onboarding:wizard_completed", groups=groups))

        except Exception as e:
            logger.error("Failed to track wizard completion: %s", e, exc_info=True)
