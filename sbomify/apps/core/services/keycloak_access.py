"""Accounts follow their Keycloak user: disabled or deleted there, deactivated here.

A session and a personal access token both outlive the sign-in that made them,
so without this someone removed at the identity provider keeps them until they
expire. A deactivated account can use neither, and loses neither: when Keycloak
lets the person in again, everything works as before.
"""

from __future__ import annotations

from collections import defaultdict
from typing import Any

from allauth.socialaccount.models import SocialAccount
from django.contrib.auth.models import Group
from django.db import transaction
from django.db.models import QuerySet

from keycloak import KeycloakError
from sbomify.apps.core.keycloak_utils import KeycloakManager, is_missing_user
from sbomify.apps.core.models import User
from sbomify.logging import getLogger

logger = getLogger(__name__)

# Marks the accounts deactivated here, which are the only ones reactivated here:
# one that staff deactivated stays that way. A group shows in the admin, and
# taking an account out of it keeps the account deactivated for good.
DEACTIVATED_GROUP = "Deactivated by Keycloak"

# More users than this gone at once is a realm that was replaced or restored from
# an old backup, not people leaving. In a small installation ten can be everyone,
# so most of the accounts are too many there, once it is more than two.
MAX_MISSING = 10
MAX_MISSING_SHARE = 0.2


def _too_many_missing(missing: int, linked: int) -> bool:
    return missing > max(MAX_MISSING, MAX_MISSING_SHARE * linked) or missing > max(2, linked / 2)


def deactivated_by_keycloak() -> QuerySet[User]:
    return User.objects.filter(groups__name=DEACTIVATED_GROUP, is_active=False, deleted_at__isnull=True)


def _deactivate(user: User) -> None:
    group, _ = Group.objects.get_or_create(name=DEACTIVATED_GROUP)
    with transaction.atomic():
        # Not save(): the account may have been deleted since it was read.
        if User.objects.filter(pk=user.pk, is_active=True, deleted_at__isnull=True).update(is_active=False):
            user.groups.add(group)
            logger.warning("Deactivated user %s: Keycloak no longer lets them sign in", user.pk)


def reactivate(user: User) -> None:
    """Undo ``_deactivate`` for someone Keycloak lets in again. Leaves any other inactive account alone."""
    with transaction.atomic():
        if not deactivated_by_keycloak().filter(pk=user.pk).exists():
            return
        user.is_active = True
        user.save(update_fields=["is_active"])
        user.groups.remove(Group.objects.get(name=DEACTIVATED_GROUP))
    logger.info("Reactivated user %s: Keycloak lets them sign in again", user.pk)


def _is_gone(admin: Any, uid: str) -> bool:
    try:
        admin.get_user(uid)
    except KeycloakError as e:
        if is_missing_user(e):
            return True
        raise
    return False


def sync_keycloak_access() -> None:
    """Deactivate the accounts Keycloak shuts out, and reactivate those it lets in again.

    Raises:
        KeycloakError: the users could not be read. Nothing is deactivated on a guess.
    """
    admin = KeycloakManager().admin_client
    enabled = {user["id"]: bool(user.get("enabled")) for user in admin.get_users({"briefRepresentation": "true"})}

    # An account linked to several Keycloak users is let in by any of them.
    identities: defaultdict[int, set[str]] = defaultdict(set)
    linked = SocialAccount.objects.filter(provider="keycloak", user__deleted_at__isnull=True)
    for user_id, uid in linked.values_list("user_id", "uid"):
        identities[user_id].add(uid)
    if not identities:
        return
    if enabled.keys().isdisjoint(set().union(*identities.values())):
        logger.error("Keycloak's realm has none of the users who sign in here. No account was changed.")
        return
    let_in = {user_id for user_id, uids in identities.items() if any(enabled.get(uid) for uid in uids)}

    # Staff may have switched an account back on by hand. Its mark must not undo
    # a later decision of theirs to switch it off.
    for user in User.objects.filter(groups__name=DEACTIVATED_GROUP, is_active=True, pk__in=let_in):
        user.groups.remove(Group.objects.get(name=DEACTIVATED_GROUP))
    for user in deactivated_by_keycloak().filter(pk__in=let_in):
        reactivate(user)

    shut_out = User.objects.filter(pk__in=identities.keys() - let_in, is_active=True)
    disabled = [user for user in shut_out if identities[user.pk] <= enabled.keys()]
    missing = [user for user in shut_out if not identities[user.pk] <= enabled.keys()]
    if _too_many_missing(len(missing), len(identities)):
        logger.error(
            "Keycloak's realm is missing the users of %d of %d accounts. That looks like another realm or an old "
            "backup, so these accounts stay active.",
            len(missing),
            len(identities),
        )
        missing = []

    for user in disabled:
        _deactivate(user)
    for user in missing:
        # The list is read page by page and can skip someone while it changes.
        if all(_is_gone(admin, uid) for uid in identities[user.pk] - enabled.keys()):
            _deactivate(user)
