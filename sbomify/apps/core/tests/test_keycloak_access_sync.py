"""An account loses its access here when Keycloak takes it away, and gets it back the same way."""

from __future__ import annotations

from typing import Any
from unittest.mock import MagicMock

import pytest
from allauth.socialaccount.models import SocialAccount
from django.test import Client
from django.urls import reverse

from keycloak import KeycloakError
from sbomify.apps.access_tokens.models import AccessToken
from sbomify.apps.access_tokens.utils import create_personal_access_token, get_user_from_personal_access_token
from sbomify.apps.core import cron
from sbomify.apps.core.models import User
from sbomify.apps.core.services import keycloak_access
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.teams.models import Member

pytestmark = pytest.mark.django_db


class Realm:
    """The realm's users by ID, and whether each is enabled."""

    def __init__(self, admin: MagicMock) -> None:
        self.users: dict[str, bool] = {}
        self.hidden: set[str] = set()
        self.admin = admin
        admin.get_users.side_effect = lambda query: [
            {"id": uid, "enabled": enabled} for uid, enabled in self.users.items() if uid not in self.hidden
        ]
        admin.get_user.side_effect = self._get

    def _get(self, uid: str) -> dict[str, Any]:
        if uid not in self.users:
            raise KeycloakError(response_code=404, response_body=b'{"error":"User not found"}')
        return {"id": uid, "enabled": self.users[uid]}


@pytest.fixture
def realm(mocker: Any, settings: Any) -> Realm:
    settings.USE_KEYCLOAK = True
    manager = mocker.patch("sbomify.apps.core.services.keycloak_access.KeycloakManager").return_value
    realm = Realm(manager.admin_client)
    _member(realm, "colleague")
    return realm


def _member(realm: Realm, name: str, *more_uids: str) -> User:
    user = User.objects.create_user(username=name, email=f"{name}@example.com")
    for uid in (name, *more_uids):
        SocialAccount.objects.create(user=user, provider="keycloak", uid=uid)
        realm.users[uid] = True
    return user


def _is_active(user: User) -> bool:
    return User.objects.get(pk=user.pk).is_active


@pytest.mark.parametrize("removal", ["disabled", "deleted"])
def test_sessions_and_tokens_stop_and_come_back(
    realm: Realm, sample_team_with_owner_member: Member, removal: str
) -> None:
    user = _member(realm, "leaver")
    Member.objects.create(user=user, team=sample_team_with_owner_member.team, role="admin")
    token = create_personal_access_token(user)
    AccessToken.objects.create(user=user, encoded_token=token, description="CI")
    client = Client()
    setup_authenticated_client_session(client, sample_team_with_owner_member.team, user)

    def access() -> tuple[int, bool]:
        return client.get(reverse("core:dashboard")).status_code, get_user_from_personal_access_token(token) == user

    assert access() == (200, True)

    if removal == "disabled":
        realm.users["leaver"] = False
    else:
        del realm.users["leaver"]
    cron.sync_keycloak_access()
    assert access() == (302, False)

    realm.users["leaver"] = True
    cron.sync_keycloak_access()
    assert access() == (200, True)
    assert _is_active(User.objects.get(username="colleague"))


def test_an_account_staff_deactivated_stays_that_way(realm: Realm) -> None:
    user = _member(realm, "suspended")
    User.objects.filter(pk=user.pk).update(is_active=False)

    cron.sync_keycloak_access()

    assert not _is_active(user)


def test_staff_can_overrule_both_ways(realm: Realm) -> None:
    user = _member(realm, "leaver")
    realm.users["leaver"] = False
    cron.sync_keycloak_access()

    # Back at Keycloak, switched on by staff, and later switched off by staff.
    realm.users["leaver"] = True
    User.objects.filter(pk=user.pk).update(is_active=True)
    cron.sync_keycloak_access()
    User.objects.filter(pk=user.pk).update(is_active=False)
    cron.sync_keycloak_access()

    assert not _is_active(user)


@pytest.mark.parametrize("last", ["disabled", "deleted"])
def test_any_enabled_identity_keeps_the_account(realm: Realm, last: str) -> None:
    user = _member(realm, "two", "two-other")
    realm.users["two"] = False
    cron.sync_keycloak_access()
    assert _is_active(user)

    if last == "disabled":
        realm.users["two-other"] = False
    else:
        del realm.users["two-other"]
    cron.sync_keycloak_access()
    assert not _is_active(user)


def test_an_account_without_a_keycloak_identity_is_left_alone(realm: Realm) -> None:
    user = User.objects.create_user(username="local", email="local@example.com")

    cron.sync_keycloak_access()

    assert _is_active(user)


def test_another_realm_deactivates_nobody(realm: Realm) -> None:
    user = _member(realm, "member")
    realm.users = {"someone-else": True}

    cron.sync_keycloak_access()

    assert _is_active(user)


def test_many_missing_at_once_are_kept_but_a_disabled_one_is_not(realm: Realm) -> None:
    missing = [_member(realm, f"missing-{n}") for n in range(keycloak_access.MAX_MISSING + 1)]
    disabled = _member(realm, "disabled")
    realm.users = {"colleague": True, "disabled": False}

    cron.sync_keycloak_access()

    assert all(_is_active(user) for user in missing)
    assert not _is_active(disabled)


@pytest.mark.parametrize(
    ("gone", "linked", "kept"),
    [(8, 9, True), (3, 5, True), (3, 6, False), (2, 3, False), (10, 20, False), (11, 20, True)],
)
def test_most_of_a_small_installation_missing_is_another_realm_too(
    realm: Realm, gone: int, linked: int, kept: bool
) -> None:
    missing = [_member(realm, f"missing-{n}") for n in range(gone)]
    for n in range(linked - gone - 1):
        _member(realm, f"present-{n}")
    for user in missing:
        del realm.users[user.username]

    cron.sync_keycloak_access()

    assert {_is_active(user) for user in missing} == {kept}


def test_someone_the_listing_skipped_is_looked_up(realm: Realm) -> None:
    user = _member(realm, "skipped")
    realm.hidden = {"skipped"}

    cron.sync_keycloak_access()

    assert _is_active(user)


@pytest.mark.parametrize("call", ["get_users", "get_user"])
@pytest.mark.parametrize("code", [None, 401, 403, 404, 500])
def test_an_answer_that_is_not_an_answer_deactivates_nobody(realm: Realm, call: str, code: int | None) -> None:
    user = _member(realm, "member")
    realm.hidden = {"member"}
    getattr(realm.admin, call).side_effect = KeycloakError("no", response_code=code)

    cron.sync_keycloak_access()

    assert _is_active(user)


def test_it_is_off_for_another_provider(realm: Realm, settings: Any) -> None:
    settings.USE_KEYCLOAK = False
    user = _member(realm, "member")
    realm.users["member"] = False

    cron.sync_keycloak_access()

    assert _is_active(user)
    realm.admin.get_users.assert_not_called()
