"""Deleting an account ends its sign-in at Keycloak too, however long Keycloak takes to answer."""

from __future__ import annotations

from datetime import timedelta
from typing import Any
from unittest.mock import MagicMock

import pytest
from allauth.socialaccount.models import SocialAccount
from django.core.management import CommandError, call_command
from django.utils import timezone

from keycloak import KeycloakError
from sbomify.apps.core import tasks
from sbomify.apps.core.models import User
from sbomify.apps.core.services.account_deletion import hard_delete_user, soft_delete_user_account
from sbomify.settings import _uses_keycloak


@pytest.fixture
def keycloak(mocker: Any) -> MagicMock:
    return mocker.patch("sbomify.apps.core.keycloak_utils.KeycloakManager").return_value


@pytest.fixture
def queued(mocker: Any, settings: Any) -> MagicMock:
    settings.USE_KEYCLOAK = True
    return mocker.patch.object(tasks.end_keycloak_access, "send")


def _user(*uids: str, deleted: bool = False) -> User:
    state = {"is_active": False, "deleted_at": timezone.now() - timedelta(days=15)} if deleted else {}
    user = User.objects.create_user(username="leaver", email="leaver@example.com", **state)
    for uid in uids:
        SocialAccount.objects.create(user=user, provider="keycloak", uid=uid)
    return user


@pytest.mark.parametrize(
    ("value", "discovery_url", "expected"),
    [
        ("", "", True),
        ("", "https://idp.example.com/.well-known/openid-configuration", False),
        ("true", "https://keycloak.example.com/realms/x/.well-known/openid-configuration", True),
        ("false", "", False),
    ],
)
def test_keycloak_is_assumed_unless_another_provider_is_configured(
    value: str, discovery_url: str, expected: bool
) -> None:
    assert _uses_keycloak(value, discovery_url) is expected


@pytest.mark.django_db
def test_deleting_an_account_queues_disabling_every_identity(
    queued: MagicMock, django_capture_on_commit_callbacks: Any
) -> None:
    user = _user("uid-1", "uid-2")

    with django_capture_on_commit_callbacks() as callbacks:
        assert soft_delete_user_account(user).ok
    queued.assert_not_called()
    for callback in callbacks:
        callback()

    assert sorted(call.args for call in queued.call_args_list) == [("disable", "uid-1"), ("disable", "uid-2")]


@pytest.mark.django_db
def test_the_purge_queues_deleting_the_identity(queued: MagicMock, django_capture_on_commit_callbacks: Any) -> None:
    user = _user("uid-1", deleted=True)

    with django_capture_on_commit_callbacks(execute=True):
        assert hard_delete_user(user)

    assert not SocialAccount.objects.exists()
    queued.assert_called_once_with("delete", "uid-1")


@pytest.mark.django_db
def test_nothing_is_queued_for_another_provider(
    queued: MagicMock, settings: Any, django_capture_on_commit_callbacks: Any
) -> None:
    settings.USE_KEYCLOAK = False

    with django_capture_on_commit_callbacks(execute=True):
        assert soft_delete_user_account(_user("uid-1")).ok

    queued.assert_not_called()


@pytest.mark.django_db
def test_a_broker_outage_does_not_undo_the_deletion(
    queued: MagicMock, mocker: Any, django_capture_on_commit_callbacks: Any
) -> None:
    queued.side_effect = OSError("the broker is down")
    log = mocker.patch("sbomify.apps.core.services.account_deletion.logger")
    user = _user("uid-1")

    with django_capture_on_commit_callbacks(execute=True):
        assert soft_delete_user_account(user).ok

    assert "uid-1" in log.critical.call_args.args


@pytest.mark.django_db
def test_the_worker_needs_no_local_row(keycloak: MagicMock) -> None:
    tasks.end_keycloak_access("disable", "uid-1")
    tasks.end_keycloak_access("delete", "uid-1")

    keycloak.disable_user.assert_called_once_with("uid-1")
    keycloak.delete_user.assert_called_once_with("uid-1")


@pytest.mark.django_db
@pytest.mark.parametrize("action", ["disable", "delete"])
def test_an_account_that_is_back_keeps_its_sign_in(keycloak: MagicMock, action: str) -> None:
    """Restored within the grace period, or signed up again while the change waited for Keycloak."""
    _user("uid-1")

    tasks.end_keycloak_access(action, "uid-1")

    keycloak.disable_user.assert_not_called()
    keycloak.delete_user.assert_not_called()


@pytest.mark.django_db
def test_a_refusal_is_retried_for_weeks_and_then_reported(keycloak: MagicMock, mocker: Any) -> None:
    keycloak.disable_user.side_effect = KeycloakError("forbidden", response_code=403)
    log = mocker.patch.object(tasks, "logger")

    with pytest.raises(KeycloakError):
        tasks.end_keycloak_access("disable", "uid-1")

    options = tasks.end_keycloak_access.options
    assert options["max_retries"] >= 20
    message = tasks.end_keycloak_access.message("disable", "uid-1")
    getattr(tasks, options["on_retry_exhausted"])(message.asdict(), {"retries": 20, "max_retries": 20})
    assert "uid-1" in log.critical.call_args.args


@pytest.mark.django_db
def test_realm_setup_says_which_credentials_it_needs(settings: Any) -> None:
    settings.KEYCLOAK_ADMIN_USERNAME = settings.KEYCLOAK_ADMIN_PASSWORD = ""

    with pytest.raises(CommandError, match="KEYCLOAK_ADMIN_USERNAME"):
        call_command("migrate_to_keycloak")
