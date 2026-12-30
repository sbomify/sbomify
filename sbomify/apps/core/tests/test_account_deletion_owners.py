"""A workspace keeps an owner who can sign in, or it goes with the last person in it."""

from __future__ import annotations

import threading
from datetime import timedelta
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from django.contrib.auth import get_user_model
from django.db import connections
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from sbomify.apps.core.services import account_deletion
from sbomify.apps.core.services.account_deletion import hard_delete_user, soft_delete_user_account
from sbomify.apps.teams.models import Member, Workspace
from sbomify.apps.teams.permissions import check_member_removal, check_role_change

User = get_user_model()

DELETED = {"is_active": False, "deleted_at": timezone.now() - timedelta(days=1)}
DEACTIVATED = {"is_active": False}
GONE = pytest.mark.parametrize("state", [DELETED, DEACTIVATED], ids=["deleted", "deactivated"])


@pytest.fixture(autouse=True)
def no_keycloak(mocker: Any) -> None:
    mocker.patch.object(account_deletion, "_disable_keycloak_user", return_value=True)
    mocker.patch.object(account_deletion, "_delete_keycloak_user", return_value=True)


@pytest.fixture
def stripe_cleanup(mocker: Any) -> MagicMock:
    return mocker.patch("sbomify.apps.billing.tasks.cleanup_stripe_for_deleted_workspace.send")


@pytest.fixture
def team(db: None) -> Workspace:
    return Workspace.objects.create(
        name="Shared",
        key="shared-key",
        billing_plan_limits={"stripe_subscription_id": "sub_test", "stripe_customer_id": "cus_test"},
    )


def _member(team: Workspace, name: str, role: str = "owner", **state: Any) -> Any:
    user = User.objects.create_user(username=name, email=f"{name}@example.com", **state)
    return Member.objects.create(user=user, team=team, role=role)


@GONE
def test_an_owner_who_cannot_sign_in_does_not_let_the_last_one_delete_their_account(
    team: Workspace, state: dict[str, Any]
) -> None:
    owner = _member(team, "owner")
    _member(team, "co-owner", **state)
    _member(team, "colleague", role="member")

    result = soft_delete_user_account(owner.user)

    assert result.status_code == 403
    assert "sole owner" in (result.error or "")
    assert User.objects.get(pk=owner.user_id).is_active


def test_an_owner_can_leave_a_workspace_to_another_owner(team: Workspace, stripe_cleanup: MagicMock) -> None:
    owner = _member(team, "owner")
    _member(team, "co-owner")
    _member(team, "colleague", role="member")

    assert soft_delete_user_account(owner.user).ok
    assert Workspace.objects.filter(pk=team.pk).exists()


def test_a_workspace_stays_while_a_deleted_co_owner_can_get_their_account_back(
    team: Workspace, stripe_cleanup: MagicMock, django_capture_on_commit_callbacks: Any
) -> None:
    first = _member(team, "owner").user
    second = _member(team, "co-owner").user

    with django_capture_on_commit_callbacks(execute=True):
        assert soft_delete_user_account(first).ok
        assert soft_delete_user_account(second).ok

    stripe_cleanup.assert_not_called()
    User.objects.filter(pk=first.pk).update(is_active=True, deleted_at=None)
    assert Member.objects.get(user=first).team == team


def test_a_workspace_goes_at_once_with_its_only_member(
    team: Workspace, stripe_cleanup: MagicMock, django_capture_on_commit_callbacks: Any
) -> None:
    owner = _member(team, "owner")

    with django_capture_on_commit_callbacks(execute=True):
        assert soft_delete_user_account(owner.user).ok

    assert not Workspace.objects.filter(pk=team.pk).exists()
    stripe_cleanup.assert_called_once_with("sub_test", "cus_test", "shared-key")


def test_a_workspace_with_a_deactivated_member_is_not_deleted_under_them(team: Workspace) -> None:
    owner = _member(team, "owner")
    _member(team, "colleague", role="member", **DEACTIVATED)

    assert soft_delete_user_account(owner.user).status_code == 403
    assert Workspace.objects.filter(pk=team.pk).exists()


@GONE
def test_the_last_owner_who_can_sign_in_cannot_leave_or_step_down(team: Workspace, state: dict[str, Any]) -> None:
    owner = _member(team, "owner")
    _member(team, "co-owner", **state)

    assert "only owner" in check_member_removal(owner.user, owner).message
    assert "only owner" in check_role_change(owner.user, owner, "member").message


@GONE
def test_an_owner_who_cannot_sign_in_can_be_removed_or_demoted(team: Workspace, state: dict[str, Any]) -> None:
    owner = _member(team, "owner")
    gone = _member(team, "co-owner", **state)

    assert check_member_removal(owner.user, gone) is None
    assert check_role_change(owner.user, gone, "member") is None


def test_either_of_two_owners_can_leave_or_step_down(team: Workspace) -> None:
    owner = _member(team, "owner")
    _member(team, "co-owner")

    assert check_member_removal(owner.user, owner) is None
    assert check_role_change(owner.user, owner, "member") is None


def test_removing_a_deleted_member_makes_them_no_workspace(
    client: Client, team: Workspace, ensure_billing_plans: None
) -> None:
    owner = _member(team, "owner")
    gone = _member(team, "co-owner", **DELETED)
    client.force_login(owner.user)

    client.post(reverse("workspaces:team_settings", args=[team.key]), {"_method": "DELETE", "member_id": gone.pk})

    assert not Member.objects.filter(user=gone.user).exists()
    assert list(Workspace.objects.all()) == [team]


def test_the_purge_takes_a_workspace_with_nobody_left(
    team: Workspace, stripe_cleanup: MagicMock, django_capture_on_commit_callbacks: Any
) -> None:
    first = _member(team, "owner", **DELETED)
    second = _member(team, "co-owner", **DELETED)
    bot = _member(team, "ci-bot", role="member")
    Member.objects.filter(pk=bot.pk).update(role="bot")  # save() refuses a bot that has no publisher binding

    with django_capture_on_commit_callbacks(execute=True):
        assert hard_delete_user(first.user)
    # The second one can still ask for their account back.
    assert Workspace.objects.filter(pk=team.pk).exists()
    stripe_cleanup.assert_not_called()

    with django_capture_on_commit_callbacks(execute=True):
        assert hard_delete_user(second.user)
    assert not Workspace.objects.filter(pk=team.pk).exists()
    stripe_cleanup.assert_called_once_with("sub_test", "cus_test", "shared-key")


@pytest.mark.parametrize("state", [{}, DEACTIVATED], ids=["active", "deactivated"])
def test_the_purge_leaves_a_workspace_someone_else_belongs_to(
    team: Workspace, stripe_cleanup: MagicMock, state: dict[str, Any]
) -> None:
    gone = _member(team, "owner", **DELETED)
    _member(team, "colleague", role="guest", **state)

    assert hard_delete_user(gone.user)

    assert Workspace.objects.filter(pk=team.pk).exists()
    stripe_cleanup.assert_not_called()


@pytest.mark.django_db(transaction=True)
def test_two_owners_leaving_at_once_do_not_both_get_out(team: Workspace) -> None:
    owners = [_member(team, "owner").user, _member(team, "co-owner").user]
    _member(team, "colleague", role="member")
    # Both have checked before either writes, unless the second has to wait for the first.
    both_checked = threading.Barrier(2, timeout=1)
    validate = account_deletion.validate_account_deletion
    results: list[bool] = []

    def validate_and_wait(user: Any) -> Any:
        result = validate(user)
        try:
            both_checked.wait()
        except threading.BrokenBarrierError:
            pass
        return result

    def leave(user: Any) -> None:
        try:
            results.append(soft_delete_user_account(user).ok)
        finally:
            connections.close_all()

    with patch.object(account_deletion, "validate_account_deletion", validate_and_wait):
        threads = [threading.Thread(target=leave, args=(user,)) for user in owners]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=20)

    assert not any(thread.is_alive() for thread in threads)
    assert sorted(results) == [False, True]
