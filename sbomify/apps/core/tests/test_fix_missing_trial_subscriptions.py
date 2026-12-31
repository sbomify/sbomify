"""Tests for the fix_missing_trial_subscriptions management command."""

from __future__ import annotations

from io import StringIO
from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest
from allauth.socialaccount.models import SocialAccount
from django.core.management import CommandError, call_command
from django.utils import timezone

from sbomify.apps.billing.models import BillingPlan
from sbomify.apps.core.models import User
from sbomify.apps.teams.models import Member, Workspace

pytestmark = pytest.mark.django_db

BOTH = ("--fix-emails", "--create-subscriptions")


@pytest.fixture(autouse=True)
def stripe_client(mocker: Any, settings: Any) -> MagicMock:
    settings.BILLING = True
    BillingPlan.objects.create(key="community", name="Community", max_products=1, max_components=5)
    BillingPlan.objects.create(
        key="business", name="Business", max_products=5, max_components=200, stripe_price_monthly_id="price_month"
    )
    client: MagicMock = mocker.patch("sbomify.apps.teams.utils.stripe_client")
    client.create_customer.return_value = SimpleNamespace(id="cus_new")
    client.create_subscription.return_value = SimpleNamespace(id="sub_new", trial_end=1893456000)
    return client


def _user(username: str, email: str = "", claims: dict[str, Any] | None = None) -> User:
    user = User.objects.create_user(username=username, email=email)
    if claims is not None:
        SocialAccount.objects.create(user=user, provider="keycloak", uid=username, extra_data=claims)
    return user


def _workspace(owner: User, name: str = "Broken", role: str = "owner", **fields: Any) -> Workspace:
    workspace = Workspace.objects.create(name=name, **fields)
    Member.objects.create(user=owner, team=workspace, role=role)
    return workspace


def _run(*args: str) -> str:
    out = StringIO()
    call_command("fix_missing_trial_subscriptions", *args, stdout=out)
    return out.getvalue()


@pytest.mark.parametrize("plan", [None, "community"], ids=["no_plan", "plan_set_by_a_migration"])
@pytest.mark.parametrize("nested", [False, True], ids=["old_claims", "new_claims"])
def test_the_failed_trial_starts_on_the_matched_workspace(
    stripe_client: MagicMock, plan: str | None, nested: bool
) -> None:
    claims = {"email": "Ada@example.com"}
    ada = _user("ada", claims={"userinfo": claims} if nested else claims)
    broken = _workspace(ada, billing_plan=plan)
    # Ada only contributes to her default workspace. The trial once went there.
    default = _workspace(ada, "Default", role="member", billing_plan_limits={"max_products": 1})
    Member.objects.filter(team=default).update(is_default_team=True)

    _run(*BOTH, "--apply")

    broken.refresh_from_db()
    default.refresh_from_db()
    ada.refresh_from_db()
    assert ada.email == "ada@example.com"
    assert broken.billing_plan == "business"
    assert broken.billing_plan_limits["stripe_subscription_id"] == "sub_new"
    assert default.billing_plan_limits == {"max_products": 1}
    stripe_client.create_customer.assert_called_once_with(
        email="ada@example.com", name="Broken", metadata={"team_key": broken.key or ""}
    )

    _run(*BOTH, "--apply")
    stripe_client.create_subscription.assert_called_once()


@pytest.mark.parametrize("flag", [(), ("--dry-run",)], ids=["default", "explicit"])
def test_nothing_changes_without_apply(stripe_client: MagicMock, flag: tuple[str, ...]) -> None:
    ada = _user("ada", claims={"email": "ada@example.com"})
    broken = _workspace(ada)

    output = _run(*BOTH, *flag)

    ada.refresh_from_db()
    broken.refresh_from_db()
    assert (ada.email, broken.billing_plan, broken.billing_plan_limits) == ("", None, None)
    assert not stripe_client.mock_calls
    assert "Would set the owner's email address to ada@example.com" in output
    assert "Would start a Business trial, billed to ada@example.com" in output
    assert "DRY RUN" in output


def test_other_workspaces_are_left_alone(stripe_client: MagicMock) -> None:
    """A free workspace has limits and no subscription. That is not the failure this repairs."""
    without_email = _user("ada", claims={"email": "ada@example.com"})
    _workspace(without_email, "Free", billing_plan="community", billing_plan_limits={"max_products": 1})
    _workspace(without_email, "Enterprise", billing_plan="enterprise")
    _workspace(without_email, "Guest", role="admin")
    grace = _user("grace", email="grace@example.com")
    older = _workspace(grace, "Older than the plans")
    gone = _user("alan", claims={"email": "alan@example.com"})
    User.objects.filter(pk=gone.pk).update(deleted_at=timezone.now())
    _workspace(gone, "Deleted account")

    output = _run(*BOTH, "--apply")

    older.refresh_from_db()
    assert not stripe_client.mock_calls
    assert "Workspace " not in output
    assert not User.objects.exclude(email="").exclude(username="grace").exists()
    assert older.billing_plan_limits is None
    assert output.count("Not selected") == 1
    assert f"Not selected: workspace Older than the plans ({older.key})" in output
    assert f"--user-id={grace.pk}" in output


def test_a_named_owner_may_have_an_email_address_by_now(stripe_client: MagicMock) -> None:
    grace = _user("grace", email="grace@example.com")
    broken = _workspace(grace)
    free = _workspace(grace, "Free", billing_plan="community", billing_plan_limits={"max_products": 1})
    other = _workspace(_user("ada", claims={"email": "ada@example.com"}), "Other")

    _run(*BOTH, "--apply", f"--user-id={grace.pk}")

    for workspace in (broken, free, other):
        workspace.refresh_from_db()
    assert (broken.billing_plan, free.billing_plan, other.billing_plan) == ("business", "community", None)
    stripe_client.create_subscription.assert_called_once()

    with pytest.raises(CommandError, match="not found"):
        _run(*BOTH, "--user-id=999999")


def test_the_two_steps_can_run_one_after_the_other(stripe_client: MagicMock) -> None:
    ada = _user("ada", claims={"email": "ada@example.com"})
    broken = _workspace(ada)

    for step in (_run("--fix-emails", "--apply"), _run("--create-subscriptions", "--apply")):
        assert f"--user-id={ada.pk}" in step
    assert not stripe_client.mock_calls

    _run("--create-subscriptions", "--apply", f"--user-id={ada.pk}")

    broken.refresh_from_db()
    assert broken.billing_plan == "business"


def test_every_workspace_of_one_owner_is_repaired(stripe_client: MagicMock) -> None:
    ada = _user("ada", claims={"email": "ada@example.com"})
    workspaces = [_workspace(ada, name) for name in ("One", "Two")]

    for output in (_run(*BOTH), _run(*BOTH, "--apply")):
        assert "Email addresses: 1. Trials: 2. Failures: 0." in output
        assert "another account" not in output
        assert "Not selected" not in output

    for workspace in workspaces:
        workspace.refresh_from_db()
        assert workspace.billing_plan == "business"


def test_an_address_of_another_account_is_not_taken(stripe_client: MagicMock) -> None:
    _user("holder", email="ada@example.com")
    ada = _user("ada", claims={"email": "ADA@example.com"})
    _workspace(ada)

    output = _run(*BOTH, "--apply")

    ada.refresh_from_db()
    assert ada.email == ""
    assert "belongs to another account" in output
    assert not stripe_client.mock_calls


def test_two_owners_get_one_trial(stripe_client: MagicMock) -> None:
    broken = _workspace(_user("ada", claims={"email": "ada@example.com"}))
    Member.objects.create(user=_user("alan", claims={"email": "alan@example.com"}), team=broken, role="owner")

    assert _run(*BOTH).count("Would start") == 1
    _run(*BOTH, "--apply")

    stripe_client.create_subscription.assert_called_once()


def test_a_failed_save_leaves_no_subscription_in_stripe(stripe_client: MagicMock) -> None:
    broken = _workspace(_user("ada", claims={"email": "ada@example.com"}))
    # A value the JSON column cannot hold makes the save fail.
    stripe_client.create_subscription.return_value = SimpleNamespace(id="sub_new", trial_end=object())

    output = _run(*BOTH, "--apply")

    broken.refresh_from_db()
    stripe_client.cancel_subscription.assert_called_once_with("sub_new")
    assert broken.billing_plan == "community"
    assert "Failures: 1" in output
