"""The plan decides whether another product or component may be created.

The workspace may be suspended, may have no plan, or may have a downgrade ahead
of it. Each is answered before anything is created, and a downgrade the customer
took back no longer limits them.
"""

from __future__ import annotations

from datetime import timedelta
from unittest.mock import patch

import pytest
from django.utils import timezone

from sbomify.apps.billing.models import BillingPlan
from sbomify.apps.core.apis import _check_billing_limits, _enforce_limit_under_lock
from sbomify.apps.core.models import Component, Product
from sbomify.apps.core.schemas import ErrorCode
from sbomify.apps.core.tests.api_caller import ApiCaller, api_caller
from sbomify.apps.teams.models import Workspace

pytestmark = pytest.mark.django_db

KINDS = {"product": ("/products", Product), "component": ("/components", Component)}
STRIPE = "sbomify.apps.core.apis.get_subscription_cancel_at_period_end"


@pytest.fixture(autouse=True)
def billing_enabled(settings) -> None:
    settings.BILLING = True


@pytest.fixture
def owner(sample_user) -> ApiCaller:
    return api_caller(sample_user)


@pytest.fixture(params=KINDS)
def kind(request) -> str:
    return request.param


def _create(owner: ApiCaller, kind: str):
    path, model = KINDS[kind]
    before = model.objects.count()
    response = owner("POST", path, {"name": "Another"})
    assert model.objects.count() - before == (1 if response.status_code == 201 else 0), response.content
    return response


def _limits(workspace: Workspace, **changes) -> None:
    workspace.billing_plan_limits = {**workspace.billing_plan_limits, **changes}
    workspace.save()


def _downgrade(workspace: Workspace, to: str = "community") -> None:
    BillingPlan.objects.get_or_create(
        key="community", defaults={"name": "Community", "max_products": 1, "max_components": 1, "max_users": 1}
    )
    BillingPlan.objects.filter(key="community").update(max_products=1, max_components=1)
    _limits(workspace, cancel_at_period_end=True, scheduled_downgrade_plan=to)


def _fill_to_one(workspace: Workspace, kind: str) -> None:
    KINDS[kind][1].objects.create(name="First", team=workspace)


def test_a_suspended_workspace_creates_nothing(team_with_business_plan: Workspace, owner: ApiCaller, kind: str) -> None:
    long_ago = (timezone.now() - timedelta(days=90)).isoformat()
    _limits(team_with_business_plan, subscription_status="past_due", payment_failed_at=long_ago)

    response = _create(owner, kind)

    assert response.status_code == 403
    assert response.json()["error_code"] == "BILLING_LIMIT_EXCEEDED"
    assert "suspended due to payment failure" in response.json()["detail"]


def test_a_workspace_without_a_plan_is_put_on_the_community_plan(
    team_with_community_plan: Workspace, owner: ApiCaller, kind: str
) -> None:
    Workspace.objects.filter(pk=team_with_community_plan.pk).update(billing_plan=None, billing_plan_limits=None)

    assert _create(owner, kind).status_code == 201

    team_with_community_plan.refresh_from_db()
    assert team_with_community_plan.billing_plan == "community"
    assert team_with_community_plan.billing_plan_limits["subscription_status"] == "active"
    assert team_with_community_plan.billing_plan_limits["max_products"] == 1


@pytest.mark.parametrize(("plan", "error_code"), [(None, "NO_BILLING_PLAN"), ("retired", "INVALID_BILLING_PLAN")])
def test_a_plan_that_does_not_exist_creates_nothing(
    team_with_community_plan: Workspace, owner: ApiCaller, kind: str, plan: str | None, error_code: str
) -> None:
    Workspace.objects.filter(pk=team_with_community_plan.pk).update(billing_plan=plan)
    BillingPlan.objects.all().delete()

    response = _create(owner, kind)

    assert response.status_code == 403
    assert response.json()["error_code"] == error_code


def test_a_downgrade_ahead_already_limits_what_is_created(
    team_with_business_plan: Workspace, owner: ApiCaller, kind: str
) -> None:
    _downgrade(team_with_business_plan)

    with patch(STRIPE, return_value=True):
        assert _create(owner, kind).status_code == 201
        response = _create(owner, kind)

    assert response.status_code == 403
    assert response.json()["error_code"] == "BILLING_LIMIT_EXCEEDED"
    assert f"scheduled downgrade to Community would exceed the plan limit of 1 {kind}s" in response.json()["detail"]


def test_a_downgrade_the_customer_took_back_limits_nothing(
    team_with_business_plan: Workspace, owner: ApiCaller, kind: str
) -> None:
    _downgrade(team_with_business_plan)
    _fill_to_one(team_with_business_plan, kind)

    with (
        patch(STRIPE, return_value=False),
        patch("sbomify.apps.core.apis.invalidate_subscription_cache") as forget_subscription,
    ):
        response = _create(owner, kind)

    assert response.status_code == 201
    team_with_business_plan.refresh_from_db()
    assert "scheduled_downgrade_plan" not in team_with_business_plan.billing_plan_limits
    forget_subscription.assert_called_once_with("sub_test123", team_with_business_plan.key)


def test_a_downgrade_to_an_unknown_plan_leaves_the_current_limits(
    team_with_business_plan: Workspace, owner: ApiCaller, kind: str
) -> None:
    _downgrade(team_with_business_plan, to="retired")
    _fill_to_one(team_with_business_plan, kind)

    with patch(STRIPE, return_value=True):
        assert _create(owner, kind).status_code == 201

        BillingPlan.objects.filter(key="business").update(max_products=2, max_components=2)
        response = _create(owner, kind)

    assert response.status_code == 403
    assert f"maximum 2 {kind}s allowed by your plan" in response.json()["detail"]


def test_the_last_free_place_goes_to_one_of_two_requests(
    team_with_business_plan: Workspace, owner: ApiCaller, kind: str
) -> None:
    BillingPlan.objects.filter(key="business").update(**{f"max_{kind}s": 1})

    def check_then_lose_the_place(*args, **kwargs):
        answer = _check_billing_limits(*args, **kwargs)
        assert answer[0] is True
        _fill_to_one(team_with_business_plan, kind)
        return answer

    with patch("sbomify.apps.core.apis._check_billing_limits", side_effect=check_then_lose_the_place):
        response = owner("POST", KINDS[kind][0], {"name": "Another"})

    assert (response.status_code, response.json()["error_code"]) == (403, "BILLING_LIMIT_EXCEEDED")
    assert [item.name for item in KINDS[kind][1].objects.all()] == ["First"]


@pytest.mark.parametrize("check", [_check_billing_limits, _enforce_limit_under_lock])
def test_an_unknown_workspace_or_kind_is_refused(team_with_business_plan: Workspace, check) -> None:
    allowed, _, error_code = check("999999", "product")
    assert (allowed, error_code) == (False, ErrorCode.TEAM_NOT_FOUND)

    allowed, detail, error_code = check(str(team_with_business_plan.id), "project")
    assert (allowed, error_code) == (False, ErrorCode.INVALID_DATA)
    assert "project" in detail


@pytest.mark.parametrize("check", [_check_billing_limits, _enforce_limit_under_lock])
def test_without_billing_there_is_no_limit(team_with_community_plan: Workspace, settings, check) -> None:
    _fill_to_one(team_with_community_plan, "product")
    team_id = str(team_with_community_plan.id)
    assert check(team_id, "product")[0] is False

    settings.BILLING = False

    assert check(team_id, "product") == (True, "", None)
