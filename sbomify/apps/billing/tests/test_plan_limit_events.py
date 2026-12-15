"""``billing:plan_limit_reached`` goes out when a plan limit refuses an action, and only then."""

from unittest.mock import patch

from django.contrib.auth import get_user_model
from django.test import TestCase

from sbomify.apps.billing.limit_events import report_plan_limit_reached
from sbomify.apps.billing.models import BillingPlan
from sbomify.apps.core.analytics.events import BILLING_PLAN_LIMIT_REACHED, validate_payload
from sbomify.apps.core.apis import _check_billing_limits, _enforce_limit_under_lock
from sbomify.apps.core.models import Component, Product
from sbomify.apps.teams.models import Member, Workspace
from sbomify.apps.teams.utils import can_add_user_to_team, user_seat

User = get_user_model()

CAPTURE = "sbomify.apps.billing.limit_events.capture_for_workspace"


class PlanLimitReachedTests(TestCase):
    def setUp(self):
        self.community = BillingPlan.objects.create(
            key="community", name="Community", max_products=1, max_components=2, max_users=1
        )
        self.business = BillingPlan.objects.create(
            key="business", name="Business", max_products=5, max_components=5, max_users=3
        )
        self.team = Workspace.objects.create(name="Team", billing_plan="community")
        self.owner = User.objects.create_user(username="owner", email="owner@example.com", password="x")
        Member.objects.create(user=self.owner, team=self.team, role="owner")

    def _only_payload(self, capture):
        capture.assert_called_once()
        key, event, properties = capture.call_args.args
        assert key == self.team.key
        assert event == BILLING_PLAN_LIMIT_REACHED
        return properties

    def test_product_refused_by_precheck(self):
        Product.objects.create(name="p1", team=self.team)
        with patch(CAPTURE) as capture:
            allowed, _, _ = _check_billing_limits(str(self.team.id), "product")
        assert not allowed
        assert self._only_payload(capture) == {
            "resource": "product",
            "plan": "community",
            "limit_plan": "community",
            "scheduled_downgrade": False,
            "limit": 1,
            "usage": 1,
        }

    def test_component_refused_under_lock(self):
        Component.objects.create(name="c1", team=self.team)
        Component.objects.create(name="c2", team=self.team)
        with patch(CAPTURE) as capture:
            allowed, _, _ = _enforce_limit_under_lock(str(self.team.id), "component")
        assert not allowed
        properties = self._only_payload(capture)
        assert properties["resource"] == "component"
        assert (properties["limit"], properties["usage"]) == (2, 2)

    def test_scheduled_downgrade_names_the_target_plan(self):
        self.team.billing_plan = "business"
        self.team.billing_plan_limits = {
            "cancel_at_period_end": True,
            "scheduled_downgrade_plan": "community",
            "stripe_customer_id": "cus_test",
            "stripe_subscription_id": "sub_test",
        }
        self.team.save()
        Product.objects.create(name="p1", team=self.team)
        with (
            patch("sbomify.apps.core.apis.get_subscription_cancel_at_period_end", return_value=True),
            patch(CAPTURE) as capture,
        ):
            allowed, _, _ = _check_billing_limits(str(self.team.id), "product")
        assert not allowed
        properties = self._only_payload(capture)
        assert properties["plan"] == "business"
        assert properties["limit_plan"] == "community"
        assert properties["scheduled_downgrade"] is True

    def test_nothing_sent_under_the_limit(self):
        with patch(CAPTURE) as capture:
            assert _check_billing_limits(str(self.team.id), "product")[0]
            assert _enforce_limit_under_lock(str(self.team.id), "product")[0]
        capture.assert_not_called()

    def test_nothing_sent_when_payment_restricted(self):
        """A suspended account is refused, but not by a plan limit."""
        self.team.billing_plan_limits = {"subscription_status": "past_due", "payment_failed_at": "2026-01-01"}
        self.team.save()
        with (
            patch.object(Workspace, "is_payment_restricted", new=True),
            patch(CAPTURE) as capture,
        ):
            assert not _check_billing_limits(str(self.team.id), "product")[0]
        capture.assert_not_called()

    def test_seat_refused_when_reporting(self):
        with patch(CAPTURE) as capture:
            can_add, _ = can_add_user_to_team(self.team, report=True)
        assert not can_add
        properties = self._only_payload(capture)
        assert properties["resource"] == "user"
        assert (properties["limit"], properties["usage"]) == (1, 1)

    def test_unknown_plan_falls_back_without_calling_it_a_downgrade(self):
        """A plan with no ``BillingPlan`` row is held to community limits, but nothing is scheduled."""
        self.team.billing_plan = "retired"
        self.team.save()
        with patch(CAPTURE) as capture:
            can_add, _ = can_add_user_to_team(self.team, report=True)
        assert not can_add
        properties = self._only_payload(capture)
        assert properties["plan"] == "retired"
        assert properties["limit_plan"] == "community"
        assert properties["scheduled_downgrade"] is False

    def test_seat_refused_by_scheduled_downgrade(self):
        self.team.billing_plan = "business"
        self.team.billing_plan_limits = {
            "cancel_at_period_end": True,
            "scheduled_downgrade_plan": "community",
            "stripe_customer_id": "cus_test",
            "stripe_subscription_id": "sub_test",
        }
        self.team.save()
        with patch(CAPTURE) as capture:
            can_add, _ = can_add_user_to_team(self.team, cancel_due=True, report=True)
        assert not can_add
        properties = self._only_payload(capture)
        assert (properties["plan"], properties["limit_plan"]) == ("business", "community")
        assert properties["scheduled_downgrade"] is True

    def test_seat_check_is_silent_by_default(self):
        """Advisory reads, such as at signup, decide nothing and must not count."""
        with patch(CAPTURE) as capture:
            can_add, _ = can_add_user_to_team(self.team)
        assert not can_add
        capture.assert_not_called()

    def test_user_seat_reports(self):
        with patch(CAPTURE) as capture:
            with user_seat(self.team) as (can_add, _):
                assert not can_add
        assert self._only_payload(capture)["resource"] == "user"

    def test_payload_matches_the_registry(self):
        with patch("sbomify.apps.core.posthog_service.capture") as capture:
            report_plan_limit_reached(self.team, "product", limit=1, usage=1, limit_plan="community")
        capture.assert_called_once()
        distinct_id, event, properties = capture.call_args.args
        assert distinct_id == self.team.key
        assert capture.call_args.kwargs["groups"] == {"workspace": self.team.key}
        assert validate_payload(event, properties) == []
