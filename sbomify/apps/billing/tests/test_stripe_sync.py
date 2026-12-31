"""Tests for Stripe subscription synchronization functionality."""

import datetime
from unittest.mock import MagicMock, patch

import pytest
from django.utils import timezone
from dramatiq.errors import Retry

from sbomify.apps.billing.models import BillingPlan
from sbomify.apps.billing.stripe_client import StripeError
from sbomify.apps.billing.stripe_sync import sync_subscription_from_stripe

# Import shared fixtures
from sbomify.apps.core.tests.shared_fixtures import (  # noqa: F401
    sample_user,
    team_with_business_plan,
)
from sbomify.apps.teams.models import Workspace

pytestmark = pytest.mark.django_db


@pytest.fixture
def team_with_subscription(team_with_business_plan):
    """Create a team with an active subscription."""
    team = team_with_business_plan
    team.billing_plan_limits = {
        "stripe_subscription_id": "sub_test_123",
        "stripe_customer_id": "cus_test_123",
        "subscription_status": "active",
        "cancel_at_period_end": False,
    }
    team.save()
    return team


@pytest.fixture
def mock_stripe_subscription():
    """Create a mock Stripe subscription."""
    subscription = MagicMock()
    subscription.id = "sub_test_123"
    subscription.status = "active"
    subscription.cancel_at_period_end = False
    subscription.cancel_at = None
    subscription.current_period_end = int((timezone.now() + datetime.timedelta(days=30)).timestamp())
    return subscription


class TestSyncSubscriptionBasic:
    """Test basic sync subscription functionality."""

    @patch("sbomify.apps.billing.stripe_sync.get_cached_subscription")
    @patch("sbomify.apps.billing.stripe_sync.stripe_client")
    def test_sync_no_subscription_id(self, mock_client, mock_cache, team_with_business_plan):
        """Test sync returns False when no subscription ID exists."""
        team = team_with_business_plan
        team.billing_plan_limits = {}
        team.save()

        result = sync_subscription_from_stripe(team)
        assert result is False
        mock_cache.assert_not_called()
        mock_client.get_subscription.assert_not_called()

    @patch("sbomify.apps.billing.stripe_sync.get_cached_subscription")
    @patch("sbomify.apps.billing.stripe_sync.stripe_client")
    def test_sync_subscription_status_change(
        self, mock_client, mock_cache, team_with_subscription, mock_stripe_subscription
    ):
        """Test sync updates subscription status when it changes."""
        team = team_with_subscription
        # Change status in Stripe
        mock_stripe_subscription.status = "past_due"
        mock_cache.return_value = mock_stripe_subscription

        result = sync_subscription_from_stripe(team)
        assert result is True

        team.refresh_from_db()
        assert team.billing_plan_limits["subscription_status"] == "past_due"
        assert "last_updated" in team.billing_plan_limits

    @patch("sbomify.apps.billing.stripe_sync.get_cached_subscription")
    @patch("sbomify.apps.billing.stripe_sync.stripe_client")
    def test_sync_cancel_at_period_end_change(
        self, mock_client, mock_cache, team_with_subscription, mock_stripe_subscription
    ):
        """Test sync updates cancel_at_period_end when it changes."""
        team = team_with_subscription
        # Change cancel_at_period_end in Stripe
        mock_stripe_subscription.cancel_at_period_end = True
        mock_cache.return_value = mock_stripe_subscription

        result = sync_subscription_from_stripe(team)
        assert result is True

        team.refresh_from_db()
        assert team.billing_plan_limits["cancel_at_period_end"] is True
        assert team.billing_plan_limits["scheduled_downgrade_plan"] == "community"

    @patch("sbomify.apps.billing.stripe_sync.get_cached_subscription")
    @patch("sbomify.apps.billing.stripe_sync.stripe_client")
    def test_sync_no_changes(self, mock_client, mock_cache, team_with_subscription, mock_stripe_subscription):
        """Test sync returns True when no changes are needed."""
        team = team_with_subscription
        mock_cache.return_value = mock_stripe_subscription

        result = sync_subscription_from_stripe(team)
        assert result is True

        # Verify no unnecessary save occurred (status unchanged)
        team.refresh_from_db()
        assert team.billing_plan_limits["subscription_status"] == "active"


class TestSyncReactivation:
    """Test subscription reactivation (cancellation reversal)."""

    @patch("sbomify.apps.billing.stripe_sync.get_cached_subscription")
    @patch("sbomify.apps.billing.stripe_sync.stripe_client")
    def test_sync_clears_scheduled_downgrade_on_reactivation(
        self, mock_client, mock_cache, team_with_subscription, mock_stripe_subscription
    ):
        """Test sync clears scheduled_downgrade_plan when user reactivates."""
        team = team_with_subscription
        # Set up scheduled downgrade
        team.billing_plan_limits["cancel_at_period_end"] = True
        team.billing_plan_limits["scheduled_downgrade_plan"] = "community"
        team.save()

        # User reactivated - cancel_at_period_end is now False
        mock_stripe_subscription.cancel_at_period_end = False
        mock_cache.return_value = mock_stripe_subscription

        result = sync_subscription_from_stripe(team)
        assert result is True

        team.refresh_from_db()
        assert team.billing_plan_limits["cancel_at_period_end"] is False
        assert "scheduled_downgrade_plan" not in team.billing_plan_limits


class TestSyncEndedSubscription:
    """Stripe keeps cancel_at_period_end and cancel_at on a subscription after it ends."""

    @pytest.mark.parametrize("status", ["canceled", "incomplete_expired"])
    @patch("sbomify.apps.billing.stripe_sync.get_cached_subscription")
    @patch("sbomify.apps.billing.stripe_sync.stripe_client")
    def test_sync_does_not_schedule_a_downgrade_again(
        self, mock_client, mock_cache, status, team_with_community_plan, mock_stripe_subscription
    ):
        """A workspace already moved to Community gets no downgrade scheduled from its ended subscription."""
        team = team_with_community_plan
        team.billing_plan_limits = {
            "stripe_subscription_id": "sub_test_123",
            "stripe_customer_id": "cus_test_123",
            "subscription_status": status,
            "cancel_at_period_end": False,
        }
        team.save()

        mock_stripe_subscription.status = status
        mock_stripe_subscription.cancel_at_period_end = True
        mock_stripe_subscription.cancel_at = int(timezone.now().timestamp())
        mock_cache.return_value = mock_stripe_subscription

        assert sync_subscription_from_stripe(team) is True

        team.refresh_from_db()
        assert team.billing_plan_limits["cancel_at_period_end"] is False
        assert "scheduled_downgrade_plan" not in team.billing_plan_limits

    @patch("sbomify.apps.billing.stripe_sync.get_cached_subscription")
    @patch("sbomify.apps.billing.stripe_sync.stripe_client")
    def test_cancel_at_once_moves_to_community(
        self, mock_client, mock_cache, team_with_subscription, mock_stripe_subscription
    ):
        """Stripe answers a cancel at once with the flag false, which the sync must not take for a reactivation."""
        team = team_with_subscription
        # Still stored as active: the deleted event that follows downgrades only by a stored schedule
        team.billing_plan_limits["cancel_at_period_end"] = True
        team.billing_plan_limits["scheduled_downgrade_plan"] = "community"
        team.save()

        mock_stripe_subscription.status = "canceled"
        mock_stripe_subscription.cancel_at_period_end = False
        mock_stripe_subscription.cancel_at = None
        mock_cache.return_value = mock_stripe_subscription

        assert sync_subscription_from_stripe(team) is True

        team.refresh_from_db()
        limits = team.billing_plan_limits
        assert team.billing_plan == BillingPlan.KEY_COMMUNITY
        assert limits["cancel_at_period_end"] is False
        assert "scheduled_downgrade_plan" not in limits

    @patch("sbomify.apps.billing.stripe_sync.get_cached_subscription")
    @patch("sbomify.apps.billing.stripe_sync.stripe_client")
    def test_a_subscription_stripe_ended_sets_neither_key(
        self, mock_client, mock_cache, team_with_subscription, mock_stripe_subscription
    ):
        """A subscription Stripe has ended schedules nothing, even when Stripe still reports a pending cancel."""
        team = team_with_subscription

        mock_stripe_subscription.status = "canceled"
        mock_stripe_subscription.cancel_at_period_end = True
        mock_stripe_subscription.cancel_at = int(timezone.now().timestamp())
        mock_cache.return_value = mock_stripe_subscription

        assert sync_subscription_from_stripe(team) is True

        team.refresh_from_db()
        assert team.billing_plan_limits["cancel_at_period_end"] is False
        assert "scheduled_downgrade_plan" not in team.billing_plan_limits

    @pytest.mark.parametrize("status", ["unpaid", "paused"])
    @patch("sbomify.apps.billing.stripe_sync.get_cached_subscription")
    @patch("sbomify.apps.billing.stripe_sync.stripe_client")
    def test_unpaid_or_paused_keeps_a_pending_cancel(
        self, mock_client, mock_cache, status, team_with_subscription, mock_stripe_subscription
    ):
        """Stripe can still resume these statuses, so a pending cancel stays recorded while the plan is paid."""
        team = team_with_subscription

        mock_stripe_subscription.status = status
        mock_stripe_subscription.cancel_at_period_end = True
        mock_stripe_subscription.cancel_at = int(timezone.now().timestamp())
        mock_cache.return_value = mock_stripe_subscription

        for _ in range(2):
            assert sync_subscription_from_stripe(team) is True

            team.refresh_from_db()
            limits = team.billing_plan_limits
            assert team.billing_plan == BillingPlan.KEY_BUSINESS
            assert limits["cancel_at_period_end"] is True
            assert limits["scheduled_downgrade_plan"] == "community"


class TestSyncNextBillingDate:
    """Test next_billing_date synchronization."""

    @patch("sbomify.apps.billing.stripe_sync.get_cached_subscription")
    @patch("sbomify.apps.billing.stripe_sync.stripe_client")
    def test_sync_adds_next_billing_date_when_missing(
        self, mock_client, mock_cache, team_with_subscription, mock_stripe_subscription
    ):
        """Test sync adds next_billing_date when it's missing."""
        team = team_with_subscription
        # Remove next_billing_date
        team.billing_plan_limits.pop("next_billing_date", None)
        team.save()

        mock_cache.return_value = mock_stripe_subscription

        result = sync_subscription_from_stripe(team)
        assert result is True

        team.refresh_from_db()
        assert "next_billing_date" in team.billing_plan_limits
        # Verify it's a valid ISO format date
        date_str = team.billing_plan_limits["next_billing_date"]
        parsed_date = datetime.datetime.fromisoformat(date_str.replace("Z", "+00:00"))
        assert parsed_date > timezone.now()

    @patch("sbomify.apps.billing.stripe_sync.get_cached_subscription")
    @patch("sbomify.apps.billing.stripe_sync.stripe_client")
    def test_sync_keeps_existing_next_billing_date(
        self, mock_client, mock_cache, team_with_subscription, mock_stripe_subscription
    ):
        """Test sync doesn't overwrite existing next_billing_date."""
        team = team_with_subscription
        existing_date = "2025-12-31T00:00:00+00:00"
        team.billing_plan_limits["next_billing_date"] = existing_date
        team.save()

        mock_cache.return_value = mock_stripe_subscription

        result = sync_subscription_from_stripe(team)
        assert result is True

        team.refresh_from_db()
        # Should update date even if existing (single source of truth)
        assert team.billing_plan_limits.get("next_billing_date") != existing_date
        # Should match subscription end date
        assert team.billing_plan_limits.get("next_billing_date") is not None


class TestSyncErrorHandling:
    """Test error handling in sync functionality."""

    @patch("sbomify.apps.billing.stripe_sync.get_cached_subscription")
    @patch("sbomify.apps.billing.stripe_sync.stripe_client")
    def test_sync_handles_deleted_subscription(self, mock_client, mock_cache, team_with_subscription):
        """Test sync handles deleted subscription gracefully."""
        team = team_with_subscription
        # Simulate subscription deleted in Stripe
        mock_cache.return_value = None
        mock_client.get_subscription.side_effect = StripeError("No such subscription")

        result = sync_subscription_from_stripe(team)
        assert result is True  # Should handle gracefully

        team.refresh_from_db()
        assert team.billing_plan_limits["subscription_status"] == "canceled"
        assert "stripe_subscription_id" not in team.billing_plan_limits
        assert "scheduled_downgrade_plan" not in team.billing_plan_limits
        assert team.billing_plan_limits["cancel_at_period_end"] is False

    @patch("sbomify.apps.billing.stripe_sync.get_cached_subscription")
    @patch("sbomify.apps.billing.stripe_sync.stripe_client")
    def test_sync_handles_stripe_error(self, mock_client, mock_cache, team_with_subscription):
        """Test sync handles Stripe API errors gracefully."""
        team = team_with_subscription
        # Simulate Stripe API error
        mock_cache.return_value = None
        mock_client.get_subscription.side_effect = StripeError("API rate limit exceeded")

        result = sync_subscription_from_stripe(team)
        assert result is False  # Should return False on error

        # Database should remain unchanged
        team.refresh_from_db()
        assert team.billing_plan_limits["subscription_status"] == "active"

    @patch("sbomify.apps.billing.stripe_sync.get_cached_subscription")
    def test_sync_handles_unexpected_exception(self, mock_cache, team_with_subscription):
        """Test sync handles unexpected exceptions gracefully."""
        team = team_with_subscription
        # Simulate unexpected error
        mock_cache.side_effect = Exception("Unexpected error")

        result = sync_subscription_from_stripe(team)
        assert result is False

        # Database should remain unchanged
        team.refresh_from_db()
        assert team.billing_plan_limits["subscription_status"] == "active"


class TestSyncCaching:
    """Test caching behavior in sync functionality."""

    @patch("sbomify.apps.billing.stripe_sync.get_cached_subscription")
    @patch("sbomify.apps.billing.stripe_sync.stripe_client")
    def test_sync_uses_cache(self, mock_client, mock_cache, team_with_subscription, mock_stripe_subscription):
        """Test sync uses cached subscription when available."""
        team = team_with_subscription
        mock_cache.return_value = mock_stripe_subscription

        result = sync_subscription_from_stripe(team)
        assert result is True

        # Should use cache, not call Stripe directly
        mock_cache.assert_called_once()
        mock_client.get_subscription.assert_not_called()

    @patch("sbomify.apps.billing.stripe_sync.set_cached_subscription")
    @patch("sbomify.apps.billing.stripe_sync.invalidate_subscription_cache")
    @patch("sbomify.apps.billing.stripe_sync.get_cached_subscription")
    @patch("sbomify.apps.billing.stripe_sync.stripe_client")
    def test_sync_force_refresh(
        self, mock_client, mock_cache, mock_invalidate, mock_set_cache, team_with_subscription, mock_stripe_subscription
    ):
        """Test sync bypasses cache when force_refresh=True."""
        team = team_with_subscription
        mock_client.get_subscription.return_value = mock_stripe_subscription

        result = sync_subscription_from_stripe(team, force_refresh=True)
        assert result is True

        # Should invalidate cache and fetch fresh
        mock_invalidate.assert_called_once_with("sub_test_123", team.key)
        mock_client.get_subscription.assert_called_once_with("sub_test_123")


class TestSyncIntegration:
    """Test sync integration with views and context processors."""

    def test_context_processor_does_not_call_sync(self, sample_user, team_with_subscription, mocker):
        """The context processor must NOT make a blocking Stripe sync on page load.

        Subscription data is kept fresh by webhooks + the daily safety-net task;
        team_context reads billing_plan_limits straight from the DB.
        """
        from django.test import RequestFactory

        from sbomify.apps.core.context_processors import team_context

        mock_sync = mocker.patch("sbomify.apps.billing.stripe_sync.sync_subscription_from_stripe")

        factory = RequestFactory()
        request = factory.get("/")
        request.user = sample_user
        request.session = {"current_workspace": {"key": team_with_subscription.key}}

        context = team_context(request)
        assert context["team"] == team_with_subscription
        assert "is_owner" in context
        assert "billing_enabled" in context
        mock_sync.assert_not_called()

    def test_context_processor_reraises_cancelled_error(self, sample_user, team_with_subscription, mocker):
        """A request cancelled mid-DB-query (ASGI client disconnect) must re-raise
        CancelledError so the request aborts properly, rather than being swallowed."""
        import asyncio

        from django.test import RequestFactory

        from sbomify.apps.core.context_processors import team_context

        factory = RequestFactory()
        request = factory.get("/")
        request.user = sample_user
        request.session = {"current_workspace": {"key": team_with_subscription.key}}

        mocker.patch(
            "sbomify.apps.teams.models.Member.objects.filter",
            side_effect=asyncio.CancelledError(),
        )
        with pytest.raises(asyncio.CancelledError):
            team_context(request)

    def test_periodic_task_syncs_teams_with_subscriptions(self, team_with_subscription, mocker):
        """The daily safety-net task syncs every team that has a Stripe subscription
        (the fallback for missed webhooks that replaces the per-request sync)."""
        from sbomify.apps.billing.tasks import sync_active_subscriptions_task, sync_workspace_subscription_task

        mocker.patch("sbomify.apps.billing.tasks.is_billing_enabled", return_value=True)
        send = mocker.patch.object(sync_workspace_subscription_task, "send")
        mock_sync = mocker.patch("sbomify.apps.billing.stripe_sync.sync_subscription_from_stripe", return_value=True)

        sync_active_subscriptions_task()

        # One task each, so a long list cannot run into the time limit.
        send.assert_called_once_with(team_with_subscription.pk)
        mock_sync.assert_not_called()

        sync_workspace_subscription_task(team_with_subscription.pk)

        mock_sync.assert_called_once_with(team_with_subscription, force_refresh=True)

    @patch("sbomify.apps.billing.stripe_sync.stripe_client")
    def test_a_workspace_sync_that_fails_is_tried_again(self, mock_client, team_with_subscription):
        """Otherwise one dropped connection would leave the workspace without a sync for a day."""
        from sbomify.apps.billing.tasks import sync_workspace_subscription_task

        mock_client.get_subscription.side_effect = StripeError("Could not connect to payment provider.")
        with pytest.raises(Retry):
            sync_workspace_subscription_task(team_with_subscription.pk)

        # Settled since it was queued: there is nothing to ask Stripe about, so nothing to repeat.
        Workspace.objects.filter(pk=team_with_subscription.pk).update(billing_plan_limits={})
        sync_workspace_subscription_task(team_with_subscription.pk)
        assert mock_client.get_subscription.call_count == 1

    @pytest.mark.parametrize(
        ("plan", "status", "queued"),
        [
            ("community", "canceled", False),
            ("community", "incomplete_expired", False),
            ("community", "past_due", True),
            ("community", None, True),
            ("business", "canceled", True),
            ("business", "active", True),
        ],
    )
    def test_periodic_task_leaves_out_only_what_is_settled(self, team_with_subscription, mocker, plan, status, queued):
        """An ended subscription cannot come back, but a workspace it left on a paid plan still has to move."""
        from sbomify.apps.billing.tasks import sync_active_subscriptions_task, sync_workspace_subscription_task

        limits = team_with_subscription.billing_plan_limits
        limits.pop("subscription_status", None)
        if status:
            limits["subscription_status"] = status
        team_with_subscription.billing_plan = plan
        team_with_subscription.save()
        mocker.patch("sbomify.apps.billing.tasks.is_billing_enabled", return_value=True)
        send = mocker.patch.object(sync_workspace_subscription_task, "send")

        sync_active_subscriptions_task()

        assert send.called is queued

    def test_periodic_task_noop_when_billing_disabled(self, mocker):
        """When billing is disabled the safety-net task does nothing."""
        from sbomify.apps.billing.tasks import sync_active_subscriptions_task, sync_workspace_subscription_task

        mocker.patch("sbomify.apps.billing.tasks.is_billing_enabled", return_value=False)
        send = mocker.patch.object(sync_workspace_subscription_task, "send")

        sync_active_subscriptions_task()

        send.assert_not_called()

    @patch("sbomify.apps.teams.views.team_settings.sync_subscription_from_stripe")
    def test_team_settings_calls_sync(self, mock_sync, client, sample_user, team_with_subscription):
        """The settings view syncs before displaying billing info.

        Asked of the billing tab rather than the settings index. The index
        resolves to the first section the role can open, which is General, and
        General displays no billing info: syncing there reached Stripe on a page
        that had nothing to show for it.
        """
        client.force_login(sample_user)
        mock_sync.return_value = True

        from django.urls import reverse

        url = reverse("workspaces:team_settings_tab", kwargs={"workspace_key": team_with_subscription.key, "tab": "billing"})
        response = client.get(url)

        assert response.status_code == 200
        # Sync should be called
        mock_sync.assert_called_once()

    @patch("sbomify.apps.billing.views.sync_subscription_from_stripe")
    def test_billing_return_calls_sync(self, mock_sync, client, sample_user, team_with_subscription):
        """The billing return view syncs the subscription after checkout.

        Patched at the view's import binding because the view calls
        sync_subscription_from_stripe directly (not via the context processor,
        which no longer syncs). Stripe objects are fully concretized so nothing
        MagicMock leaks into the JSON billing_plan_limits.
        """
        from unittest.mock import patch as mock_patch

        client.force_login(sample_user)
        mock_sync.return_value = True

        # Mock checkout session
        with (
            mock_patch("sbomify.apps.billing.views.stripe_client") as mock_client,
            mock_patch("sbomify.apps.billing.billing_processing.stripe_client", mock_client),
        ):
            mock_session = MagicMock()
            mock_session.payment_status = "paid"
            mock_session.subscription = "sub_test_123"
            mock_session.customer = "cus_test_123"
            mock_session.metadata = {"team_key": team_with_subscription.key, "plan_key": "business"}
            mock_client.get_checkout_session.return_value = mock_session

            mock_subscription = MagicMock()
            mock_subscription.id = "sub_test_new"  # Different ID to avoid idempotency check
            mock_subscription.status = "active"
            mock_subscription.created = 1700000000
            mock_subscription.current_period_end = int((timezone.now() + datetime.timedelta(days=30)).timestamp())
            mock_subscription.cancel_at_period_end = False
            mock_subscription.cancel_at = None
            mock_subscription.trial_end = None
            mock_subscription.items = None  # skip the line-item interval lookup
            mock_client.get_subscription.return_value = mock_subscription

            mock_customer = MagicMock()
            mock_customer.id = "cus_test_123"
            mock_client.get_customer.return_value = mock_customer

            # Ensure plan exists
            from sbomify.apps.billing.models import BillingPlan

            BillingPlan.objects.get_or_create(key="business", defaults={"name": "Business", "max_users": 5})

            response = client.get("/billing/return/?session_id=cs_test_123", follow=True)

            assert response.status_code == 200
            # The view syncs after persisting the subscription.
            mock_sync.assert_called_once()


class TestSyncAfterSubscriptionReplaced:
    """A checkout can store a new subscription while the sync is still asking Stripe about the old one."""

    @patch("sbomify.apps.billing.stripe_sync.get_cached_subscription")
    @patch("sbomify.apps.billing.stripe_sync.stripe_client")
    def test_old_subscription_state_is_not_written_over_the_new_one(
        self, mock_client, mock_cache, team_with_subscription, mock_stripe_subscription
    ):
        stale_team = team_with_subscription
        stale_team.billing_plan_limits["cancel_at_period_end"] = True
        stale_team.billing_plan_limits["scheduled_downgrade_plan"] = "community"
        stale_team.save()

        new_limits = {
            "stripe_subscription_id": "sub_new_456",
            "stripe_customer_id": "cus_test_123",
            "subscription_status": "active",
            "cancel_at_period_end": False,
            "next_billing_date": "2030-01-01T00:00:00+00:00",
        }
        Workspace.objects.filter(pk=stale_team.pk).update(billing_plan_limits=new_limits)

        mock_stripe_subscription.status = "canceled"
        mock_stripe_subscription.cancel_at_period_end = False
        mock_cache.return_value = mock_stripe_subscription

        assert sync_subscription_from_stripe(stale_team) is True

        stale_team.refresh_from_db()
        assert stale_team.billing_plan_limits == new_limits
