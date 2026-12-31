"""Tier 2 PostHog tests for ``billing:*`` events."""

from __future__ import annotations

import pytest
from pytest_mock import MockerFixture

from sbomify.apps.core.tests.posthog_helpers import patch_capture
from sbomify.apps.teams.models import Workspace


@pytest.mark.django_db(transaction=True)
def test_an_expired_trial_emits_trial_expired_only_once(
    mocker: MockerFixture,
    team_with_business_plan: Workspace,
) -> None:
    """billing:trial_expired must fire exactly once per team, even on redelivered webhooks.

    Stripe can deliver multiple ``customer.subscription.updated`` events that
    still report ``status=trialing`` after Stripe has canceled the trial; we
    rely on a persistent marker in ``billing_plan_limits`` so the
    transition-only side effects do not run twice.

    Uses ``transaction=True`` because the handler defers the PostHog capture
    via ``transaction.on_commit`` and those callbacks only fire on a real
    commit (not on rollback at end of a non-transactional test).
    """
    import datetime
    from unittest.mock import MagicMock

    from django.utils import timezone

    from sbomify.apps.billing.billing_processing import handle_subscription_updated

    mock_capture = patch_capture(mocker)
    # The downgrade calls notify_billing_managers → email_notifications.notify_trial_expired;
    # patch them out so the test does not depend on SMTP fixtures.
    mocker.patch("sbomify.apps.billing.billing_processing.email_notifications")
    trial_end = int((timezone.now() - datetime.timedelta(days=1)).timestamp())
    mocker.patch(
        "sbomify.apps.billing.billing_processing.stripe_client.get_subscription",
        return_value=MagicMock(id="sub_test123", status="canceled", trial_end=trial_end, cancel_at_period_end=False),
    )
    subscription = MagicMock(id="sub_test123", customer="cus_test123", status="trialing", trial_end=trial_end)

    for created in (100, 101):
        handle_subscription_updated(subscription, MagicMock(id=f"evt_{created}", created=created))

    trial_expired_calls = [c for c in mock_capture.call_args_list if c.args[1] == "billing:trial_expired"]
    assert len(trial_expired_calls) == 1, (
        f"Expected billing:trial_expired to fire exactly once, got {len(trial_expired_calls)} calls"
    )
