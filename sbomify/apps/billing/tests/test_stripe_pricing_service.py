import datetime
from contextlib import AbstractContextManager
from decimal import Decimal
from types import SimpleNamespace
from typing import cast
from unittest.mock import MagicMock, patch

import pytest
import stripe
from django.core.cache import cache
from django.utils import timezone

from sbomify.apps.billing.models import BillingPlan
from sbomify.apps.billing.stripe_client import BillingRetryableError, StripeError, StripeResourceMissingError
from sbomify.apps.billing.stripe_pricing_service import StripePricingService


class TestStripePricingService:
    @pytest.fixture(autouse=True)
    def _no_offer_left_from_another_test(self):
        yield
        cache.clear()

    @pytest.fixture
    def mock_stripe_client(self):
        mock_client = MagicMock()
        with patch("sbomify.apps.billing.stripe_pricing_service.get_stripe_client", return_value=mock_client):
            yield mock_client

    @pytest.fixture
    def service(self, mock_stripe_client):
        return StripePricingService()

    @pytest.fixture
    def mock_plans(self, db):
        BillingPlan.objects.create(key="community", name="Community", description="Community Plan")
        p1 = BillingPlan.objects.create(
            key="business",
            name="Business",
            description="Business Plan",
            stripe_product_id="prod_business",
        )
        return [p1]

    def test_get_all_plans_pricing_success(self, service, mock_stripe_client, mock_plans):
        mock_product = MagicMock()
        mock_product.id = "prod_business"
        mock_product.metadata = {}

        mock_price_monthly = MagicMock()
        mock_price_monthly.id = "price_biz_mo"
        mock_price_monthly.recurring.interval = "month"
        mock_price_monthly.recurring.interval_count = 1
        mock_price_monthly.unit_amount = 2000  # $20.00

        mock_price_annual = MagicMock()
        mock_price_annual.id = "price_biz_yr"
        mock_price_annual.recurring.interval = "year"
        mock_price_annual.recurring.interval_count = 1
        mock_price_annual.unit_amount = 20000  # $200.00

        mock_stripe_client.get_all_products_with_prices.return_value = [
            {"product": mock_product, "prices": [mock_price_monthly, mock_price_annual]}
        ]

        pricing = service.get_all_plans_pricing(force_refresh=True)

        assert "business" in pricing
        biz_pricing = pricing["business"]

        assert biz_pricing["monthly_price"] == Decimal("20.00")
        assert biz_pricing["annual_price"] == Decimal("200.00")
        assert biz_pricing["monthly_price_annualized"] == Decimal("240.00")
        assert biz_pricing["monthly_id"] == "price_biz_mo"
        assert biz_pricing["annual_id"] == "price_biz_yr"

        # Savings: 20*12 = 240. Annual = 200. Savings = 40.
        assert biz_pricing["savings"] == Decimal("40.00")
        # Discount %: 40/240 = 16.66% -> 16.7%
        assert biz_pricing["annual_savings_percent"] == 16.7

    @staticmethod
    def _price(
        price_id: str,
        amount: int | None,
        interval: str = "month",
        count: int = 1,
        created: int = 0,
        currency: str = "usd",
        active: bool = True,
    ) -> SimpleNamespace:
        recurring = SimpleNamespace(interval=interval, interval_count=count)
        return SimpleNamespace(
            id=price_id, unit_amount=amount, recurring=recurring, created=created, currency=currency, active=active
        )

    @staticmethod
    def _stripe_lists(
        client: MagicMock,
        *prices: SimpleNamespace,
        product: str = "prod_business",
        default_price: str | None = None,
        **metadata: str,
    ) -> None:
        """Stripe's answer, newest price first as it sends them. A price it does not list is archived."""
        client.get_all_products_with_prices.return_value = [
            {
                "product": SimpleNamespace(id=product, metadata=metadata, default_price=default_price),
                "prices": list(prices),
            }
        ]
        client.get_price.return_value = SimpleNamespace(active=False, currency="usd")

    @pytest.fixture
    def pinned(self, mock_plans: list[BillingPlan]) -> BillingPlan:
        plan = mock_plans[0]
        BillingPlan.objects.filter(pk=plan.pk).update(
            monthly_price=Decimal("199.00"),
            annual_price=Decimal("1908.00"),
            stripe_price_monthly_id="price_month",
            stripe_price_annual_id="price_year",
            discount_percent_annual=10,
        )
        plan.refresh_from_db()
        return plan

    @staticmethod
    def _stored(plan: BillingPlan) -> tuple[str | None, Decimal | None, str | None, Decimal | None]:
        plan.refresh_from_db()
        return plan.stripe_price_monthly_id, plan.monthly_price, plan.stripe_price_annual_id, plan.annual_price

    def test_a_second_price_does_not_replace_the_stored_one(self, service, mock_stripe_client, pinned):
        self._stripe_lists(
            mock_stripe_client,
            self._price("price_deal_year", 100, "year", created=4),
            self._price("price_deal", 100, created=3),
            self._price("price_year", 200000, "year", created=2),
            self._price("price_month", 20000, created=1),
        )

        pricing = service.get_all_plans_pricing(force_refresh=True)["business"]

        assert self._stored(pinned) == ("price_month", Decimal("200.00"), "price_year", Decimal("2000.00"))
        assert (pricing["monthly_id"], pricing["annual_id"]) == ("price_month", "price_year")

    @pytest.mark.parametrize("default, warned", [("price_deal", [("month", "business")]), ("price_month", [])])
    def test_a_stored_price_that_is_not_the_default_is_kept_and_named_in_the_log(
        self, service, mock_stripe_client, pinned, default, warned
    ):
        self._stripe_lists(
            mock_stripe_client,
            self._price("price_deal", 100),
            self._price("price_month", 19900),
            self._price("price_year", 190800, "year"),
            default_price=default,
        )

        with self._watch_logger() as logger:
            service.get_all_plans_pricing(force_refresh=True)

        assert self._stored(pinned) == ("price_month", Decimal("199.00"), "price_year", Decimal("1908.00"))
        assert [call.args[1:] for call in logger.warning.call_args_list] == warned

    @pytest.mark.parametrize("product_id", ["prod_business", "", None])
    def test_a_product_stripe_does_not_list_keeps_what_is_stored(self, service, mock_stripe_client, pinned, product_id):
        BillingPlan.objects.filter(pk=pinned.pk).update(stripe_product_id=product_id)
        self._stripe_lists(mock_stripe_client, self._price("price_other", 100), product="prod_other")

        pricing = service.get_all_plans_pricing(force_refresh=True)["business"]

        assert self._stored(pinned) == ("price_month", Decimal("199.00"), "price_year", Decimal("1908.00"))
        assert pinned.discount_percent_annual == 10
        assert (pricing["monthly_id"], pricing["monthly_price"]) == ("price_month", Decimal("199.00"))

    @pytest.mark.parametrize(
        "listed",
        [
            pytest.param([], id="nothing"),
            pytest.param([("price_deal", 100)], id="one_that_is_not_the_default"),
            pytest.param([("price_a", 100), ("price_b", 200)], id="several_that_are_not_the_default"),
            pytest.param([("price_default", 100, "month", 3)], id="quarterly_default"),
            pytest.param([("price_default", 100, "week")], id="default_of_another_interval"),
            pytest.param([("price_default", None)], id="default_without_an_amount"),
            pytest.param([("price_default", 100, "month", 1, 0, "eur")], id="default_in_another_currency"),
        ],
    )
    def test_an_archived_price_is_kept_and_reported_without_a_fitting_default(
        self, service, mock_stripe_client, pinned, listed
    ):
        self._stripe_lists(
            mock_stripe_client,
            *[self._price(*price) for price in listed],
            self._price("price_year", 190800, "year"),
            default_price="price_default",
        )

        with self._watch_logger() as logger:
            service.get_all_plans_pricing(force_refresh=True)

        assert self._stored(pinned) == ("price_month", Decimal("199.00"), "price_year", Decimal("1908.00"))
        assert [call.args[1:] for call in logger.error.call_args_list] == [("month", "business")]

    def test_the_default_price_of_the_product_follows_an_archived_one(self, service, mock_stripe_client, pinned):
        """Raising a price in Stripe means adding one, making it the default and archiving the old one."""
        self._stripe_lists(
            mock_stripe_client,
            self._price("price_deal", 100, created=3),
            self._price("price_raised", 24900, created=2),
            self._price("price_year", 190800, "year"),
            default_price="price_raised",
        )

        service.get_all_plans_pricing(force_refresh=True)

        assert self._stored(pinned) == ("price_raised", Decimal("249.00"), "price_year", Decimal("1908.00"))
        mock_stripe_client.get_price.assert_called_once_with("price_month")

    def test_a_price_that_can_be_bought_is_kept_although_the_product_does_not_list_it(
        self, service, mock_stripe_client, pinned
    ):
        self._stripe_lists(mock_stripe_client, self._price("price_raised", 24900), default_price="price_raised")
        mock_stripe_client.get_price.return_value = SimpleNamespace(active=True, currency="usd")

        with self._watch_logger() as logger:
            service.get_all_plans_pricing(force_refresh=True)

        assert self._stored(pinned) == ("price_month", Decimal("199.00"), "price_year", Decimal("1908.00"))
        logger.error.assert_not_called()

    def test_a_price_stripe_does_not_know_is_kept_and_reported(self, service, mock_stripe_client, pinned):
        self._stripe_lists(mock_stripe_client, self._price("price_raised", 24900), default_price="price_raised")
        mock_stripe_client.get_price.side_effect = StripeResourceMissingError("No such price")

        with self._watch_logger() as logger:
            service.get_all_plans_pricing(force_refresh=True)

        assert self._stored(pinned) == ("price_month", Decimal("199.00"), "price_year", Decimal("1908.00"))
        assert [call.args[1:] for call in logger.error.call_args_list] == [("month", "business"), ("year", "business")]

    def test_a_plan_without_a_price_takes_the_oldest(self, service, mock_stripe_client, mock_plans):
        self._stripe_lists(
            mock_stripe_client,
            self._price("price_deal", 100, created=3),
            self._price("price_month", 19900, created=2),
            self._price("price_quarter", 49900, count=3, created=1),
        )

        service.get_all_plans_pricing(force_refresh=True)

        assert self._stored(mock_plans[0]) == ("price_month", Decimal("199.00"), None, None)

    def test_a_price_changed_during_the_refresh_stands(self, service, mock_stripe_client, pinned):
        self._stripe_lists(
            mock_stripe_client, self._price("price_month", 19900), self._price("price_year", 190800, "year")
        )
        listed = mock_stripe_client.get_all_products_with_prices.return_value

        def reprice_meanwhile() -> list[dict[str, object]]:
            BillingPlan.objects.filter(pk=pinned.pk).update(
                stripe_price_monthly_id="price_admin", monthly_price=Decimal("249.00")
            )
            return listed

        mock_stripe_client.get_all_products_with_prices.side_effect = reprice_meanwhile

        service.get_all_plans_pricing(force_refresh=True)

        assert self._stored(pinned)[:2] == ("price_admin", Decimal("249.00"))

    @pytest.mark.parametrize("synced", [None, datetime.timedelta(days=30)], ids=["never", "a_month_ago"])
    def test_a_page_gets_the_stored_prices_and_never_asks_stripe(self, service, mock_stripe_client, pinned, synced):
        BillingPlan.objects.filter(pk=pinned.pk).update(last_synced_at=synced and timezone.now() - synced)

        pricing = service.get_all_plans_pricing()["business"]

        assert (pricing["monthly_id"], pricing["monthly_price"]) == ("price_month", Decimal("199.00"))
        # 12 * 199 = 2388 a year by the month, against 1908 less 10%.
        assert pricing["monthly_price_base_annualized"] == Decimal("2388.00")
        assert pricing["total_annual_savings"] == Decimal("670.80")
        assert not mock_stripe_client.mock_calls

    @pytest.mark.parametrize("after", [{}, {"product": "prod_other"}], ids=["offer_removed", "product_archived"])
    def test_the_offer_of_the_product_reaches_a_page_until_a_refresh_finds_none(
        self, service, mock_stripe_client, pinned, after
    ):
        offer = {"promo_message": "Spring sale", "monthly_coupon_id": "SPRING", "annual_coupon_id": "SPRING_YEAR"}
        self._stripe_lists(mock_stripe_client, self._price("price_month", 19900), **offer)
        service.get_all_plans_pricing(force_refresh=True)

        pricing = service.get_all_plans_pricing()["business"]
        assert {field: pricing[field] for field in offer} == offer

        self._stripe_lists(mock_stripe_client, self._price("price_month", 19900), **after)
        service.get_all_plans_pricing(force_refresh=True)
        assert not offer.keys() & service.get_all_plans_pricing()["business"].keys()

    @pytest.mark.parametrize("billing", [True, False])
    def test_the_hourly_job_refreshes_the_stored_prices(self, mock_stripe_client, pinned, settings, billing):
        from sbomify.apps.billing.cron import hourly_pricing_refresh

        settings.BILLING = billing
        self._stripe_lists(mock_stripe_client, self._price("price_month", 20000))

        hourly_pricing_refresh()

        assert self._stored(pinned)[1] == Decimal("200.00" if billing else "199.00")

    def test_the_hourly_job_leaves_a_stripe_outage_to_the_next_hour(self, mock_stripe_client, pinned, settings):
        from sbomify.apps.billing.cron import hourly_pricing_refresh
        from sbomify.apps.billing.stripe_client import StripeError

        settings.BILLING = True
        mock_stripe_client.get_all_products_with_prices.side_effect = StripeError("Stripe is unavailable")

        hourly_pricing_refresh()

        mock_stripe_client.get_all_products_with_prices.assert_called_once_with()
        assert self._stored(pinned) == ("price_month", Decimal("199.00"), "price_year", Decimal("1908.00"))
        assert hourly_pricing_refresh.options["max_retries"] == 0

    def test_get_all_plans_pricing_returns_cached_on_stripe_failure(self, service, mock_stripe_client, mock_plans, db):
        from sbomify.apps.billing.stripe_client import StripeError

        # First, setup the plan with cached data
        plan = BillingPlan.objects.get(key="business")
        plan.monthly_price = Decimal("199.00")
        plan.annual_price = Decimal("1908.00")
        plan.stripe_price_monthly_id = "price_cached_mo"
        plan.stripe_price_annual_id = "price_cached_yr"
        plan.save(update_fields=["monthly_price", "annual_price", "stripe_price_monthly_id", "stripe_price_annual_id"])

        # Make Stripe API fail
        mock_stripe_client.get_all_products_with_prices.side_effect = StripeError("API Error")

        pricing = service.get_all_plans_pricing(force_refresh=True)

        # Should return cached data instead of empty dict
        assert "business" in pricing
        assert pricing["business"]["monthly_price"] == Decimal("199.00")
        assert pricing["business"]["annual_price"] == Decimal("1908.00")

    @staticmethod
    def _fail_with_cache_aged(mock_stripe_client: MagicMock, age: datetime.timedelta) -> None:
        """Prime every priced plan as synced ``age`` ago, then fail the Stripe call."""
        from sbomify.apps.billing.stripe_client import StripeError

        synced_at = timezone.now() - age
        for plan in BillingPlan.objects.exclude(key="community"):
            plan.monthly_price = Decimal("199.00")
            plan.last_synced_at = synced_at
            plan.save(update_fields=["monthly_price", "last_synced_at"])

        mock_stripe_client.get_all_products_with_prices.side_effect = StripeError("API Error")

    # The calls are asserted rather than captured text: the ``sbomify`` logger
    # does not propagate to root, so caplog sees nothing (see
    # ``test_stripe_timeout.py``).
    @staticmethod
    def _watch_logger() -> AbstractContextManager[MagicMock]:
        from sbomify.apps.billing import stripe_pricing_service

        return patch.object(stripe_pricing_service, "logger", MagicMock())

    @staticmethod
    def _watch_sentry() -> AbstractContextManager[MagicMock]:
        from sbomify.apps.billing import stripe_pricing_service

        return patch.object(stripe_pricing_service, "sentry_sdk", MagicMock())

    @staticmethod
    def _scope_of(sentry: MagicMock) -> MagicMock:
        """The scope the service pushed around the Stripe call."""
        return cast(MagicMock, sentry.new_scope.return_value.__enter__.return_value)

    def test_stripe_failure_with_fresh_cache_is_not_an_error(
        self, service: StripePricingService, mock_stripe_client: MagicMock, mock_plans: list[BillingPlan], db: None
    ) -> None:
        """A recovered fetch must not reach Sentry.

        Sentry's logging integration is wired with ``event_level=ERROR``, so
        every error-level line here becomes an issue someone is paged for. This
        path served the caller the prices it asked for, so the outage is worth
        a line in the log and nothing louder.
        """
        self._fail_with_cache_aged(mock_stripe_client, datetime.timedelta(minutes=5))

        with self._watch_logger() as logger:
            pricing = service.get_all_plans_pricing(force_refresh=True)

        assert pricing["business"]["monthly_price"] == Decimal("199.00")
        assert logger.warning.call_count == 1
        assert logger.error.call_count == 0

    def test_the_pricing_service_writes_one_line_for_one_failure(
        self, service: StripePricingService, mock_stripe_client: MagicMock, mock_plans: list[BillingPlan], db: None
    ) -> None:
        """The refresh helper used to log the failure and re-raise it into the
        caller, which logged it again — two Sentry issues from this module for
        one outage, on top of the one the client already raised.
        """
        self._fail_with_cache_aged(mock_stripe_client, datetime.timedelta(minutes=5))

        with self._watch_logger() as logger:
            service.get_all_plans_pricing(force_refresh=True)

        written = logger.warning.call_args_list + logger.error.call_args_list
        assert len([call for call in written if "Failed to fetch Stripe products" in call.args[0]]) == 1

    def test_a_stale_cache_does_not_add_a_second_error_record(
        self, service: StripePricingService, mock_stripe_client: MagicMock, mock_plans: list[BillingPlan], db: None
    ) -> None:
        """The staleness rides on the Stripe error, it does not become its own.

        The client logs at error before it raises, so that failure is already
        going to Sentry. An error-level line here as well would make one failed
        request with an old cache into two issues.
        """
        self._fail_with_cache_aged(mock_stripe_client, datetime.timedelta(hours=25))

        with self._watch_logger() as logger:
            pricing = service.get_all_plans_pricing(force_refresh=True)

        assert pricing["business"]["monthly_price"] == Decimal("199.00")
        assert logger.error.call_count == 0
        assert logger.warning.call_count == 1
        assert "stale" in logger.warning.call_args.args[0]

    def test_a_stale_cache_tags_the_scope_the_stripe_call_runs_under(
        self, service: StripePricingService, mock_stripe_client: MagicMock, mock_plans: list[BillingPlan], db: None
    ) -> None:
        """So the client's event answers "are these prices still any good"."""
        self._fail_with_cache_aged(mock_stripe_client, datetime.timedelta(hours=25))

        with self._watch_sentry() as sentry:
            service.get_all_plans_pricing(force_refresh=True)

        scope = self._scope_of(sentry)
        scope.set_tag.assert_called_once_with("pricing_cache_stale", "true")
        name, context = scope.set_context.call_args.args
        assert name == "pricing_cache"
        assert context["stale_plans"] == ["business"]
        assert context["stale_after_hours"] == 24

    def test_a_fresh_cache_tags_the_scope_too(
        self, service: StripePricingService, mock_stripe_client: MagicMock, mock_plans: list[BillingPlan], db: None
    ) -> None:
        """An explicit "not stale" is worth more than an absent tag.

        Reading the client's event, the question is whether the prices being
        served are still good. A missing tag cannot be told apart from a build
        that predates the tag.
        """
        self._fail_with_cache_aged(mock_stripe_client, datetime.timedelta(minutes=5))

        with self._watch_sentry() as sentry:
            service.get_all_plans_pricing(force_refresh=True)

        scope = self._scope_of(sentry)
        scope.set_tag.assert_called_once_with("pricing_cache_stale", "false")
        scope.set_context.assert_not_called()

    def test_every_stale_plan_is_named_in_the_one_context(
        self, service: StripePricingService, mock_stripe_client: MagicMock, mock_plans: list[BillingPlan], db: None
    ) -> None:
        """The plans go stale together — they share a sync and they share the
        outage that stopped it — so they are worth one report between them.
        """
        BillingPlan.objects.create(
            key="enterprise",
            name="Enterprise",
            description="Enterprise Plan",
            stripe_product_id="prod_enterprise",
        )
        self._fail_with_cache_aged(mock_stripe_client, datetime.timedelta(hours=25))

        with self._watch_sentry() as sentry:
            with self._watch_logger() as logger:
                service.get_all_plans_pricing(force_refresh=True)

        scope = self._scope_of(sentry)
        assert scope.set_context.call_count == 1
        assert scope.set_context.call_args.args[1]["stale_plans"] == ["business", "enterprise"]
        assert logger.error.call_count == 0

    def test_a_plan_that_never_synced_is_not_stale(
        self, service: StripePricingService, mock_stripe_client: MagicMock, mock_plans: list[BillingPlan], db: None
    ) -> None:
        """Unpopulated is not the same as no longer trustworthy."""
        from sbomify.apps.billing.stripe_client import StripeError

        plan = BillingPlan.objects.get(key="business")
        plan.monthly_price = Decimal("199.00")
        plan.last_synced_at = None
        plan.save(update_fields=["monthly_price", "last_synced_at"])
        mock_stripe_client.get_all_products_with_prices.side_effect = StripeError("API Error")

        with self._watch_sentry() as sentry:
            service.get_all_plans_pricing(force_refresh=True)

        self._scope_of(sentry).set_tag.assert_called_once_with("pricing_cache_stale", "false")


class TestCreateCheckoutSession:
    @pytest.fixture
    def mock_stripe_client(self):
        mock_client = MagicMock()
        with patch("sbomify.apps.billing.stripe_pricing_service.get_stripe_client", return_value=mock_client):
            yield mock_client

    @pytest.fixture
    def service(self, mock_stripe_client):
        return StripePricingService()

    @pytest.fixture
    def mock_team(self):
        team = MagicMock()
        team.key = "test_key"
        team.name = "Test Team"
        team.billing_plan_limits = {}
        return team

    @pytest.fixture
    def mock_plan(self):
        plan = MagicMock(spec=BillingPlan)
        plan.key = "business"
        plan.stripe_price_monthly_id = "price_mo_123"
        plan.stripe_price_annual_id = "price_yr_123"
        return plan

    def test_trial_period_included_in_session_data(self, service, mock_stripe_client, mock_team, mock_plan):
        mock_customer = MagicMock()
        mock_customer.id = "cus_test"
        mock_stripe_client.create_customer.return_value = mock_customer
        mock_stripe_client.create_checkout_session_raw.return_value = MagicMock(url="https://checkout.stripe.com/test")

        service.create_checkout_session(
            team=mock_team,
            user_email="test@example.com",
            plan=mock_plan,
            billing_period="monthly",
            success_url="https://example.com/success",
            cancel_url="https://example.com/cancel",
            trial_period_days=14,
        )

        call_args = mock_stripe_client.create_checkout_session_raw.call_args[0][0]
        assert call_args["subscription_data"]["trial_period_days"] == 14
        assert call_args["payment_method_collection"] == "always"
        # A card collected at checkout can still be detached before the trial
        # ends, and Stripe's default then raises an invoice nobody can pay.
        assert call_args["subscription_data"]["trial_settings"] == {
            "end_behavior": {"missing_payment_method": "cancel"}
        }

    def test_trial_period_omitted_when_none(self, service, mock_stripe_client, mock_team, mock_plan):
        mock_customer = MagicMock()
        mock_customer.id = "cus_test"
        mock_stripe_client.create_customer.return_value = mock_customer
        mock_stripe_client.create_checkout_session_raw.return_value = MagicMock(url="https://checkout.stripe.com/test")

        service.create_checkout_session(
            team=mock_team,
            user_email="test@example.com",
            plan=mock_plan,
            billing_period="monthly",
            success_url="https://example.com/success",
            cancel_url="https://example.com/cancel",
        )

        call_args = mock_stripe_client.create_checkout_session_raw.call_args[0][0]
        assert "subscription_data" not in call_args
        assert "payment_method_collection" not in call_args

    def test_trial_period_exceeding_max_raises_error(self, service, mock_stripe_client, mock_team, mock_plan):
        from sbomify.apps.billing.stripe_client import StripeError

        mock_customer = MagicMock()
        mock_customer.id = "cus_test"
        mock_stripe_client.create_customer.return_value = mock_customer

        with pytest.raises(StripeError, match="exceeds maximum"):
            service.create_checkout_session(
                team=mock_team,
                user_email="test@example.com",
                plan=mock_plan,
                billing_period="monthly",
                success_url="https://example.com/success",
                cancel_url="https://example.com/cancel",
                trial_period_days=100,
            )

    def test_coupon_and_trial_raises_error(self, service, mock_stripe_client, mock_team, mock_plan):
        from sbomify.apps.billing.stripe_client import StripeError

        mock_customer = MagicMock()
        mock_customer.id = "cus_test"
        mock_stripe_client.create_customer.return_value = mock_customer

        with pytest.raises(StripeError, match="Cannot combine"):
            service.create_checkout_session(
                team=mock_team,
                user_email="test@example.com",
                plan=mock_plan,
                billing_period="monthly",
                success_url="https://example.com/success",
                cancel_url="https://example.com/cancel",
                coupon_id="coupon_123",
                trial_period_days=14,
            )

    @staticmethod
    def _check_out(service: StripePricingService, team: MagicMock, plan: MagicMock, **options: str) -> object:
        team.billing_plan_limits = {"stripe_customer_id": "cus_test"}
        return service.create_checkout_session(
            team=team,
            user_email="test@example.com",
            plan=plan,
            billing_period="monthly",
            success_url="https://example.com/success",
            cancel_url="https://example.com/cancel",
            **options,
        )

    @pytest.mark.parametrize("code", ["coupon_expired", "resource_missing"])
    def test_a_coupon_stripe_refuses_does_not_stop_the_sale(self, mock_team, mock_plan, code):
        """Goes through the real client, so the error is the one a checkout gets."""

        def create(**session: object) -> SimpleNamespace:
            if "discounts" in session:
                raise stripe.InvalidRequestError("Refused", "discounts[0][coupon]", code=code)
            return SimpleNamespace(url="https://checkout.example.com/session", sent=session)

        with patch("stripe.checkout.Session.create", side_effect=create) as created:
            session = self._check_out(StripePricingService(), mock_team, mock_plan, coupon_id="SPRING")

        assert created.call_args_list[0].kwargs["discounts"] == [{"coupon": "SPRING"}]
        assert session.sent["allow_promotion_codes"] is True
        assert session.sent["line_items"] == [{"price": "price_mo_123", "quantity": 1}]

    @pytest.mark.parametrize(
        "coupon, error, attempts",
        [
            pytest.param({}, StripeError("Refused"), 1, id="no_coupon"),
            pytest.param({"coupon_id": "SPRING"}, StripeError("Refused"), 2, id="not_because_of_the_coupon"),
            pytest.param({"coupon_id": "SPRING"}, BillingRetryableError("Unavailable"), 1, id="outage"),
        ],
    )
    def test_any_other_checkout_failure_is_raised(
        self, service, mock_stripe_client, mock_team, mock_plan, coupon, error, attempts
    ):
        mock_stripe_client.create_checkout_session_raw.side_effect = error

        with pytest.raises(type(error), match=str(error)):
            self._check_out(service, mock_team, mock_plan, **coupon)

        assert mock_stripe_client.create_checkout_session_raw.call_count == attempts
