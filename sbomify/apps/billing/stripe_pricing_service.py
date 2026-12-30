from __future__ import annotations

from datetime import timedelta
from decimal import Decimal
from typing import Any

import sentry_sdk
from django.db import transaction
from django.utils import timezone

from sbomify.logging import getLogger

from .models import BillingPlan
from .stripe_client import StripeError, get_stripe_client
from .utils import CACHE_TTL_HOURS

logger = getLogger(__name__)


class StripePricingService:
    """Service for fetching and formatting pricing data from Stripe."""

    # Cache TTL for pricing data
    CACHE_TTL = timedelta(hours=CACHE_TTL_HOURS)

    # Past this, the cached copy has stopped standing in for Stripe: the prices
    # on the page are old enough that they may no longer be the ones Stripe
    # would charge.
    STALE_AFTER = timedelta(hours=24)

    def __init__(self) -> None:
        self.stripe_client = get_stripe_client()

    def get_all_plans_pricing(self, force_refresh: bool = False) -> dict[str, dict[str, Any]]:
        """
        Fetch all billing plans and enrich them with current pricing from Stripe.
        Returns a dictionary mapping plan keys to their pricing details.

        Implements a cache mechanism:
        1. Checks if DB plans have been synced recently (TTL 1 hour).
        2. If fresh and not force_refresh, returns data from DB.
        3. If stale or force_refresh, fetches from Stripe, updates DB, and returns new data.

        On Stripe API failure, returns cached data from DB instead of empty dict.
        """
        # Get all database plans first (excluding community which has no Stripe pricing)
        db_plans = list(BillingPlan.objects.exclude(key="community"))

        if not db_plans:
            return {}

        # Check if we can use cached data
        now = timezone.now()
        needs_refresh = force_refresh

        if not needs_refresh:
            for plan in db_plans:
                if not plan.last_synced_at or (now - plan.last_synced_at) > self.CACHE_TTL:
                    needs_refresh = True
                    break

        if not needs_refresh:
            return self._build_pricing_from_db(db_plans)

        try:
            return self._refresh_pricing_from_stripe(db_plans)
        except StripeError as e:
            # Only needed to describe the failure, so it is not computed on the
            # path where there isn't one.
            stale = self._stale_plans(db_plans)
            # Warning, not error, on both paths: the logging integration turns
            # an error into an event, and this branch is the fallback working —
            # the caller gets the prices it asked for and the page renders. A
            # Stripe blip used to page on-call from here, from the refresh
            # helper, and from the client that raised: three issues for one
            # request that succeeded.
            if stale:
                logger.warning(
                    "Failed to fetch Stripe products: %s. Returning cached data, stale for %d plan(s): %s (oldest %s).",
                    e,
                    len(stale),
                    ", ".join(sorted(stale)),
                    max(stale.values()),
                )
            else:
                logger.warning("Failed to fetch Stripe products: %s. Returning cached data.", e)
            return self._build_pricing_from_db(db_plans)

    @classmethod
    def _stale_plans(cls, db_plans: list[BillingPlan]) -> dict[str, timedelta]:
        """Cached plans old enough that their prices are no longer trustworthy.

        Keyed by plan so the report names them; a plan that has never synced is
        not stale, it is unpopulated, and there is nothing here to distrust.

        What this can and cannot see follows from ``last_synced_at``, which the
        refresh loop stamps on every plan it writes, including one Stripe
        returned no product for, whose stored prices it kept.
        So the field records when we last *talked to Stripe about* a plan, not
        when we last *got prices for* it.

        That makes this an accurate signal for the case it exists for, a
        refresh that has stopped happening at all, and a blind one for a Stripe
        that answers while omitting a plan: that plan keeps looking fresh.
        Telling those apart needs a second timestamp and a migration, which is
        a change to sync semantics rather than to alert routing — not stopping
        the stamp, which would make ``needs_refresh`` true forever for such a
        plan and put a Stripe call on every render of the pricing page.
        """
        now = timezone.now()
        return {
            plan.key or "": now - plan.last_synced_at
            for plan in db_plans
            if plan.last_synced_at and now - plan.last_synced_at > cls.STALE_AFTER
        }

    def _fetch_products_reporting_staleness(self, db_plans: list[BillingPlan]) -> Any:
        """The Stripe call, under a scope saying how stale the cache already is.

        A failed call is reported by the client, which logs at error and so
        raises a Sentry issue on its own. Tagging the scope it runs under means
        that issue answers "are the prices on the page still any good" rather
        than a second issue arriving to say so separately.

        The scope wraps the call and nothing else. Everything after it is our
        own database work, and an error logged there is a different fault that
        must not inherit a tag describing the Stripe one.
        """
        stale = self._stale_plans(db_plans)
        with sentry_sdk.new_scope() as scope:
            # Set either way: reading the event, an absent tag cannot be told
            # apart from a build that predates the tag.
            #
            # Lowercase strings rather than a bool: Sentry matches tags as
            # strings, so a bool arrives as "True" and the alert rule an
            # operator would actually write — pricing_cache_stale:true — would
            # silently match nothing.
            scope.set_tag("pricing_cache_stale", "true" if stale else "false")
            if stale:
                scope.set_context(
                    "pricing_cache",
                    {
                        "stale_plans": sorted(stale),
                        "oldest_age": str(max(stale.values())),
                        "stale_after_hours": self.STALE_AFTER.total_seconds() / 3600,
                    },
                )
            return self.stripe_client.get_all_products_with_prices()

    def _build_pricing_from_db(self, db_plans: list[BillingPlan]) -> dict[str, dict[str, Any]]:
        """Build pricing dict from database plans (cached data)."""
        plans_pricing: dict[str, dict[str, Any]] = {}

        for plan in db_plans:
            pricing: dict[str, Any] = {
                "monthly_price": plan.monthly_price,
                "annual_price": plan.annual_price,
                "monthly_id": plan.stripe_price_monthly_id,
                "annual_id": plan.stripe_price_annual_id,
                "discount_percent_monthly": plan.discount_percent_monthly,
                "discount_percent_annual": plan.discount_percent_annual,
                "savings": plan.annual_savings,
                "monthly_price_annualized": None,
                "monthly_price_discounted": plan.monthly_price_discounted,
                "annual_price_discounted": plan.annual_price_discounted,
            }

            if pricing["monthly_price"]:
                pricing["monthly_price_annualized"] = pricing["monthly_price"] * 12

            if plan.annual_vs_monthly_savings and plan.annual_vs_monthly_savings > 0:
                pricing["savings"] = plan.annual_vs_monthly_savings
                if pricing["monthly_price"]:
                    monthly_annualized = pricing["monthly_price"] * 12
                    if monthly_annualized > 0:
                        savings_percent = (plan.annual_vs_monthly_savings / monthly_annualized) * 100
                        pricing["annual_savings_percent"] = round(float(savings_percent), 1)

            plan_key: str = plan.key or ""
            plans_pricing[plan_key] = pricing

        return plans_pricing

    def _refresh_pricing_from_stripe(self, db_plans: list[BillingPlan]) -> dict[str, dict[str, Any]]:
        """
        Refresh pricing from Stripe API and update database.

        Fetches Stripe data outside transaction to avoid holding locks during API calls.
        Uses select_for_update only for the final database update to prevent race conditions.
        """
        plan_keys = [p.key for p in db_plans]

        # Fetch all products and prices from Stripe OUTSIDE transaction
        # This prevents holding database locks during potentially slow API calls
        # No try/except around this call: the only thing one could add is a log
        # line, and the failure is already written twice — by the client that
        # classified the error, and by the caller that decides what to do about
        # it. A third copy is a third Sentry issue for one failure.
        stripe_products = self._fetch_products_reporting_staleness(db_plans)

        # Process Stripe data into pricing dicts
        plans_pricing: dict[str, dict[str, Any]] = {}
        pricing_updates: dict[str, dict[str, Any]] = {}

        for db_plan in db_plans:
            # Find matching Stripe product
            stripe_data = next(
                (item for item in stripe_products if item["product"].id == db_plan.stripe_product_id), None
            )

            pricing = self._process_stripe_data(db_plan, stripe_data)
            db_plan_key: str = db_plan.key or ""
            plans_pricing[db_plan_key] = pricing

            # Store updates for this plan
            pricing_updates[db_plan_key] = {
                "monthly_price": pricing["monthly_price"],
                "annual_price": pricing["annual_price"],
                "stripe_price_monthly_id": pricing["monthly_id"],
                "stripe_price_annual_id": pricing["annual_id"],
                "discount_percent_monthly": int(pricing["discount_percent_monthly"]),
                "discount_percent_annual": int(pricing["discount_percent_annual"]),
            }

        # Now update database in a short transaction with locks
        with transaction.atomic():
            locked_plans = BillingPlan.objects.select_for_update().filter(key__in=plan_keys)
            read_ids = {p.key: self._stripe_ids(p) for p in db_plans}

            for db_plan in locked_plans:
                if db_plan.key not in pricing_updates:
                    logger.warning(f"No pricing data found for plan {db_plan.key}")
                    continue

                if self._stripe_ids(db_plan) != read_ids[db_plan.key]:
                    logger.info("Plan %s was repriced during the refresh; leaving it to the next one", db_plan.key)
                    continue

                updates = pricing_updates[db_plan.key]

                # Update DB with synced data - use _skip_team_update to prevent signal cascade
                db_plan._skip_team_update = True
                db_plan.monthly_price = updates["monthly_price"]
                db_plan.annual_price = updates["annual_price"]
                db_plan.stripe_price_monthly_id = updates["stripe_price_monthly_id"]
                db_plan.stripe_price_annual_id = updates["stripe_price_annual_id"]
                db_plan.discount_percent_monthly = updates["discount_percent_monthly"]
                db_plan.discount_percent_annual = updates["discount_percent_annual"]
                db_plan.last_synced_at = timezone.now()

                try:
                    db_plan.save(
                        update_fields=[
                            "monthly_price",
                            "annual_price",
                            "stripe_price_monthly_id",
                            "stripe_price_annual_id",
                            "discount_percent_monthly",
                            "discount_percent_annual",
                            "last_synced_at",
                        ]
                    )
                except Exception as e:
                    logger.error(f"Failed to save synced plan data: {e}")
                    # Continue with other plans even if one fails

        return plans_pricing

    @staticmethod
    def _stripe_ids(plan: BillingPlan) -> tuple[str | None, str | None, str | None]:
        return plan.stripe_product_id, plan.stripe_price_monthly_id, plan.stripe_price_annual_id

    @staticmethod
    def _find_price(plan_key: str | None, prices: list[Any], interval: str, stored_id: str | None) -> Any | None:
        """The plan's price among the product's active ones, or None to keep what is stored.

        The stored price stays the plan's price whatever else the product offers: a
        second price can be one customer's deal. Another takes over only when there is
        nothing to keep. For a plan without a price that is the oldest, as in the price
        sync. For one whose price was archived it is the only one left, as when a price
        is raised in Stripe. With several left, choosing is up to a person.
        """
        offered = [p for p in prices if p.recurring and p.recurring.interval == interval and p.unit_amount is not None]
        stored = next((p for p in offered if p.id == stored_id), None)
        if stored:
            return stored
        # A quarterly price has the interval "month" as well, with a count of three.
        offered = [p for p in offered if p.recurring.interval_count == 1]
        if not stored_id:
            return min(offered, key=lambda p: p.created, default=None)
        found = offered[0] if len(offered) == 1 else None
        logger.warning(
            "The %sly price stored for plan %s is not among the active ones of its product; %s",
            interval,
            plan_key,
            "taking the one that is" if found else "keeping it",
        )
        return found

    def _process_stripe_data(self, db_plan: BillingPlan, stripe_data: dict[str, Any] | None) -> dict[str, Any]:
        """Process Stripe product/price data into pricing dict, keeping what is stored where Stripe has no answer."""
        if not stripe_data:
            if db_plan.stripe_product_id:
                logger.warning("Stripe lists no active product for plan %s; keeping its stored prices", db_plan.key)
            return self._build_pricing_from_db([db_plan])[db_plan.key or ""]

        pricing: dict[str, Any] = {
            "monthly_price": db_plan.monthly_price,
            "annual_price": db_plan.annual_price,
            "monthly_id": db_plan.stripe_price_monthly_id,
            "annual_id": db_plan.stripe_price_annual_id,
            "discount_percent_monthly": 0,
            "discount_percent_annual": 0,
            "savings": None,
            "monthly_price_discounted": None,
            "annual_price_discounted": None,
        }

        prices = stripe_data["prices"]
        product_metadata = stripe_data["product"].metadata

        # Find monthly price
        monthly = self._find_price(db_plan.key, prices, "month", db_plan.stripe_price_monthly_id)
        if monthly:
            pricing["monthly_price"] = Decimal(monthly.unit_amount) / Decimal("100")
            pricing["monthly_id"] = monthly.id
        if pricing["monthly_price"] is not None:
            pricing["monthly_price_base_annualized"] = pricing["monthly_price"] * Decimal("12")

        # Find annual price
        annual = self._find_price(db_plan.key, prices, "year", db_plan.stripe_price_annual_id)
        if annual:
            pricing["annual_price"] = Decimal(annual.unit_amount) / Decimal("100")
            pricing["annual_id"] = annual.id

        # Check for explicit discount metadata - use Decimal for consistency
        if "monthly_discount_percent" in product_metadata:
            try:
                pricing["discount_percent_monthly"] = float(Decimal(str(product_metadata["monthly_discount_percent"])))
            except (ValueError, TypeError, Exception):
                logger.warning(f"Invalid monthly_discount_percent for plan {db_plan.key}")
                pricing["discount_percent_monthly"] = 0

        if "annual_discount_percent" in product_metadata:
            try:
                pricing["discount_percent_annual"] = float(Decimal(str(product_metadata["annual_discount_percent"])))
            except (ValueError, TypeError, Exception):
                logger.warning(f"Invalid annual_discount_percent for plan {db_plan.key}")
                pricing["discount_percent_annual"] = 0

        # Check for promotional message
        if "promo_message" in product_metadata:
            pricing["promo_message"] = product_metadata["promo_message"]

        # Check for coupon IDs
        if "monthly_coupon_id" in product_metadata:
            pricing["monthly_coupon_id"] = str(product_metadata["monthly_coupon_id"])
        if "annual_coupon_id" in product_metadata:
            pricing["annual_coupon_id"] = str(product_metadata["annual_coupon_id"])

        # Calculate discounted prices - use Decimal throughout for precision
        pricing["monthly_price_discounted"] = pricing["monthly_price"]
        if pricing["discount_percent_monthly"] > 0 and pricing["monthly_price"] is not None:
            discount_factor = Decimal("1") - (Decimal(str(pricing["discount_percent_monthly"])) / Decimal("100"))
            pricing["monthly_price_discounted"] = pricing["monthly_price"] * discount_factor

        pricing["annual_price_discounted"] = pricing["annual_price"]
        if pricing["discount_percent_annual"] > 0 and pricing["annual_price"] is not None:
            discount_factor = Decimal("1") - (Decimal(str(pricing["discount_percent_annual"])) / Decimal("100"))
            pricing["annual_price_discounted"] = pricing["annual_price"] * discount_factor

        # Calculate annual savings (monthly*12 vs annual) - use Decimal
        if pricing["monthly_price"] is not None and pricing["annual_price"] is not None:
            monthly_annualized_base = pricing["monthly_price"] * Decimal("12")
            savings_base = monthly_annualized_base - pricing["annual_price"]

            if savings_base > 0:
                pricing["savings"] = savings_base
                if monthly_annualized_base > 0:
                    savings_percent = (savings_base / monthly_annualized_base) * Decimal("100")
                    pricing["annual_savings_percent"] = round(float(savings_percent), 1)

        # Calculate total annual savings (base monthly × 12 - discounted annual price)
        if (
            pricing.get("monthly_price_base_annualized") is not None
            and pricing.get("annual_price_discounted") is not None
        ):
            total_savings = pricing["monthly_price_base_annualized"] - pricing["annual_price_discounted"]
            if total_savings > 0:
                pricing["total_annual_savings"] = total_savings

        if pricing["monthly_price_discounted"] is not None:
            pricing["monthly_price_annualized"] = pricing["monthly_price_discounted"] * Decimal("12")

        return pricing

    def create_checkout_session(
        self,
        team: Any,
        user_email: str,
        plan: BillingPlan,
        billing_period: str,
        success_url: str,
        cancel_url: str,
        coupon_id: str | None = None,
        trial_period_days: int | None = None,
    ) -> Any:
        """
        Create a Stripe checkout session for a team.
        Handles customer creation if needed.

        Note: This method ensures the valid_billing_relationship constraint is satisfied.
        The constraint requires both stripe_customer_id and stripe_subscription_id to be set together,
        or both to be null. Since we don't have a subscription_id yet, we cannot save the customer_id
        to the database. The customer_id will be saved atomically with the subscription_id when
        checkout completes (in billing_processing.handle_checkout_completed).
        """

        billing_limits = team.billing_plan_limits or {}
        customer_id = billing_limits.get("stripe_customer_id")

        if not customer_id:
            try:
                # Create customer in Stripe first
                customer = self.stripe_client.create_customer(
                    email=user_email, name=team.name, metadata={"team_key": team.key}
                )
                customer_id = customer.id

                # We cannot save customer_id to DB here because valid_billing_relationship constraint
                # requires both customer_id and subscription_id to be set together.
                # This is safe because:
                # 1. If checkout succeeds, handle_checkout_completed will save both IDs atomically
                # 2. If checkout fails/cancels, Stripe customer exists but is unused (orphaned customer)
                # 3. We can clean up orphaned customers periodically with a maintenance script
                # 4. The constraint ensures we never have a customer_id without subscription_id in DB

                logger.debug("Created Stripe customer. Will save to DB when checkout completes.")
            except Exception as e:
                logger.error(f"Failed to create Stripe customer for team: {e}")
                raise StripeError(f"Failed to create customer: {e!s}")

        # Determine price ID
        price_id = plan.stripe_price_monthly_id if billing_period == "monthly" else plan.stripe_price_annual_id
        if not price_id:
            logger.error(f"Missing price ID for plan {plan.key}")
            raise StripeError("Configuration error: Missing price ID for selected plan")

        # Prepare session data
        session_data: dict[str, Any] = {
            "customer": customer_id,
            "line_items": [
                {
                    "price": price_id,
                    "quantity": 1,
                }
            ],
            "mode": "subscription",
            "success_url": success_url,
            "cancel_url": cancel_url,
            "metadata": {"team_key": team.key, "plan_key": plan.key},
            "allow_promotion_codes": True,
        }

        # Handle coupons - if implicit coupon provided, override allow_promotion_codes
        if coupon_id:
            if trial_period_days and trial_period_days > 0:
                raise StripeError("Cannot combine coupon with trial period — Stripe rejects this combination")
            session_data["discounts"] = [{"coupon": coupon_id}]
            # Cannot use allow_promotion_codes with discounts
            del session_data["allow_promotion_codes"]

        # Add trial period if specified (used during onboarding)
        max_trial_days = 90
        if trial_period_days and trial_period_days > 0:
            if trial_period_days > max_trial_days:
                raise StripeError(f"Trial period {trial_period_days} days exceeds maximum allowed {max_trial_days}")
            session_data["subscription_data"] = {
                "trial_period_days": trial_period_days,
                # Collecting a card at checkout does not keep one there: it can be
                # detached or expire in the portal before the trial ends. Say what
                # happens then, rather than taking Stripe's default of raising an
                # invoice nobody can pay.
                "trial_settings": {"end_behavior": {"missing_payment_method": "cancel"}},
            }
            # Ensure card details are always collected during trial checkout
            session_data["payment_method_collection"] = "always"

        return self.stripe_client.create_checkout_session_raw(session_data)
