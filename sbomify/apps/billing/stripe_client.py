"""
Stripe client wrapper for handling Stripe operations.
"""

from __future__ import annotations

import threading
from collections.abc import Callable
from functools import wraps
from typing import Any, TypeVar

import stripe
from django.conf import settings

from sbomify.logging import getLogger

from .utils import STRIPE_API_LIMIT

logger = getLogger(__name__)

# Statuses in which a workspace's stored subscription is still the one it pays
# through. While it is, an event for a different subscription of the same
# customer describes one the workspace has replaced.
LIVE_SUBSCRIPTION_STATUSES = frozenset({"active", "trialing", "past_due", "incomplete"})

# Statuses Stripe never moves a subscription out of.
TERMINAL_SUBSCRIPTION_STATUSES = frozenset({"canceled", "incomplete_expired"})

# Statuses of a subscription that is owed for: past_due while Stripe still tries to
# collect, unpaid once it stopped trying and the account keeps the subscription.
PAYMENT_FAILED_STATUSES = frozenset({"past_due", "unpaid"})

F = TypeVar("F", bound=Callable[..., Any])


class StripeError(Exception):
    """Base class for Stripe-related errors.

    Treated as a *terminal* business error by the webhook view: the event is
    acknowledged (HTTP 200) and Stripe stops retrying. Use this only when a
    retry cannot possibly change the outcome (e.g. an unknown event type or a
    genuinely nonexistent team).
    """

    pass


class StripeResourceMissingError(StripeError):
    """The object we asked Stripe about does not exist there.

    Stripe answers ``resource_missing`` when an id we hold refers to nothing —
    a subscription deleted out of band, or a record left behind by a different
    Stripe account. Distinct from its ``InvalidRequestError`` siblings because
    it is the one that says something about *our* stored state rather than
    about the request: retrying cannot fix it, and no amount of waiting will
    make the id resolve.

    Callers that hold the id are expected to reconcile rather than retry.
    """

    pass


class BillingRetryableError(StripeError):
    """A transient/recoverable failure that Stripe should retry.

    Subclasses :class:`StripeError` so existing ``except StripeError`` handlers
    (and the ``handle_stripe_errors`` decorator's ``except StripeError: raise``)
    keep working unchanged, while the webhook view can catch this *first* and
    return a 5xx so Stripe re-delivers the event. Raise for conditions that may
    succeed on a later attempt: transient DB/Stripe outages, a checkout race
    where the team↔subscription mapping is not yet written, or a billing plan
    that is momentarily unresolvable.
    """

    pass


class BillingEventTooEarlyError(BillingRetryableError):
    """The event arrived before the one it depends on, so Stripe should redeliver it.

    Retryable like its parent, but an expected ordering rather than a fault, so the
    webhook view reports it as a warning without a traceback.
    """

    pass


class WorkspaceGoneError(StripeError):
    """The workspace this event belongs to no longer exists.

    Terminal like its parent, and acknowledged the same way, but separated so
    the webhook view can report it for what it is. Every lookup strategy missed,
    which means no workspace holds the subscription, the customer, or the key the
    customer's own metadata names. Deleting a workspace cancels its subscription,
    and Stripe reports that cancellation back here after the row has gone, so an
    event with nowhere to land is an expected end state rather than a fault.
    """

    pass


def handle_stripe_errors(func: F) -> F:
    """Decorator to handle Stripe errors consistently.

    Catches all Stripe-specific errors and re-raises as StripeError.
    Also catches unexpected exceptions to prevent unhandled crashes in
    billing code paths.
    """

    @wraps(func)
    def wrapper(*args: Any, **kwargs: Any) -> Any:
        try:
            return func(*args, **kwargs)
        except StripeError:
            raise
        # Terminal failures: the same request cannot succeed on retry.
        except stripe.error.CardError as e:
            logger.error("Card error: code=%s, param=%s", e.code, e.param)
            raise StripeError(f"Card error: {e.user_message}") from e
        except stripe.error.InvalidRequestError as e:
            # ``code`` is what the branch below keys on, so it belongs in the
            # line too — otherwise the log says a request was invalid without
            # saying which way, and the classification that follows looks
            # arbitrary to whoever is reading back.
            code = getattr(e, "code", None)
            # The message is withheld for resource_missing because Stripe puts
            # the object id in it verbatim — "No such subscription: 'sub_…'".
            # CodeQL flagged the sweep's own log line for exactly that, and
            # dropping it there while this one still wrote it on the first
            # occurrence would have moved the identifier rather than removed
            # it. ``code`` and ``param`` say which request failed and how,
            # which is what the line is for.
            if code == "resource_missing":
                logger.error("Invalid Stripe request: code=%s, param=%s", code, e.param)
            else:
                logger.error("Invalid Stripe request: code=%s, param=%s, message=%s", code, e.param, str(e))
            # Separated from its siblings so a caller can tell "the id I stored
            # refers to nothing" apart from "this request was malformed". Both
            # are terminal, but only the first is a statement about our own
            # data, and only the first is worth reconciling instead of
            # reporting.
            if code == "resource_missing":
                raise StripeResourceMissingError("Referenced object does not exist at the payment provider.") from e
            raise StripeError("Invalid request to payment provider.") from e
        except stripe.error.AuthenticationError as e:
            logger.error("Stripe authentication error")
            raise StripeError("Authentication with payment provider failed.") from e
        # Transient failures: a retry may succeed once Stripe recovers.
        except stripe.error.RateLimitError as e:
            logger.error("Rate limit error: %s", e.code)
            raise BillingRetryableError("Too many requests made to Stripe API") from e
        except stripe.error.APIConnectionError as e:
            logger.error("Stripe API connection error")
            raise BillingRetryableError("Could not connect to payment provider.") from e
        except stripe.error.StripeError as e:
            # Unclassified Stripe error (e.g. an API 5xx) — default to retryable.
            logger.error("Stripe error: code=%s, message=%s", e.code, str(e), exc_info=True)
            raise BillingRetryableError("A payment processing error occurred.") from e
        except Exception as e:
            logger.error("Unexpected error in Stripe operation: %s", type(e).__name__, exc_info=True)
            raise BillingRetryableError("An unexpected error occurred.") from e

    return wrapper  # type: ignore[return-value]


class StripeClient:
    """Wrapper for Stripe operations with proper error handling.

    All API calls pass api_key explicitly to avoid mutating global stripe
    module state, making this safe for concurrent request handling.
    """

    def __init__(self, api_key: str | None = None) -> None:
        """Initialize Stripe client with API key."""
        self._api_key = api_key or settings.STRIPE_SECRET_KEY

    @handle_stripe_errors
    def get_customer(self, customer_id: str) -> Any:
        """Retrieve a customer from Stripe."""
        return stripe.Customer.retrieve(customer_id, api_key=self._api_key)

    @handle_stripe_errors
    def delete_customer(self, customer_id: str) -> Any:
        """Delete a customer from Stripe.

        Callers should cancel active subscriptions before calling this method.
        Stripe auto-cancels subscriptions on customer deletion, but explicit
        cancellation (via cancel_subscription) gives more control over proration.
        """
        return stripe.Customer.delete(customer_id, api_key=self._api_key)

    @handle_stripe_errors
    def create_customer(
        self,
        email: str,
        name: str,
        metadata: dict[str, str] | None = None,
        id: str | None = None,
    ) -> Any:
        """Create a new customer in Stripe."""
        kwargs: dict[str, Any] = {
            "email": email,
            "name": name,
            "metadata": metadata or {},
            "api_key": self._api_key,
        }
        if id is not None:
            kwargs["id"] = id
        return stripe.Customer.create(**kwargs)

    @handle_stripe_errors
    def update_customer(self, customer_id: str, **kwargs: Any) -> Any:
        """Update a customer in Stripe."""
        return stripe.Customer.modify(customer_id, api_key=self._api_key, **kwargs)

    @handle_stripe_errors
    def create_subscription(
        self,
        customer_id: str,
        price_id: str,
        trial_days: int | None = None,
        metadata: dict[str, str] | None = None,
    ) -> Any:
        """Create a new subscription."""
        customer = self.get_customer(customer_id)

        if not customer.metadata or "team_key" not in customer.metadata:
            raise ValueError("Customer must have team_key in metadata")

        if not metadata:
            metadata = customer.metadata.copy()
        else:
            metadata = {**customer.metadata, **metadata}

        if "team_key" not in metadata:
            metadata["team_key"] = customer.metadata["team_key"]

        subscription_data: dict[str, Any] = {
            "customer": customer_id,
            "items": [{"price": price_id}],
            "metadata": metadata,
            "api_key": self._api_key,
        }

        if trial_days:
            subscription_data["trial_period_days"] = trial_days
            # A trial started this way carries no card, so say what happens when
            # it ends without one. Stripe otherwise raises an invoice nobody can
            # pay, which reaches the customer as a failed-payment notice for a
            # trial they simply let lapse, and leaves the workspace past_due.
            # Cancelling ends it cleanly, on the path the deleted-subscription
            # handler already downgrades from.
            subscription_data["trial_settings"] = {"end_behavior": {"missing_payment_method": "cancel"}}

        subscription = stripe.Subscription.create(**subscription_data)

        if not subscription.metadata or "team_key" not in subscription.metadata:
            subscription = stripe.Subscription.modify(subscription.id, metadata=metadata, api_key=self._api_key)

        return subscription

    @handle_stripe_errors
    def cancel_subscription(self, subscription_id: str, prorate: bool = True) -> Any:
        """Cancel a subscription."""
        return stripe.Subscription.delete(
            subscription_id,  # type: ignore[arg-type]
            prorate=prorate,
            api_key=self._api_key,
        )

    @handle_stripe_errors
    def get_subscription(self, subscription_id: str) -> Any:
        """Retrieve a subscription."""
        return stripe.Subscription.retrieve(
            subscription_id,
            expand=["latest_invoice.payment_intent", "items.data.price"],
            api_key=self._api_key,
        )

    @handle_stripe_errors
    def create_checkout_session(
        self,
        customer_id: str,
        price_id: str,
        success_url: str,
        cancel_url: str,
        metadata: dict[str, str] | None = None,
    ) -> Any:
        """Create a checkout session. Stripe handles promo codes via allow_promotion_codes."""
        session_data: dict[str, Any] = {
            "customer": customer_id,
            "line_items": [{"price": price_id, "quantity": 1}],
            "mode": "subscription",
            "success_url": success_url,
            "cancel_url": cancel_url,
            "metadata": metadata or {},
            "allow_promotion_codes": True,
            "api_key": self._api_key,
        }

        return stripe.checkout.Session.create(**session_data)

    @handle_stripe_errors
    def get_checkout_session(self, session_id: str) -> Any:
        """Retrieve a checkout session."""
        return stripe.checkout.Session.retrieve(session_id, api_key=self._api_key)

    @handle_stripe_errors
    def create_billing_portal_session(
        self,
        customer_id: str,
        return_url: str,
        flow_data: dict[str, Any] | None = None,
    ) -> Any:
        """Create a billing portal session for customer to manage subscription."""
        params: dict[str, Any] = {
            "customer": customer_id,
            "return_url": return_url,
            "api_key": self._api_key,
        }
        if flow_data:
            params["flow_data"] = flow_data

        return stripe.billing_portal.Session.create(**params)

    @handle_stripe_errors
    def get_price(self, price_id: str) -> Any:
        """Retrieve a price object from Stripe."""
        return stripe.Price.retrieve(price_id, api_key=self._api_key)

    @handle_stripe_errors
    def get_invoice(self, invoice_id: str) -> Any:
        """Retrieve an invoice from Stripe."""
        return stripe.Invoice.retrieve(invoice_id, api_key=self._api_key)

    @handle_stripe_errors
    def construct_webhook_event(
        self,
        payload: bytes | str,
        sig_header: str,
        webhook_secret: str | None = None,
    ) -> Any:
        """Construct a webhook event from payload and signature."""
        secret = webhook_secret or settings.STRIPE_WEBHOOK_SECRET
        return stripe.Webhook.construct_event(payload, sig_header, secret)  # type: ignore[no-untyped-call]

    @handle_stripe_errors
    def get_product_with_prices(self, product_id: str) -> tuple[Any, Any]:
        """Retrieve a product with all its prices."""
        product = stripe.Product.retrieve(product_id, api_key=self._api_key)
        prices = stripe.Price.list(product=product_id, active=True, limit=STRIPE_API_LIMIT, api_key=self._api_key)
        return product, prices.data

    @handle_stripe_errors
    def get_all_products_with_prices(self) -> list[dict[str, Any]]:
        """Retrieve all active products with their prices."""
        products = stripe.Product.list(active=True, limit=STRIPE_API_LIMIT, api_key=self._api_key)
        result: list[dict[str, Any]] = []

        for product in products.data:
            prices = stripe.Price.list(product=product.id, active=True, limit=STRIPE_API_LIMIT, api_key=self._api_key)
            result.append({"product": product, "prices": prices.data})

        return result

    @handle_stripe_errors
    def list_subscriptions(self, customer_id: str, limit: int = 1) -> Any:
        """List subscriptions for a customer."""
        return stripe.Subscription.list(customer=customer_id, limit=limit, api_key=self._api_key)

    @handle_stripe_errors
    def list_invoices(self, **kwargs: Any) -> Any:
        """List invoices with optional filters."""
        return stripe.Invoice.list(api_key=self._api_key, **kwargs)

    @handle_stripe_errors
    def get_product(self, product_id: str) -> Any:
        """Retrieve a product from Stripe."""
        return stripe.Product.retrieve(product_id, api_key=self._api_key)

    @handle_stripe_errors
    def list_products(self, **kwargs: Any) -> Any:
        """List products with optional filters."""
        return stripe.Product.list(api_key=self._api_key, **kwargs)

    @handle_stripe_errors
    def list_prices(self, **kwargs: Any) -> Any:
        """List prices with optional filters."""
        return stripe.Price.list(api_key=self._api_key, **kwargs)

    @handle_stripe_errors
    def modify_subscription(self, subscription_id: str, **kwargs: Any) -> Any:
        """Modify a subscription (e.g. cancel_at_period_end)."""
        return stripe.Subscription.modify(subscription_id, api_key=self._api_key, **kwargs)

    @handle_stripe_errors
    def create_checkout_session_raw(self, session_data: dict[str, Any]) -> Any:
        """Create a checkout session from a pre-built session data dict."""
        return stripe.checkout.Session.create(**session_data, api_key=self._api_key)


_lock = threading.Lock()
_default_client: StripeClient | None = None


def get_stripe_client() -> StripeClient:
    """Return a shared StripeClient singleton (thread-safe, single API key)."""
    global _default_client
    if _default_client is None:
        with _lock:
            if _default_client is None:
                _default_client = StripeClient()
    return _default_client


def _reset_default_client() -> None:
    """Reset the singleton for test isolation."""
    global _default_client
    with _lock:
        _default_client = None
