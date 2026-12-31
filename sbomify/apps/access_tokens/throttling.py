"""Per-token API rate limiting (#1060)."""

from __future__ import annotations

import functools
import logging
import time
from collections.abc import Callable
from math import ceil
from typing import Any

from django.conf import settings
from django.core.cache import caches
from django.core.cache.backends.base import BaseCache
from django.http import HttpRequest, HttpResponse, HttpResponseBase
from django_redis.exceptions import ConnectionInterrupted
from ninja.throttling import SimpleRateThrottle
from redis.exceptions import ConnectionError as RedisConnectionError
from redis.exceptions import TimeoutError as RedisTimeoutError

from sbomify.backend_outage import report_backend_outage

#: What a throttle treats as "the backend is unreachable": django-redis wraps
#: the redis error in ConnectionInterrupted, but IGNORE_EXCEPTIONS is off on
#: the throttle alias so the raw errors can surface too.
_THROTTLE_BACKEND_ERRORS = (ConnectionInterrupted, RedisConnectionError, RedisTimeoutError)

#: The Retry-After a refused caller sees while Redis recovers. Short, because
#: a blip usually is: the same figure the redis clients use as their retry
#: backoff ceiling.
_BACKEND_OUTAGE_RETRY_SECONDS = 5

logger = logging.getLogger(__name__)


class AccessTokenRateThrottle(SimpleRateThrottle):
    """Sliding-window rate limit keyed on the AccessToken pk.

    Two tokens from the same user have independent budgets (the window keys on the
    token row, not the user or the raw token string). Session/anonymous web requests
    carry no resolved token record and are not throttled by this rule.
    """

    # Distinguishes one throttle's sliding window from another's; subclasses override
    # it so they never share (and corrupt) the base throttle's counter.
    cache_key_prefix = "throttle_access_token"

    # Until when a backend outage has already been logged. Class-level so it
    # survives the per-request instances the MCP server builds; a subclass
    # assigning it gets its own, which is what we want — two throttles failing
    # for the same reason are still two things worth hearing about once each.
    _backend_refusal_until: float = 0.0

    def __init__(self, rate: str | None = None) -> None:
        super().__init__(rate or settings.API_TOKEN_RATE_LIMIT)

    @property
    def cache(self) -> BaseCache:  # type: ignore[override]
        """The Redis alias that still raises when Redis is unreachable.

        The default alias swallows connection failures so a page renders without
        its cache instead of 500ing. A throttle cannot borrow that: it decides
        from the window it reads back, and a swallowed failure reads as an empty
        window, so every caller is handed a full budget for as long as Redis is
        unwell. Raising here refuses the request instead, and the subclasses
        below inherit it — including the per-IP limit on the anonymous surfaces,
        which is the one an attacker would want gone.

        Resolved per access rather than bound at import so a test that overrides
        ``CACHES`` is honoured.
        """
        return caches["throttle"]

    def wait(self) -> float | None:
        # The flag is shared, so it is read best effort: a racing request at
        # worst reports the outage Retry-After instead of its own window, and
        # Retry-After is advisory.
        if time.monotonic() < type(self)._backend_refusal_until:
            return float(_BACKEND_OUTAGE_RETRY_SECONDS)
        return super().wait()

    def get_cache_key(self, request: HttpRequest) -> str | None:
        record = getattr(request, "access_token_record", None)
        if record is None:
            return None
        return f"{self.cache_key_prefix}_{record.pk}"

    def allow_request(self, request: HttpRequest) -> bool:
        try:
            allowed = super().allow_request(request)
            # Backend reachable again: from here on, any refusal is a genuine
            # rate limit, so wait() must report the real window, not the
            # outage hint left over from before recovery. Cleared on the class
            # for the same reason it is set there — one recovered request means
            # the backend is back for every instance, not just this one.
            type(self)._backend_refusal_until = 0.0
        except _THROTTLE_BACKEND_ERRORS as exc:
            # The throttle alias raises on a Redis failure by design: a
            # swallowed failure reads as an empty window and hands every
            # caller a fresh budget exactly when Redis being unwell suggests
            # someone is hammering it. But the refusal must be a refusal, not
            # a traceback. Unwrapped, this surfaced as a 500 on every
            # throttled endpoint for the length of a Redis blip, with the
            # trust-center release download the loudest.
            #
            # Returning False is the only safe refusal: ninja runs throttles
            # in _run_checks, OUTSIDE Operation.run's try, so anything raised
            # here bypasses every exception handler and lands as a raw 500.
            # ninja then calls wait() and routes a Throttled through the 429
            # handler itself, Retry-After included. Fail closed, politely.
            #
            # The refusal must still be heard: the old 500 was the alert, so
            # going quiet would hide the outage. One log per refusal window
            # keeps the signal without a log storm.
            #
            # The window lives on the class, not the instance: ninja reuses one
            # throttle per route, but the MCP server builds a fresh one per
            # request (its instances are not thread-safe to share), and an
            # instance attribute would start every one of those at zero and put
            # the storm back.
            #
            # An unreachable Redis is reported through the shared outage line,
            # like every other caller, so it reaches Sentry only if it lasts.
            # Anything else django-redis wrapped (an OOM, a read-only replica)
            # is a fault in its own right and keeps its own report.
            cls = type(self)
            if (
                time.monotonic() >= cls._backend_refusal_until
                and report_backend_outage(exc, "API rate limiter") is None
            ):
                logger.exception(
                    "Throttle backend unreachable; refusing throttled requests with Retry-After %ss until it recovers",
                    _BACKEND_OUTAGE_RETRY_SECONDS,
                )
            cls._backend_refusal_until = time.monotonic() + _BACKEND_OUTAGE_RETRY_SECONDS
            return False
        # Ninja reuses one throttle instance across requests, so its per-request scratch
        # (self.key/history/now) is unsafe to read here. Compute the budget from local
        # state and this request's own token instead: get_cache_key() is a pure function
        # of the request, so a fresh cache read for that key can't be corrupted by a
        # concurrent request on the shared instance.
        key = self.get_cache_key(request)
        if key is None:
            return allowed  # session/anonymous -> no token budget to report
        now = time.time()
        duration = self.duration or 0
        limit = self.num_requests or 0
        try:
            window = self.cache.get(key, [])
        except _THROTTLE_BACKEND_ERRORS:
            # The decision above already succeeded; this read only feeds the
            # X-RateLimit headers. Losing the headers for one response beats
            # failing a request the throttle just allowed.
            return allowed
        history = [ts for ts in window if ts > now - duration]
        remaining = max(0, limit - len(history))
        # ceil so the reset is never reported earlier than a slot actually frees.
        reset = ceil((history[-1] if history else now) + duration)
        budget = (limit, remaining, reset)
        # When several throttles apply (global + heavy), report the one the client hits
        # first: fewest remaining, then soonest reset.
        current = getattr(request, "_access_token_ratelimit", None)
        if current is None or (remaining, reset) < (current[1], current[2]):
            setattr(request, "_access_token_ratelimit", budget)
        return allowed


class AccessTokenHeavyRateThrottle(AccessTokenRateThrottle):
    """Stricter per-token limit for expensive operations (artifact uploads).

    Attached per-operation ALONGSIDE the global AccessTokenRateThrottle (ninja's
    per-operation throttle replaces, not stacks, the global one, so both must be
    passed as a list). The distinct ``cache_key_prefix`` keeps its sliding window
    separate from the global throttle's; a shared key would make both throttles
    read/write the same window and double-count each other.
    """

    cache_key_prefix = "throttle_access_token_heavy"

    def __init__(self, rate: str | None = None) -> None:
        super().__init__(rate or settings.API_TOKEN_HEAVY_RATE_LIMIT)


class AnonymousIPRateThrottle(AccessTokenRateThrottle):
    """Per-IP limit for the surfaces no token throttle can reach.

    ``AccessTokenRateThrottle`` keys on the resolved token row, so session and
    anonymous callers get no budget at all. That leaves the public surfaces
    (Trust Center pages, the ``auth=None`` ninja routes, the document
    access-request POST, the OIDC exchange) with no limit of any kind.

    Keying on :func:`get_client_ip` rather than ``REMOTE_ADDR`` matters: the app
    sits behind Caddy, so the peer address is the proxy for every caller and a
    single shared budget would be trivially exhausted. That helper only honours
    ``X-Real-IP`` from a trusted proxy, so the key cannot be spoofed to escape
    the limit either.

    That makes this limit only as good as the value Caddy puts in ``X-Real-IP``,
    which is a dependency worth naming because it has already failed once. The
    Caddyfile sent ``header_up X-Real-IP {remote_host}`` — the *peer* address —
    so behind Cloudflare every visitor on the internet arrived wearing one of a
    handful of edge addresses and shared one budget: exactly the "trivially
    exhausted" pool this docstring warns about. It now sends ``{client_ip}``,
    which Caddy resolves from ``Cf-Connecting-Ip`` for trusted peers. If per-IP
    limits ever look like they are firing on innocent traffic, check that
    placeholder before tuning the rates.

    A request that already carries a token is left to the token throttle, so an
    authenticated integration is not charged twice for one call.
    """

    cache_key_prefix = "throttle_anon_ip"

    def __init__(self, rate: str | None = None) -> None:
        super().__init__(rate or settings.API_ANONYMOUS_RATE_LIMIT)

    def get_cache_key(self, request: HttpRequest) -> str | None:
        if getattr(request, "access_token_record", None) is not None:
            return None
        from sbomify.apps.core.utils import get_client_ip

        # No usable address (REMOTE_ADDR absent under a misconfigured proxy or
        # ASGI server) must not mean "unlimited". Returning None here would skip
        # the throttle entirely, so a control meant to bound abuse would switch
        # itself off exactly when the environment is wrong. Everything
        # unidentifiable shares one bucket instead: worst case a few callers
        # contend, which is a far better failure than none being limited.
        client_ip = get_client_ip(request) or "unknown"
        return f"{self.cache_key_prefix}_{client_ip}"


class OnDemandTLSRateThrottle(AnonymousIPRateThrottle):
    """Budget for Caddy's on-demand TLS ask, separate from the public surfaces.

    The ask is issued once per TLS handshake against an unprovisioned hostname,
    so its natural rate is set by whoever is connecting rather than by anything
    sbomify does. Sharing ``AnonymousIPRateThrottle``'s bucket meant a client
    probing hostnames could spend the whole anonymous budget and take the Trust
    Center pages and the OIDC exchange down with it — and, in the other
    direction, ordinary anonymous traffic could throttle certificate issuance.
    Caddy reads any non-200 as "do not issue", so a throttled ask is a refused
    certificate.

    The distinct ``cache_key_prefix`` is what separates the two windows; without
    it this would read and write the same counter it was split off from.

    Still a per-IP limit rather than none: the route is blocked externally at
    the proxy, but a control that depends on one layer being configured
    correctly is not a control. Set well above the handshake rate a real
    workspace produces, since the decision cache in front of it already absorbs
    the repeats.
    """

    cache_key_prefix = "throttle_ondemand_tls"

    def __init__(self, rate: str | None = None) -> None:
        super().__init__(rate or settings.ON_DEMAND_TLS_RATE_LIMIT)


class RateLimitHeadersMiddleware:
    """Surface the per-token throttle budget as X-RateLimit-* response headers (#1076).

    ``AccessTokenRateThrottle.allow_request`` stashes ``(limit, remaining, reset)`` on the
    request for PAT-authenticated API calls; this middleware copies it onto the response so
    clients can pace themselves instead of only learning the limit from a 429.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        response = self.get_response(request)
        budget = getattr(request, "_access_token_ratelimit", None)
        if budget is not None:
            limit, remaining, reset = budget
            response["X-RateLimit-Limit"] = str(limit)
            response["X-RateLimit-Remaining"] = str(remaining)
            response["X-RateLimit-Reset"] = str(reset)
        return response


def limit_by_address(view: Callable[..., HttpResponseBase]) -> Callable[..., HttpResponseBase]:
    """Hold a Django view to ``AnonymousIPRateThrottle``, which ninja applies to its own routes only.

    Both count in the same window, so a file is no cheaper to fetch from its page than from the API.
    """

    @functools.wraps(view)
    def limited(request: HttpRequest, *args: Any, **kwargs: Any) -> HttpResponseBase:
        throttle = AnonymousIPRateThrottle()
        if throttle.allow_request(request):
            return view(request, *args, **kwargs)
        response = HttpResponse(
            "Too many requests. Please try again in a moment.", status=429, content_type="text/plain"
        )
        response["Retry-After"] = str(max(1, ceil(throttle.wait() or 1)))
        return response

    return limited
