"""Per-token API rate limiting (#1060)."""

from __future__ import annotations

import logging
import time
from collections.abc import Callable
from contextvars import ContextVar
from ipaddress import IPv4Address, IPv6Network, ip_address
from math import ceil
from threading import RLock

from django.conf import settings
from django.core.cache import caches
from django.core.cache.backends.base import BaseCache
from django.http import HttpRequest, HttpResponse
from django_redis.cache import RedisCache
from django_redis.exceptions import ConnectionInterrupted
from ninja.throttling import SimpleRateThrottle
from redis.exceptions import RedisError

from sbomify.backend_outage import report_backend_outage

#: What a throttle treats as "the backend is unreachable": the script below runs on
#: the redis client itself, so its errors come raw, while django-redis wraps the ones
#: it sees in ConnectionInterrupted.
_THROTTLE_BACKEND_ERRORS = (ConnectionInterrupted, RedisError)

#: Counts a request in its caller's window if there is room, as one step on the server.
#: The window is a list of request times, oldest first.
#: KEYS: the window. ARGV: the time now, the period in seconds, the limit.
#: Returns whether the request was counted, how many the window holds, and the oldest.
_COUNT_IF_ROOM = """
local oldest = redis.call('LINDEX', KEYS[1], 0)
while oldest and tonumber(oldest) <= ARGV[1] - ARGV[2] do
  redis.call('LPOP', KEYS[1])
  oldest = redis.call('LINDEX', KEYS[1], 0)
end
local held = redis.call('LLEN', KEYS[1])
if held >= tonumber(ARGV[3]) then
  return {0, held, oldest or ARGV[1]}
end
redis.call('RPUSH', KEYS[1], ARGV[1])
redis.call('EXPIRE', KEYS[1], ARGV[2])
return {1, held + 1, oldest or ARGV[1]}
"""

#: Does the same for the in-memory cache that tests use, which lives in one process.
_in_memory_window = RLock()

#: The Retry-After a refused caller sees while Redis recovers. Short, because
#: a blip usually is: the same figure the redis clients use as their retry
#: backoff ceiling.
_BACKEND_OUTAGE_RETRY_SECONDS = 5

#: Seconds until the request a throttle just refused may be tried again. Ninja
#: asks the throttle for it right after the refusal, without the request, and one
#: throttle serves every thread, so it is kept per request here and not on it.
_refused_for: ContextVar[float | None] = ContextVar("throttle_refused_for", default=None)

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
        return _refused_for.get()

    def get_cache_key(self, request: HttpRequest) -> str | None:
        record = getattr(request, "access_token_record", None)
        if record is None:
            return None
        return f"{self.cache_key_prefix}_{record.pk}"

    def allow_request(self, request: HttpRequest) -> bool:
        """Ninja's sliding window, with its working state in locals.

        Ninja's own version keeps the key, the window and the time on the throttle,
        which every request shares. A request on another thread would replace them
        halfway through, and this one's window would be saved under its key.
        """
        _refused_for.set(None)
        key = self.get_cache_key(request)
        if key is None:
            return True  # Not this throttle's caller.
        limit, duration = self.num_requests or 0, self.duration or 0
        now = time.time()
        try:
            allowed, held, oldest = self._count_if_room(key, now, duration, limit)
            # Backend reachable again, so the next failure is a new outage and
            # is logged. Cleared on the class for the same reason it is set
            # there: one recovered request means the backend is back for every
            # instance, not just this one.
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
            # request, and an instance attribute would start every one of those
            # at zero and put the storm back.
            #
            # An unreachable Redis is reported through the shared outage line,
            # like every other caller, so it reaches Sentry only if it lasts.
            # Anything else Redis answers with (an OOM, a read-only replica) is a
            # fault in its own right and keeps its own report.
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
            _refused_for.set(float(_BACKEND_OUTAGE_RETRY_SECONDS))
            return False
        remaining = max(0, limit - held)
        frees_at = oldest + duration
        if not allowed:
            _refused_for.set(frees_at - now)
        # ceil so the reset is never reported earlier than a slot actually frees.
        reset = ceil(frees_at)
        budget = (limit, remaining, reset)
        # When several throttles apply (global + heavy), report the one the client hits
        # first: fewest remaining, then soonest reset.
        current = getattr(request, "_access_token_ratelimit", None)
        if current is None or (remaining, reset) < (current[1], current[2]):
            setattr(request, "_access_token_ratelimit", budget)
        return allowed

    def _count_if_room(self, key: str, now: float, duration: int, limit: int) -> tuple[bool, int, float]:
        """Whether the request fits its caller's window, how many that then holds, and the oldest.

        One step, so that each of the requests a caller sends at the same time sees
        the ones counted before it.
        """
        cache = self.cache
        if isinstance(cache, RedisCache):
            # A name of its own: earlier releases keep a pickled list under the bare
            # key, and they run beside this one during a rollout.
            window = cache.make_key(f"{key}:window")
            client = cache.client.get_client(write=True)
            allowed, held, oldest = client.eval(_COUNT_IF_ROOM, 1, window, now, duration, limit)
            return bool(allowed), held, float(oldest)
        with _in_memory_window:
            # Newest first.
            history = [ts for ts in cache.get(key, []) if ts > now - duration]
            has_room = len(history) < limit
            if has_room:
                history.insert(0, now)
                cache.set(key, history, duration)
            return has_room, len(history), history[-1] if history else now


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


def _counted_as(address: str) -> str:
    """The caller an address stands for. For IPv6 that is its /64: one connection is given all of it."""
    try:
        ip = ip_address(address)
    except ValueError:
        return address
    if isinstance(ip, IPv4Address):
        return address
    if ip.ipv4_mapped:
        return str(ip.ipv4_mapped)
    return str(IPv6Network((int(ip), 64), strict=False))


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
        return f"{self.cache_key_prefix}_{_counted_as(client_ip)}"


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


class TeaRateThrottle(AnonymousIPRateThrottle):
    """Budget for the TEA API, separate from the other public surfaces.

    TEA has no bulk read: a client asks for each release, its artifacts and its
    lifecycle in turn, so an ordinary read of one product outruns the anonymous
    budget. In that shared bucket it would also take the OIDC exchange and the
    artifact downloads from the same address down with it. The distinct
    ``cache_key_prefix`` is what separates the two.
    """

    cache_key_prefix = "throttle_tea"

    def __init__(self, rate: str | None = None) -> None:
        super().__init__(rate or settings.TEA_RATE_LIMIT)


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
