"""Per-IP throttling for the surfaces the token throttle cannot reach.

``AccessTokenRateThrottle`` keys on the resolved token row, so every public
route (Trust Center, the ``auth=None`` ninja endpoints, the document
access-request POST, the OIDC exchange) had no limit of any kind.
"""

from __future__ import annotations

import time
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, Thread
from types import SimpleNamespace

import pytest
from asgiref.sync import async_to_sync, sync_to_async
from django.core.cache import cache
from django.test import RequestFactory, override_settings

from sbomify.apps.access_tokens.throttling import AccessTokenRateThrottle, AnonymousIPRateThrottle


@pytest.fixture(autouse=True)
def _clear_cache():
    cache.clear()
    yield
    cache.clear()


def _request(remote_addr: str = "203.0.113.7", **meta):
    request = RequestFactory().get("/api/v1/anything")
    request.META["REMOTE_ADDR"] = remote_addr
    request.META.update(meta)
    return request


class TestKeying:
    def test_an_anonymous_request_gets_a_key(self):
        assert AnonymousIPRateThrottle().get_cache_key(_request()) is not None

    def test_two_ips_get_separate_budgets(self):
        throttle = AnonymousIPRateThrottle()

        assert throttle.get_cache_key(_request("203.0.113.7")) != throttle.get_cache_key(_request("203.0.113.8"))

    def test_a_token_request_is_left_to_the_token_throttle(self):
        """Otherwise one authenticated call is charged to two budgets."""
        request = _request()
        request.access_token_record = object()

        assert AnonymousIPRateThrottle().get_cache_key(request) is None

    def test_the_two_throttles_never_key_the_same_request(self):
        anon, token = AnonymousIPRateThrottle(), AccessTokenRateThrottle()
        anonymous_request = _request()

        assert anon.get_cache_key(anonymous_request) is not None
        assert token.get_cache_key(anonymous_request) is None

    def test_its_window_is_separate_from_the_token_throttle(self):
        """A shared prefix would make the two read and write one counter."""
        assert AnonymousIPRateThrottle.cache_key_prefix != AccessTokenRateThrottle.cache_key_prefix


class TestFailureModes:
    def test_an_unidentifiable_caller_is_still_throttled(self):
        """A security control that switches itself off when the environment is
        misconfigured is worse than one that occasionally over-throttles."""
        throttle = AnonymousIPRateThrottle()
        request = RequestFactory().get("/api/v1/anything")
        request.META.pop("REMOTE_ADDR", None)

        assert throttle.get_cache_key(request) is not None

    def test_unidentifiable_callers_share_one_bucket(self):
        throttle = AnonymousIPRateThrottle(rate="2/min")

        def anonymous():
            request = RequestFactory().get("/api/v1/anything")
            request.META.pop("REMOTE_ADDR", None)
            return request

        allowed = [throttle.allow_request(anonymous()) for _ in range(3)]

        assert allowed == [True, True, False]


class TestSpoofing:
    def test_x_real_ip_from_an_untrusted_peer_is_ignored(self):
        """Honouring it unconditionally would let a caller rotate the header to
        mint a fresh budget per request."""
        throttle = AnonymousIPRateThrottle()
        spoofed = throttle.get_cache_key(_request("203.0.113.7", HTTP_X_REAL_IP="198.51.100.1"))
        plain = throttle.get_cache_key(_request("203.0.113.7"))

        assert spoofed == plain

    @override_settings(TRUSTED_PROXIES=["203.0.113.7"])
    def test_a_trusted_proxy_is_honoured(self):
        """Behind Caddy the peer is the proxy for everyone, so without this the
        whole internet would share a single budget."""
        throttle = AnonymousIPRateThrottle()
        forwarded = throttle.get_cache_key(_request("203.0.113.7", HTTP_X_REAL_IP="198.51.100.1"))
        direct = throttle.get_cache_key(_request("203.0.113.7"))

        assert forwarded != direct


class TestIPv6:
    """One connection is given a /64, so its owner picks from more addresses than any limit could count."""

    @staticmethod
    def _keys(*addresses: str) -> set[str | None]:
        return {AnonymousIPRateThrottle().get_cache_key(_request(address)) for address in addresses}

    def test_one_network_shares_a_budget(self):
        assert len(self._keys("2001:db8:1:1::1", "2001:db8:1:1:ffff::2", "2001:DB8:1:1::3")) == 1

    def test_two_networks_do_not(self):
        assert len(self._keys("2001:db8:1:1::1", "2001:db8:1:2::1")) == 2

    def test_ipv4_addresses_written_as_ipv6_stay_apart(self):
        """They all fall in one /64."""
        assert len(self._keys("::ffff:203.0.113.7", "::ffff:203.0.113.8", "203.0.113.7")) == 2


class TestEnforcement:
    def test_the_budget_runs_out(self):
        throttle = AnonymousIPRateThrottle(rate="3/min")
        request = _request()

        allowed = [throttle.allow_request(request) for _ in range(4)]

        assert allowed == [True, True, True, False]

    def test_one_ip_running_out_does_not_block_another(self):
        throttle = AnonymousIPRateThrottle(rate="2/min")
        for _ in range(3):
            throttle.allow_request(_request("203.0.113.7"))

        assert throttle.allow_request(_request("203.0.113.9")) is True

    def test_it_reports_a_budget_for_the_headers(self):
        """RateLimitHeadersMiddleware reads this to emit X-RateLimit-*, which
        previously only ever described token calls."""
        throttle = AnonymousIPRateThrottle(rate="5/min")
        request = _request()

        throttle.allow_request(request)

        limit, remaining, reset = request._access_token_ratelimit
        assert (limit, remaining) == (5, 4)
        assert reset > 0


class TestConcurrentRequests:
    """Ninja shares one throttle object between every request, each on its own thread."""

    def test_a_request_from_elsewhere_mid_check_does_not_lift_the_limit(self, mocker):
        """The other request starts while this one waits for its window to come back from the cache."""
        throttle = AnonymousIPRateThrottle(rate="3/min")
        window = AnonymousIPRateThrottle.cache.fget(throttle)
        quiet = iter(f"198.51.100.{n}" for n in range(1, 100))

        def get(key, default=None):
            if key.endswith("_203.0.113.7"):
                throttle.allow_request(_request(next(quiet)))
            return window.get(key, default)

        mocker.patch.object(
            AnonymousIPRateThrottle, "cache", mocker.Mock(get=mocker.Mock(side_effect=get), set=window.set)
        )

        allowed = [throttle.allow_request(_request()) for _ in range(6)]

        assert allowed == [True, True, True, False, False, False]

    def test_a_burst_from_one_caller_gets_its_limit_and_no_more(self, mocker):
        """Every request reads its window before a slow cache lets any of them write it back."""
        throttle = AnonymousIPRateThrottle(rate="5/min")
        window = AnonymousIPRateThrottle.cache.fget(throttle)

        def slow_get(key, default=None):
            found = window.get(key, default)
            time.sleep(0.01)
            return found

        mocker.patch.object(
            AnonymousIPRateThrottle, "cache", mocker.Mock(get=mocker.Mock(side_effect=slow_get), set=window.set)
        )
        together = Barrier(20)

        def send(_):
            together.wait(timeout=10)
            return throttle.allow_request(_request())

        with ThreadPoolExecutor(20) as pool:
            allowed = list(pool.map(send, range(20)))

        assert allowed.count(True) == 5

    def test_the_wait_is_the_refused_callers_own(self):
        throttle = AnonymousIPRateThrottle(rate="1/min")
        cache.set("throttle_anon_ip_203.0.113.7", [time.time() - 50], 60)
        assert throttle.allow_request(_request()) is False

        other = Thread(target=throttle.allow_request, args=(_request("198.51.100.1"),))
        other.start()
        other.join()

        assert 8 < throttle.wait() <= 10

    def test_the_wait_is_known_outside_the_thread_that_checked(self):
        """The MCP server checks in a worker thread and asks for the wait on its event loop."""
        throttle = AnonymousIPRateThrottle(rate="1/min")
        cache.set("throttle_anon_ip_203.0.113.7", [time.time() - 50], 60)

        async def refuse() -> tuple[bool, float | None]:
            return await sync_to_async(throttle.allow_request)(_request()), throttle.wait()

        allowed, wait = async_to_sync(refuse)()

        assert allowed is False
        assert 8 < wait <= 10


class TestTheBackendGoingDown:
    """What a throttled request does when the throttle's cache is unreachable.

    The `throttle` alias raises on a Redis failure deliberately, so a swallowed
    error cannot read as an empty window and hand every caller a fresh budget
    at the moment Redis being unwell suggests someone is hammering it. That
    leaves this code responsible for turning the exception into a refusal.

    None of it was covered. The comment in `allow_request` records what it cost
    the first time: unwrapped, the exception surfaced as a 500 on every
    throttled endpoint for the length of a blip, because ninja runs throttles
    outside the handler that would otherwise catch it.
    """

    @pytest.fixture(autouse=True)
    def _clear_refusal_window(self):
        """The refusal window lives on the class, so a test must start from zero.

        It has to: the MCP server builds a throttle per request, and per-instance
        state would restart the window on every one of them. The cost is that a
        fresh instance no longer means fresh state here.
        """
        for cls in (AnonymousIPRateThrottle, AccessTokenRateThrottle):
            cls._backend_refusal_until = 0.0
        yield
        for cls in (AnonymousIPRateThrottle, AccessTokenRateThrottle):
            cls._backend_refusal_until = 0.0

    @staticmethod
    def _unreachable(mocker):
        from redis.exceptions import ConnectionError as RedisConnectionError

        return mocker.patch(
            "sbomify.apps.access_tokens.throttling.caches",
            new={"throttle": mocker.Mock(get=mocker.Mock(side_effect=RedisConnectionError("down")))},
        )

    def test_a_refusal_rather_than_a_traceback(self, mocker):
        """Returning False is the only safe refusal: anything raised here
        bypasses ninja's exception handling and lands as a raw 500."""
        self._unreachable(mocker)
        throttle = AnonymousIPRateThrottle()

        assert throttle.allow_request(_request()) is False

    def test_the_caller_is_told_when_to_come_back(self, mocker):
        self._unreachable(mocker)
        throttle = AnonymousIPRateThrottle()

        throttle.allow_request(_request())

        assert throttle.wait() == 5.0

    def test_a_request_that_got_through_leaves_the_others_told_when_to_come_back(self, mocker):
        """It clears the window every caller shares, possibly before this one asks for its wait."""
        self._unreachable(mocker)
        throttle = AnonymousIPRateThrottle()
        assert throttle.allow_request(_request()) is False
        mocker.stopall()

        other = Thread(target=throttle.allow_request, args=(_request("198.51.100.1"),))
        other.start()
        other.join()

        assert throttle._backend_refusal_until == 0.0
        assert throttle.wait() == 5.0

    def test_the_outage_is_logged_once_per_window_not_once_per_request(self, mocker):
        """The old 500 was the alert, so silence would hide the outage. A log
        per refusal would replace one problem with a log storm.

        An unreachable Redis goes through the shared outage line every other
        caller uses, so it is throttled and kept out of Sentry the same way."""
        self._unreachable(mocker)
        reported = mocker.patch(
            "sbomify.apps.access_tokens.throttling.report_backend_outage", return_value="redis"
        )
        logged = mocker.patch("sbomify.apps.access_tokens.throttling.logger")
        throttle = AnonymousIPRateThrottle()

        for _ in range(5):
            throttle.allow_request(_request())

        assert reported.call_count == 1
        assert logged.exception.call_count == 0

    def test_a_fault_that_is_not_an_outage_keeps_its_own_report(self, mocker):
        """An OOM or a read-only replica is a fault, not Redis being away, and
        the shared outage line must not swallow it."""
        from django_redis.exceptions import ConnectionInterrupted
        from redis.exceptions import ResponseError

        oom = ConnectionInterrupted(connection=None)
        oom.__cause__ = ResponseError("OOM command not allowed")
        mocker.patch(
            "sbomify.apps.access_tokens.throttling.caches",
            new={"throttle": mocker.Mock(get=mocker.Mock(side_effect=oom))},
        )
        logged = mocker.patch("sbomify.apps.access_tokens.throttling.logger")

        assert AnonymousIPRateThrottle().allow_request(_request()) is False
        assert logged.exception.call_count == 1

    def test_the_token_throttle_refuses_the_same_way(self, mocker):
        """Both throttles run on the same request, so one failing open would
        undo the other."""
        self._unreachable(mocker)
        throttle = AccessTokenRateThrottle()
        request = _request()
        # The token throttle keys on the resolved row's pk, so it needs one.
        request.access_token_record = SimpleNamespace(pk=1)

        assert throttle.allow_request(request) is False
