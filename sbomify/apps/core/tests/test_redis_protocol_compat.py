"""The cache, rate limiter, task broker and channel layer work against Valkey and against Redis.

sbomify ships with Valkey and supports Redis, and the two have diverged since
Valkey forked: different RDB formats, different release lines, scripting
engines maintained separately. Nothing in ``test_settings`` would notice a
break, because it swaps every one of these clients for an in-process stand-in.

These run each client the way ``settings.py`` builds it against the test stack's
server, whichever one that is, and skip without one. CI runs them once against
each image (``REDIS_IMAGE`` in ``docker-compose.tests.yml``).
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
from types import SimpleNamespace
from typing import Any
from uuid import uuid4

import dramatiq
import pytest
import redis
from channels_redis.core import RedisChannelLayer
from django.conf import settings
from django.core.cache.backends.base import BaseCache
from django.core.cache.backends.locmem import LocMemCache
from django.test import RequestFactory
from django_redis.cache import RedisCache
from dramatiq import Worker
from dramatiq.results import Results
from dramatiq.results.backends.redis import RedisBackend
from redis.backoff import NoBackoff
from redis.retry import Retry

from sbomify import settings as production_settings
from sbomify.apps.access_tokens import throttling
from sbomify.apps.access_tokens.throttling import AnonymousIPRateThrottle
from sbomify.dramatiq_broker import RedisBroker


@pytest.fixture(scope="module")
def server() -> dict[str, Any]:
    """``INFO server`` of the test stack's server. Where none answers, the tests skip."""
    probe = redis.Redis.from_url(settings.REDIS_URL, socket_connect_timeout=1, retry=Retry(NoBackoff(), 0))
    try:
        info: dict[str, Any] = probe.info("server")
    except (redis.exceptions.ConnectionError, redis.exceptions.TimeoutError):
        pytest.skip("no server answers at REDIS_URL")
    finally:
        probe.close()
    return info


@pytest.fixture
def namespace() -> str:
    return f"test-{uuid4().hex}"


def _purge(url: str, namespace: str) -> None:
    client = redis.Redis.from_url(url)
    try:
        for key in client.scan_iter(f"*{namespace}*"):
            client.delete(key)
    finally:
        client.close()


def test_reports_which_server_it_ran_against(server: dict[str, Any], record_property: Any) -> None:
    # Valkey answers with both fields, ``redis_version`` pinned at 7.2.4 for
    # clients that gate features on it; Redis only with the one.
    name = "valkey" if "valkey_version" in server else "redis"
    version = server.get("valkey_version") or server["redis_version"]
    record_property("server", f"{name} {version}")
    assert int(str(version).split(".")[0]) >= 7


@pytest.fixture
def caches(server: dict[str, Any], namespace: str) -> Iterator[dict[str, RedisCache]]:
    built = production_settings.build_redis_caches(settings.REDIS_CACHE_URL)
    caches = {
        alias: RedisCache(config["LOCATION"], {**config, "KEY_PREFIX": namespace}) for alias, config in built.items()
    }
    try:
        yield caches
    finally:
        for cache in caches.values():
            cache.close()
        _purge(settings.REDIS_CACHE_URL, namespace)


class TestCache:
    def test_every_operation_the_app_uses(self, caches: dict[str, RedisCache]) -> None:
        cache = caches["default"]

        cache.set("plain", {"nested": [1, 2]}, timeout=60)
        assert cache.get("plain") == {"nested": [1, 2]}

        assert cache.add("once", "first", timeout=60) is True
        assert cache.add("once", "second", timeout=60) is False
        assert cache.get("once") == "first"

        assert cache.touch("once", timeout=120) is True
        assert 60 < cache.ttl("once") <= 120

        cache.set("counter", 1, timeout=60)
        assert cache.incr("counter") == 2
        assert cache.incr("counter", 5) == 7

        assert cache.get_or_set("generation", lambda: "first", timeout=60) == "first"
        assert cache.get_or_set("generation", lambda: "second", timeout=60) == "first"
        assert cache.delete("generation") is True
        assert cache.get_or_set("generation", lambda: "second", timeout=60) == "second"

        cache.set_many({"a": 1, "b": 2}, timeout=60)
        assert cache.get_many(["a", "b", "missing"]) == {"a": 1, "b": 2}

    def test_throttle_alias_shares_the_store(self, caches: dict[str, RedisCache]) -> None:
        caches["throttle"].set("window", 3, timeout=60)
        assert caches["default"].get("window") == 3


class TestRateLimit:
    """The limiter counts in a script on the server, which no test on the in-memory cache reaches."""

    @pytest.fixture(autouse=True)
    def _use_the_server(self, caches: dict[str, RedisCache], monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(throttling, "caches", caches)
        monkeypatch.setattr(AnonymousIPRateThrottle, "_backend_refusal_until", 0.0)

    @staticmethod
    def _request() -> Any:
        return RequestFactory().get("/api/v1/anything", REMOTE_ADDR="203.0.113.7")

    def test_a_burst_from_one_caller_gets_its_limit_and_no_more(self) -> None:
        throttle = AnonymousIPRateThrottle(rate="10/min")
        together = Barrier(40)

        def send(_: int) -> bool:
            together.wait(timeout=10)
            return throttle.allow_request(self._request())

        with ThreadPoolExecutor(40) as pool:
            allowed = list(pool.map(send, range(40)))

        assert allowed.count(True) == 10

    def test_the_window_slides_as_the_in_memory_one_does(
        self, caches: dict[str, RedisCache], namespace: str, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        def answers(cache: BaseCache) -> list[tuple[bool, tuple[int, int, int], float | None]]:
            monkeypatch.setattr(throttling, "caches", {"throttle": cache})
            throttle = AnonymousIPRateThrottle(rate="2/min")
            seen = []
            for now in (1000.25, 1030.5, 1040.25, 1060.25, 1061.0, 1090.5):
                clock = SimpleNamespace(time=lambda now=now: now, monotonic=time.monotonic)
                monkeypatch.setattr(throttling, "time", clock)
                request = self._request()
                allowed = throttle.allow_request(request)
                seen.append((allowed, request._access_token_ratelimit, throttle.wait()))
            return seen

        expected = [
            (True, (2, 1, 1061), None),
            (True, (2, 0, 1061), None),
            (False, (2, 0, 1061), 20.0),
            (True, (2, 0, 1091), None),
            (False, (2, 0, 1091), 29.5),
            (True, (2, 0, 1121), None),
        ]
        assert answers(LocMemCache(namespace, {})) == expected
        assert answers(caches["throttle"]) == expected

    def test_an_idle_callers_window_expires(self, caches: dict[str, RedisCache]) -> None:
        AnonymousIPRateThrottle(rate="2/min").allow_request(self._request())

        client = caches["throttle"].client.get_client()
        (key,) = client.scan_iter(caches["throttle"].make_key("*"))
        assert 0 < client.ttl(key) <= 60

    def test_a_window_an_earlier_release_wrote_does_not_get_in_the_way(self, caches: dict[str, RedisCache]) -> None:
        """Both releases run during a rollout, and the earlier one keeps a pickled list."""
        earlier = [time.time()]
        caches["throttle"].set("throttle_anon_ip_203.0.113.7", earlier, 60)

        assert AnonymousIPRateThrottle(rate="2/min").allow_request(self._request()) is True
        assert caches["throttle"].get("throttle_anon_ip_203.0.113.7") == earlier

    def test_an_error_from_the_server_is_a_refusal(
        self, caches: dict[str, RedisCache], monkeypatch: pytest.MonkeyPatch, mocker: Any
    ) -> None:
        """Here a key of the wrong type. A full or read-only server answers with the same class of error."""
        logged = mocker.patch.object(throttling, "logger")
        throttle = AnonymousIPRateThrottle(rate="2/min")
        assert throttle.allow_request(self._request()) is True
        client = caches["throttle"].client.get_client()
        (key,) = client.scan_iter(caches["throttle"].make_key("*"))
        client.set(key, "not a window")

        assert throttle.allow_request(self._request()) is False
        assert throttle.wait() == 5.0
        assert logged.exception.call_count == 1


class TestTaskBroker:
    @pytest.fixture
    def broker(self, server: dict[str, Any], namespace: str) -> Iterator[RedisBroker]:
        options = production_settings.build_dramatiq_redis_options(settings.REDIS_WORKER_URL)
        broker = RedisBroker(namespace=namespace, **options)
        broker.add_middleware(Results(backend=RedisBackend(namespace=f"{namespace}-results", **options)))
        try:
            yield broker
        finally:
            broker.close()
            _purge(settings.REDIS_WORKER_URL, namespace)

    def test_runs_immediate_and_delayed_messages_and_stores_results(self, broker: RedisBroker) -> None:
        ran: list[str] = []

        def record(label: str) -> str:
            ran.append(label)
            return label.upper()

        actor = dramatiq.actor(record, broker=broker, queue_name="compat", store_results=True)
        now = actor.send("now")
        later = actor.send_with_options(args=("later",), delay=200)

        worker = Worker(broker, worker_timeout=100, worker_threads=2)
        worker.start()
        try:
            broker.join("compat", timeout=10_000)
            # A delayed message leaves the delay queue only once it has run.
            broker.join("compat.DQ", timeout=10_000)
            worker.join()
        finally:
            worker.stop(timeout=5_000)

        # Without ``backend`` dramatiq looks on the global broker, which under
        # test_settings is the stub.
        backend = broker.get_results_backend()
        assert sorted(ran) == ["later", "now"]
        assert now.get_result(backend=backend, block=True, timeout=5_000) == "NOW"
        assert later.get_result(backend=backend, block=True, timeout=5_000) == "LATER"


class TestChannelLayer:
    def test_group_send_reaches_every_member(self, server: dict[str, Any], namespace: str) -> None:
        config = production_settings.CHANNEL_LAYERS["default"]["CONFIG"]
        host = {**config["hosts"][0], "address": settings.REDIS_CHANNELS_URL}

        async def exchange() -> list[dict[str, Any]]:
            layer = RedisChannelLayer(hosts=[host], prefix=namespace, expiry=config["expiry"])
            try:
                first = await layer.new_channel()
                second = await layer.new_channel()
                await layer.group_add("workspace", first)
                await layer.group_add("workspace", second)
                await layer.group_send("workspace", {"type": "workspace.update", "id": "abc"})
                return [
                    await asyncio.wait_for(layer.receive(first), timeout=5),
                    await asyncio.wait_for(layer.receive(second), timeout=5),
                ]
            finally:
                await layer.flush()
                await layer.close_pools()

        received = asyncio.run(exchange())

        assert received == [{"type": "workspace.update", "id": "abc"}] * 2
