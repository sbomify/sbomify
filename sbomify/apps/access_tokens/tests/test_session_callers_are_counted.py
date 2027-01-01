"""A throttle list on one route replaces the global one, so it must count signed-in browsers itself."""

from __future__ import annotations

from types import SimpleNamespace

import pytest
from django.core.cache import cache
from django.test import Client, RequestFactory
from ninja.security import django_auth

from sbomify.apis import api, api_v2


@pytest.fixture(autouse=True)
def _clear_cache():
    cache.clear()
    yield
    cache.clear()


def _operations(api_object):
    for prefix, router in api_object._routers:
        for path, view in router.path_operations.items():
            for operation in view.operations:
                yield f"{','.join(operation.methods)} {prefix}{path}", operation


@pytest.mark.parametrize("api_object", [api, api_v2], ids=["v1", "v2"])
def test_every_route_a_browser_can_call_counts_it(api_object):
    request = RequestFactory().get("/")
    request.user = SimpleNamespace(pk=1, is_authenticated=True)
    open_to_browsers = {
        name: operation
        for name, operation in _operations(api_object)
        if not operation.auth_callbacks or django_auth in operation.auth_callbacks
    }

    uncounted = [
        name
        for name, operation in open_to_browsers.items()
        if not any(throttle.get_cache_key(request) for throttle in operation.throttle_objects)
    ]

    assert any(name.endswith("/rerun") for name in open_to_browsers)
    assert uncounted == []


@pytest.mark.django_db
@pytest.mark.parametrize(
    "path",
    [
        "/plugins/assessments/{sbom_id}/{plugin_name}/rerun",
        "/plugins/workspaces/{team_key}/settings",
        "/tea-subscriptions/connect",
    ],
)
def test_a_signed_in_browser_is_told_to_wait(path, monkeypatch, django_user_model):
    """The refusal comes before the route's own checks, so the ids do not have to exist."""
    for name, operation in _operations(api):
        if name.endswith(f" {path}"):
            for throttle in operation.throttle_objects:
                monkeypatch.setattr(throttle, "num_requests", 1)
    client = Client()
    client.force_login(django_user_model.objects.create_user(username="browser", password="x"))  # noqa: S106
    url = "/api/v1" + path.format(sbom_id="none", plugin_name="none", team_key="none")
    send = client.get if path.endswith("/settings") else client.post

    first, second = send(url), send(url)

    assert first.status_code != 429
    assert second.status_code == 429
    assert int(second["Retry-After"]) > 0
