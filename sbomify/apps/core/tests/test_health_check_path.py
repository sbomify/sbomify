"""The health check path is one setting shared by Django, Caddy, compose and Helm."""

from __future__ import annotations

import pytest
from django.conf import settings
from django.core.exceptions import ImproperlyConfigured
from django.db import OperationalError
from django.urls import resolve
from health_check.db.models import TestModel

from sbomify.apps.core.views.liveness import DatabaseBackend
from sbomify.health_check_path import DEFAULT_HEALTH_CHECK_PATH, resolve_health_check_path


@pytest.mark.parametrize("value", [None, ""])
def test_unset_falls_back_to_default(value: str | None) -> None:
    assert resolve_health_check_path(value) == DEFAULT_HEALTH_CHECK_PATH == "/UuPha8mu/"


@pytest.mark.parametrize("value", ["/healthz/", "/Abc_12-x/"])
def test_valid_path_is_returned_verbatim(value: str) -> None:
    assert resolve_health_check_path(value) == value


@pytest.mark.parametrize(
    "value",
    ["healthz", "/healthz", "healthz/", "/a/b/", "//", "/he alth/", "/health.check/", "/x/*"],
)
def test_invalid_path_is_refused(value: str) -> None:
    with pytest.raises(ImproperlyConfigured, match="HEALTH_CHECK_PATH"):
        resolve_health_check_path(value)


def test_health_check_url_is_served_under_setting() -> None:
    assert resolve(settings.HEALTH_CHECK_PATH).url_name is not None


def test_liveness_url_is_served_under_setting() -> None:
    assert resolve(f"{settings.HEALTH_CHECK_PATH}live/").url_name == "liveness"


@pytest.fixture
def written(monkeypatch) -> list[str]:
    """One entry per check that reached the database. ``written.error`` makes the database fail."""

    class Written(list):
        error: Exception | None = None

    writes = Written()

    def create(**fields):
        writes.append(fields["title"])
        if writes.error:
            raise writes.error
        return TestModel(pk=1)

    monkeypatch.setattr(TestModel.objects, "create", create)
    monkeypatch.setattr(TestModel, "save", lambda self: None)
    monkeypatch.setattr(TestModel, "delete", lambda self: None)
    monkeypatch.setattr(DatabaseBackend, "_passed_at", float("-inf"))
    return writes


def test_a_passed_health_check_is_reused_by_the_next_requests(client, written) -> None:
    answers = [client.get(settings.HEALTH_CHECK_PATH, headers={"accept": "application/json"}) for _ in range(5)]

    assert [answer.status_code for answer in answers] == [200] * 5
    assert answers[-1].json() == {"DatabaseBackend": "OK"}
    assert len(written) == 1


def test_a_failing_database_is_asked_every_time(client, written) -> None:
    written.error = OperationalError("gone")

    assert [client.get(settings.HEALTH_CHECK_PATH).status_code for _ in range(2)] == [500, 500]
    written.error = None
    assert client.get(settings.HEALTH_CHECK_PATH).status_code == 200
    assert len(written) == 3
