"""The console writes a task attempt dramatiq will retry at WARNING, not ERROR.

Only for ``sentry_config.REPORT_ON_RETRY_EXHAUSTION_ONLY``; see
``sbomify.logging_filters.is_retried_task_failure``.
"""

from __future__ import annotations

import logging
import sys
from types import SimpleNamespace
from typing import Any

import pytest
from django.conf import settings

# Registers the actor with the broker, so its max_retries can be read.
from sbomify.apps.vulnerability_scanning.tasks import DT_SCOPE_RETRIES
from sbomify.logging_filters import DemoteRetriedTaskFailures, is_retried_task_failure
from sbomify.sentry_config import REPORT_ON_RETRY_EXHAUSTION_ONLY

RETRIED_ACTOR = "sync_dt_release_tree"


def _failure(
    actor_name: str, options: dict[str, Any], logger: str = "dramatiq.worker.WorkerThread"
) -> logging.LogRecord:
    """The record dramatiq's worker writes when an attempt raises."""
    message = SimpleNamespace(actor_name=actor_name, options=options)
    try:
        raise RuntimeError("1 Dependency-Track write(s) failed")
    except RuntimeError:
        exc_info = sys.exc_info()
    return logging.LogRecord(
        logger,
        logging.ERROR,
        __file__,
        1,
        "Failed to process message %s with unhandled exception.",
        (message,),
        exc_info,
    )


def test_the_actor_is_one_whose_retries_are_expected_to_succeed() -> None:
    assert RETRIED_ACTOR in REPORT_ON_RETRY_EXHAUSTION_ONLY


@pytest.mark.parametrize("options", [{}, {"retries": 1}, {"retries": DT_SCOPE_RETRIES - 1}])
def test_an_attempt_that_will_be_retried_is_demoted(options: dict[str, Any]) -> None:
    record = _failure(RETRIED_ACTOR, options)

    result = DemoteRetriedTaskFailures().filter(record)

    assert isinstance(result, logging.LogRecord)
    assert result.levelno == logging.WARNING
    assert result.levelname == "WARNING"
    # The traceback is still written.
    assert result.exc_info is record.exc_info
    # Other handlers (Sentry's logging integration) keep the original.
    assert record.levelno == logging.ERROR
    assert record.levelname == "ERROR"


def test_the_attempt_that_loses_the_message_stays_an_error() -> None:
    record = _failure(RETRIED_ACTOR, {"retries": DT_SCOPE_RETRIES})

    assert not is_retried_task_failure(record)
    assert DemoteRetriedTaskFailures().filter(record) is True
    assert record.levelno == logging.ERROR


def test_a_per_message_max_retries_is_honoured() -> None:
    assert not is_retried_task_failure(_failure(RETRIED_ACTOR, {"retries": 2, "max_retries": 2}))
    assert is_retried_task_failure(_failure(RETRIED_ACTOR, {"retries": 1, "max_retries": 2}))


@pytest.mark.parametrize("options", [{}, {"retries": 1, "max_retries": 2}])
def test_an_actor_that_cannot_be_read_is_left_alone(options: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    """A per-message max_retries does not stand in for an actor this process cannot read."""
    import dramatiq

    def no_such_actor(actor_name: str) -> Any:
        raise dramatiq.errors.ActorNotFound(actor_name)

    monkeypatch.setattr(dramatiq.get_broker(), "get_actor", no_such_actor)

    assert not is_retried_task_failure(_failure(RETRIED_ACTOR, options))


@pytest.mark.parametrize("on", ["message", "actor"])
def test_an_attempt_throws_may_fail_is_left_alone(on: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """``throws`` fails the message without a retry, so the attempt may be the last."""
    import dramatiq

    options: dict[str, Any] = {"retries": 1}
    if on == "message":
        options["throws"] = (RuntimeError,)
    else:
        actor = dramatiq.get_broker().get_actor(RETRIED_ACTOR)
        monkeypatch.setitem(actor.options, "throws", (RuntimeError,))

    assert not is_retried_task_failure(_failure(RETRIED_ACTOR, options))


def test_other_actors_are_left_alone() -> None:
    assert not is_retried_task_failure(_failure("some_other_actor", {}))


def test_other_loggers_are_left_alone() -> None:
    assert not is_retried_task_failure(_failure(RETRIED_ACTOR, {}, logger="django.request"))


@pytest.mark.parametrize(
    "args",
    [(), ("not a message",), (SimpleNamespace(actor_name=RETRIED_ACTOR, options=None),)],
)
def test_a_record_that_cannot_be_read_is_left_alone(args: tuple[Any, ...]) -> None:
    record = _failure(RETRIED_ACTOR, {})
    record.args = args

    assert not is_retried_task_failure(record)


@pytest.mark.parametrize("retries", ["1", True, None])
def test_an_unreadable_retry_count_is_left_alone(retries: Any) -> None:
    assert not is_retried_task_failure(_failure(RETRIED_ACTOR, {"retries": retries}))


def test_the_console_handler_applies_it_last() -> None:
    config: dict[str, Any] = settings.LOGGING

    assert config["handlers"]["console"]["filters"][-1] == "demote_retried_task_failures"
    assert config["filters"]["demote_retried_task_failures"]["()"] == (
        "sbomify.logging_filters.DemoteRetriedTaskFailures"
    )
