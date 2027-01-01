"""A worker's threads do not all hold a large document at once.

An upload queues one assessment per plugin, and each reads and parses the whole
document. Four of a hundred megabytes need more memory than a worker has, and
the kernel then stops the worker with everything else it was doing.
"""

from __future__ import annotations

import threading
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest
from django.db import connection
from django.utils import timezone

from sbomify.apps.plugins import orchestrator
from sbomify.apps.plugins.models import AssessmentRun, RegisteredPlugin
from sbomify.apps.plugins.orchestrator import DocumentWaitsError, PluginOrchestrator
from sbomify.apps.plugins.sdk.enums import RunReason
from sbomify.apps.plugins.tasks import run_assessment_task
from sbomify.apps.plugins.tests.test_orchestrator import MockPlugin
from sbomify.apps.sboms.models import SBOM, Component

LARGE, SMALL = b"x" * 1000, b"x" * 999


@pytest.fixture
def sbom(team_with_business_plan) -> SBOM:
    component = Component.objects.create(name="big", team=team_with_business_plan)
    return SBOM.objects.create(name="big", version="1", format="cyclonedx", sbom_filename="b.json", component=component)


@pytest.fixture
def stored(mocker) -> dict[str, Any]:
    """What storage holds, and how often it was asked."""
    mocker.patch.object(orchestrator, "LARGE_DOCUMENT", len(LARGE))
    client = "sbomify.apps.core.object_store.StorageClient"
    state: dict[str, Any] = {"document": LARGE}
    state["download"] = mocker.patch(f"{client}.get_sbom_data", side_effect=lambda name: state["document"])
    state["size"] = mocker.patch(f"{client}.get_sbom_size", side_effect=lambda name: len(state["document"]))
    return state


@pytest.fixture
def another_in_hand() -> Any:
    with orchestrator._large_document:
        yield


@pytest.mark.django_db
class TestOneAtATime:
    def test_a_large_document_waits_without_being_downloaded(self, sbom, stored, another_in_hand) -> None:
        with pytest.raises(DocumentWaitsError), PluginOrchestrator._document(sbom):
            pass

        stored["download"].assert_not_called()

    def test_one_storage_gives_no_size_for_waits_too(self, sbom, stored, another_in_hand) -> None:
        stored["size"].side_effect = OSError("storage is slow")

        with pytest.raises(DocumentWaitsError), PluginOrchestrator._document(sbom):
            pass

    def test_a_small_one_goes_past_it(self, sbom, stored, another_in_hand) -> None:
        stored["document"] = SMALL

        with PluginOrchestrator._document(sbom) as (path, _):
            assert path.read_bytes() == SMALL

    def test_an_ordinary_run_asks_storage_once(self, sbom, stored) -> None:
        with PluginOrchestrator._document(sbom):
            assert orchestrator._large_document.locked()

        stored["size"].assert_not_called()

    def test_a_plugin_that_fails_makes_room_for_the_next(self, sbom, stored) -> None:
        with pytest.raises(ValueError), PluginOrchestrator._document(sbom):
            raise ValueError

        assert not orchestrator._large_document.locked()


@pytest.mark.django_db
class TestARunThatWaits:
    @pytest.fixture
    def send(self, mocker) -> MagicMock:
        RegisteredPlugin.objects.create(
            name="mock-plugin", display_name="T", category="compliance", version="1.0.0", plugin_class_path="x.Y"
        )
        mocker.patch.object(PluginOrchestrator, "get_plugin_instance", return_value=MockPlugin())
        return mocker.patch.object(run_assessment_task, "send_with_options")

    def test_it_comes_back_shortly_and_has_used_up_no_attempt(self, sbom, stored, send, another_in_hand) -> None:
        run = AssessmentRun.objects.create(
            sbom=sbom, plugin_name="mock-plugin", category="compliance", run_reason="manual", status="pending"
        )

        run_assessment_task.fn(
            sbom_id=sbom.id,
            plugin_name="mock-plugin",
            run_reason="manual",
            _existing_run_id=str(run.id),
            _retry_later_count=10,
        )

        (message,) = send.call_args_list
        assert message.kwargs["kwargs"]["_retry_later_count"] == 10
        assert message.kwargs["kwargs"]["_existing_run_id"] == str(run.id)
        assert message.kwargs["delay"] == 15_000
        run.refresh_from_db()
        assert (run.status, run.started_at) == ("pending", None), "it has not begun, so a re-run is still a re-run"
        assert run.retry_at > timezone.now()


@pytest.mark.django_db(transaction=True)
def test_four_threads_hold_one_large_document_between_them(sbom, stored) -> None:
    """Every thread comes back until it had its turn, the way its message does."""
    at_work: list[int] = []
    most = 0
    done: list[str] = []
    guard = threading.Lock()

    class Slow(MockPlugin):
        def assess(self, sbom_id: str, sbom_path: Path, *args: Any, **kwargs: Any) -> Any:
            nonlocal most
            with guard:
                at_work.append(1)
                most = max(most, len(at_work))
            pause.wait(0.05)
            with guard:
                at_work.pop()
            return super().assess(sbom_id, sbom_path, *args, **kwargs)

    pause = threading.Event()

    def worker() -> None:
        try:
            for _ in range(400):
                try:
                    run = PluginOrchestrator().run_assessment(sbom.id, Slow(), RunReason.ON_UPLOAD)
                except DocumentWaitsError:
                    pause.wait(0.02)
                    continue
                done.append(run.status)
                return
        finally:
            connection.close()

    threads = [threading.Thread(target=worker) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)

    assert done == ["completed"] * 4
    assert most == 1
