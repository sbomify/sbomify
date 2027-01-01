"""An upload or a re-run does not wait behind the scan of every tracked SBOM."""

from __future__ import annotations

import time
from datetime import timedelta

import dramatiq
import pytest
from django.utils import timezone

from sbomify.apps.plugins.models import AssessmentRun
from sbomify.apps.plugins.sdk.enums import RunReason
from sbomify.apps.plugins.stranded import sweep_stranded_runs
from sbomify.apps.plugins.tasks import enqueue_assessment, run_assessment_task, run_scheduled_assessment_task
from sbomify.apps.plugins.tests.test_queued_work_is_on_record import DT, enable, upload, workspace  # noqa: F401


@pytest.fixture
def queued(monkeypatch) -> list[str]:
    """The queue of every assessment sent."""
    queues: list[str] = []
    broker = dramatiq.get_broker()
    monkeypatch.setattr(broker, "enqueue", lambda message, delay=None: queues.append(message.queue_name) or message)
    return queues


def test_only_a_scheduled_scan_waits_in_the_scheduled_queue(workspace, queued) -> None:  # noqa: F811
    sbom = upload(workspace)
    queued.clear()

    for reason in RunReason:
        enqueue_assessment(sbom.id, DT, reason)
        assert queued.pop() == ("plugins_scheduled" if reason is RunReason.SCHEDULED_REFRESH else "plugins")


def test_a_lost_scheduled_scan_goes_back_to_its_own_queue(workspace, queued) -> None:  # noqa: F811
    sbom = upload(workspace)
    enable(workspace, DT)
    enqueue_assessment(sbom.id, DT, RunReason.SCHEDULED_REFRESH)
    queued.clear()
    AssessmentRun.objects.update(created_at=timezone.now() - timedelta(hours=2))

    sweep_stranded_runs()

    assert queued == ["plugins_scheduled"]


def test_the_two_differ_in_nothing_but_their_turn() -> None:
    assert run_scheduled_assessment_task.fn is run_assessment_task.fn
    assert run_scheduled_assessment_task.options == run_assessment_task.options


def test_a_worker_takes_an_upload_before_the_scans_that_came_first() -> None:
    """The worker every deployment runs is told nothing about queues. It consumes them all."""
    from dramatiq.brokers.stub import StubBroker

    broker = StubBroker()
    broker.emit_after("process_boot")
    order: list[str] = []

    def work(name: str) -> None:
        # The only thread is busy with a scan until the worker has fetched the upload too.
        give_up = time.monotonic() + 10
        while not order and name != "upload" and time.monotonic() < give_up:
            if any(message.args == ("upload",) for _, message in list(worker.work_queue.queue)):
                break
            time.sleep(0.01)
        order.append(name)

    scan, assess = (
        dramatiq.actor(
            work,
            broker=broker,
            actor_name=actor.actor_name,
            queue_name=actor.queue_name,
            priority=actor.priority,
        )
        for actor in (run_scheduled_assessment_task, run_assessment_task)
    )
    for number in range(6):
        scan.send(f"scan {number}")
    assess.send("upload")

    worker = dramatiq.Worker(broker, worker_timeout=20, worker_threads=1)
    worker.start()
    try:
        broker.join(scan.queue_name, timeout=20_000)
        broker.join(assess.queue_name, timeout=20_000)
        worker.join()
    finally:
        worker.stop()

    assert len(order) == 7
    assert "upload" in order[:2]
