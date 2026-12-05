"""Every run that reports ``vulnerability_scan:initiated`` also reports ``completed``.

``initiated`` is sent when a run is enqueued. Runs that end before an
``AssessmentRun`` finishes (the plugin skips the artifact, retries run out,
the artifact is gone, orchestration fails) used to send nothing more, so the
analytics showed them as started and never finished.
"""

from __future__ import annotations

import pytest

from sbomify.apps.plugins import tasks
from sbomify.apps.plugins.orchestrator import PluginOrchestrator, PluginOrchestratorError, SBOMGoneError
from sbomify.apps.plugins.sdk.base import RetryLaterError


def _run(monkeypatch, mocker, sbom_id: str, outcome, run_reason: str = "on_upload", **task_kwargs):
    def run_assessment_by_name(*args, **kwargs):
        if isinstance(outcome, Exception):
            raise outcome
        return outcome

    monkeypatch.setattr(PluginOrchestrator, "run_assessment_by_name", run_assessment_by_name)
    capture = mocker.patch("sbomify.apps.core.posthog_service.capture")
    result = tasks.run_assessment_task.fn(sbom_id=sbom_id, plugin_name="ntia", run_reason=run_reason, **task_kwargs)
    return result, capture


def _completed_calls(capture) -> list:
    return [c for c in capture.call_args_list if c.args[1] == "vulnerability_scan:completed"]


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("outcome", "task_kwargs", "status"),
    [
        (None, {}, "skipped"),
        (
            RetryLaterError("attestation not published"),
            {"_retry_later_count": len(tasks.RETRY_LATER_DELAYS_MS)},
            "retry_exhausted",
        ),
        (PluginOrchestratorError("Plugin 'ntia' is disabled"), {}, "failed"),
    ],
    ids=["skipped", "retry_exhausted", "orchestrator_error"],
)
def test_early_end_sends_completed_to_the_workspace(monkeypatch, mocker, sample_sbom, outcome, task_kwargs, status):
    result, capture = _run(monkeypatch, mocker, sample_sbom.id, outcome, **task_kwargs)

    workspace_key = sample_sbom.component.team.key
    assert result["status"] == status
    assert _completed_calls(capture) == [
        mocker.call(
            workspace_key,
            "vulnerability_scan:completed",
            {"sbom_id": sample_sbom.id, "plugin": "ntia", "status": status},
            groups={"workspace": workspace_key},
        )
    ]


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("outcome", "task_kwargs"),
    [
        (None, {}),
        (RetryLaterError("attestation not published"), {"_retry_later_count": len(tasks.RETRY_LATER_DELAYS_MS)}),
        (PluginOrchestratorError("Plugin 'ntia' is disabled"), {}),
    ],
    ids=["skipped", "retry_exhausted", "orchestrator_error"],
)
def test_a_scheduled_refresh_that_ends_early_sends_nothing(monkeypatch, mocker, sample_sbom, outcome, task_kwargs):
    """A scheduled refresh never sent ``initiated``, so ending early must not send ``completed`` either."""
    _, capture = _run(monkeypatch, mocker, sample_sbom.id, outcome, run_reason="scheduled_refresh", **task_kwargs)

    assert _completed_calls(capture) == []


@pytest.mark.django_db
def test_deleted_artifact_sends_completed_as_skipped(monkeypatch, mocker):
    result, capture = _run(monkeypatch, mocker, "TESTsbom0001", SBOMGoneError("SBOM 'TESTsbom0001' not found"))

    assert result["status"] == "skipped"
    assert _completed_calls(capture) == [
        mocker.call(
            "system",
            "vulnerability_scan:completed",
            {"sbom_id": "TESTsbom0001", "plugin": "ntia", "status": "skipped"},
            groups=None,
        )
    ]


@pytest.mark.django_db
def test_scheduled_retry_sends_nothing_yet(monkeypatch, mocker, sample_sbom):
    """A retry is not the end of the run: ``completed`` waits for the final attempt."""
    mocker.patch.object(tasks.run_assessment_task, "send_with_options")

    result, capture = _run(monkeypatch, mocker, sample_sbom.id, RetryLaterError("attestation not published"))

    assert result["status"] == "pending_retry"
    assert capture.call_args_list == []
