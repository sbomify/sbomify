"""Scan events count the runs people cause, not the scheduler's background refresh.

Where a scheduler runs, its refreshes of the vulnerability scanners made up
nearly all of the vulnerability_scan:* events, burying the uploads, re-runs and
dependency changes that the assessment-runs insight is there to show.
"""

from __future__ import annotations

from typing import Any
from unittest.mock import patch

import pytest

from sbomify.apps.plugins.models import AssessmentRun
from sbomify.apps.plugins.orchestrator import PluginOrchestrator
from sbomify.apps.plugins.sdk.enums import RunReason
from sbomify.apps.plugins.tasks import enqueue_assessment
from sbomify.apps.plugins.tests.test_assessment_coverage import (  # noqa: F401
    NTIA,
    billing_off,
    plugins,
)
from sbomify.apps.sboms.models import SBOM

pytestmark = pytest.mark.django_db

REASONS = pytest.mark.parametrize(
    ("reason", "sent"),
    [(RunReason.ON_UPLOAD, True), (RunReason.DEPENDENCY_CHANGED, True), (RunReason.SCHEDULED_REFRESH, False)],
)


def _events(mock_capture: Any) -> list[str]:
    return [call.args[1] for call in mock_capture.call_args_list]


@REASONS
def test_a_scan_is_announced_unless_the_scheduler_started_it(
    sample_sbom: SBOM,
    plugins: Any,  # noqa: F811
    billing_off: Any,  # noqa: F811
    mocker: Any,
    django_capture_on_commit_callbacks: Any,
    reason: RunReason,
    sent: bool,
) -> None:
    mocker.patch("sbomify.apps.plugins.tasks.run_assessment_task.send_with_options")

    with (
        patch("sbomify.apps.core.posthog_service.capture") as capture,
        django_capture_on_commit_callbacks(execute=True),
    ):
        enqueue_assessment(sbom_id=sample_sbom.id, plugin_name=NTIA, run_reason=reason)

    assert ("vulnerability_scan:initiated" in _events(capture)) is sent


@REASONS
def test_a_finished_scan_is_reported_unless_the_scheduler_started_it(
    sample_sbom: SBOM, monkeypatch: Any, reason: RunReason, sent: bool
) -> None:
    from sbomify.apps.plugins import tasks

    run = AssessmentRun.objects.create(
        sbom=sample_sbom,
        plugin_name="osv",
        plugin_version="1.0",
        category="security",
        status="completed",
        plugin_config_hash="a" * 64,
        run_reason=reason.value,
        result={"findings": []},
    )
    monkeypatch.setattr(PluginOrchestrator, "run_assessment_by_name", lambda *args, **kwargs: run)

    with patch.object(tasks, "broadcast_to_workspace"), patch("sbomify.apps.core.posthog_service.capture") as capture:
        tasks.run_assessment_task.fn(sbom_id=sample_sbom.id, plugin_name="osv", run_reason=reason.value)

    assert ("vulnerability_scan:completed" in _events(capture)) is sent
