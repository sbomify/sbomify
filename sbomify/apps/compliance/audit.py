"""Audit logging for regulated CRA state changes.

CRA exports (Declaration of Conformity, technical documentation bundle)
are legally binding. Non-repudiation depends on a durable trail of who
changed what and when, particularly for:

- Scope-screening answers (they determine whether CRA applies at all).
- Step 1 classification (category, harmonised standard, support period).
- Finding status + justification changes on OSCAL controls.

Every mutation below becomes one event in the workspace's audit log, on the
plans that have one, and one INFO record. The log format is intentionally
structured (JSON-friendly ``extra`` dict) so a production pipeline can ship it
into an append-only audit store without having to parse prose messages.

Neither copies personal details or free text: such a field is named when it
changed, without its values.

The logger name ``sbomify.compliance.audit`` is reserved for this
purpose; configure it in ``LOGGING`` to route audit events to a
dedicated sink that is excluded from log rotation / retention windows
that would truncate the trail.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from sbomify.apps.audit.recorder import Target, record
from sbomify.apps.compliance.models import CRAAssessment
from sbomify.apps.core.models import User

_LOG = logging.getLogger("sbomify.compliance.audit")

#: Fields whose old and new values are recorded: fixed choices, flags and dates.
#: Any other field, a new one included, is recorded by name only.
_SHOWN = frozenset(
    {
        "authorized_rep_mandate_date",
        "conformity_assessment_procedure",
        "harmonised_standard_applied",
        "has_data_connection",
        "is_covered_by_other_legislation",
        "is_dual_use",
        "is_eu_established",
        "is_open_source_steward",
        "is_own_use_only",
        "is_radio_equipment",
        "is_testing_version",
        "product_category",
        "status",
        "support_period_end",
        "target_eu_markets",
        "update_frequency",
        "update_method",
    }
)


def _payload_json(payload: dict[str, Any]) -> str:
    """Serialise a payload for inclusion in the log message.

    The project's default logging formatter (``sbomify/settings.py``)
    only renders ``%(message)s`` — anything passed via ``extra=...``
    is captured on the ``LogRecord`` object but doesn't land in the
    rendered log line. For CRA non-repudiation we need the structured
    context to be durable regardless of which sink collects the logs,
    so we embed a JSON payload directly in the message while still
    populating ``extra`` so tests (and structured sinks that can read
    extras) can query individual fields.

    ``default=str`` lets us handle ``date`` / ``datetime`` / enum values
    from model deltas without separate serialisation plumbing.
    """
    return json.dumps(payload, default=str, sort_keys=True)


def _diff(before: dict[str, Any], after: dict[str, Any]) -> dict[str, Any]:
    """The fields that changed: ``delta`` with values, ``changed`` by name only. Empty if none did.

    Kept tiny so audit records don't duplicate unchanged fields — the
    delta is what a regulator asks about, not the full row.
    """
    moved = [key for key, value in after.items() if before.get(key) != value]
    diff = {
        "delta": {key: (before.get(key), after[key]) for key in moved if key in _SHOWN},
        "changed": [key for key in moved if key not in _SHOWN],
    }
    return {key: value for key, value in diff.items() if value}


def _emit(payload: dict[str, Any], *, user: User | None, target: Target) -> None:
    """Write one event to the log line and to the workspace's audit log."""
    event = payload["event"]
    _LOG.info("%s %s", event, _payload_json(payload), extra=payload)

    metadata = {key: value for key, value in payload.items() if key not in ("event", "user_id", "team_id")}
    if delta := metadata.pop("delta", None):
        metadata["changes"] = {name: {"from": old, "to": new} for name, (old, new) in delta.items()}
    metadata.update(metadata.pop("detail", {}))
    record(
        event,
        workspace=payload["team_id"],
        actor=user,
        target=target,
        metadata=json.loads(_payload_json(metadata)),
    )


def log_scope_screening_change(
    *,
    user: User | None,
    product_id: str,
    product_name: str,
    team_id: int,
    before: dict[str, Any],
    after: dict[str, Any],
) -> None:
    """Record a CRAScopeScreening write. ``before`` is ``{}`` on create."""
    diff = _diff(before, after)
    if not diff:
        return
    payload = {
        "event": "cra.scope_screening.write",
        "user_id": getattr(user, "id", None),
        "team_id": team_id,
        "product_id": product_id,
        **diff,
    }
    _emit(payload, user=user, target=Target("product", product_id, product_name))


def log_step_save(
    *,
    user: User | None,
    assessment: CRAAssessment,
    step: int,
    before: dict[str, Any],
    after: dict[str, Any],
) -> None:
    """Record a wizard-step save. ``delta`` carries only changed fields."""
    diff = _diff(before, after)
    if diff:
        log_assessment_event("cra.assessment.step_save", user=user, assessment=assessment, step=step, **diff)


def log_assessment_event(event: str, *, user: User | None, assessment: CRAAssessment, **detail: Any) -> None:
    """Record something done to an assessment. ``detail`` holds ids, choices and dates, no personal details."""
    payload = {
        "event": event,
        "user_id": getattr(user, "id", None),
        "team_id": assessment.team_id,
        "assessment_id": str(assessment.pk),
        **detail,
    }
    _emit(payload, user=user, target=Target("cra_assessment", str(assessment.pk), assessment.product.name))


def log_finding_update(
    *,
    user: User | None,
    team_id: int,
    assessment_id: str | None,
    finding_id: str,
    control_id: str,
    before: dict[str, Any],
    after: dict[str, Any],
) -> None:
    """Record an OSCALFinding status/notes/justification change."""
    diff = _diff(before, after)
    if not diff:
        return
    payload = {
        "event": "cra.finding.update",
        "user_id": getattr(user, "id", None),
        "team_id": team_id,
        "assessment_id": assessment_id,
        "finding_id": finding_id,
        "control_id": control_id,
        **diff,
    }
    _emit(payload, user=user, target=Target("cra_finding", finding_id, control_id))


def log_assessment_stale_transition(
    *,
    user: User | None,
    assessment: CRAAssessment,
    before_status: str,
    after_status: str,
    reason: str,
) -> None:
    """Record a CRAAssessment stale/unstale transition (issue #921).

    ``reason`` is the machine-readable trigger code (``scope_flipped_out``
    or ``scope_flipped_in``) so a regulator can correlate this event
    with the immediately preceding ``cra.scope_screening.write`` event
    when reconstructing why mutability changed.
    """
    if before_status == after_status:
        return
    log_assessment_event(
        "cra.assessment.stale_transition",
        user=user,
        assessment=assessment,
        before_status=before_status,
        after_status=after_status,
        reason=reason,
    )


def log_export_created(
    *,
    user: User | None,
    assessment: CRAAssessment,
    package_id: str,
    content_hash: str,
) -> None:
    """Record a built CRA bundle.

    ``content_hash`` is the SHA-256 of the ZIP bytes, so the trail binds a
    downloaded bundle to the state it was built from.
    """
    log_assessment_event(
        "cra.export.created", user=user, assessment=assessment, package_id=package_id, content_hash=content_hash
    )


def log_export_signed(
    *,
    user: User | None,
    assessment: CRAAssessment,
    package_id: str,
    content_hash: str,
    issuer: str,
) -> None:
    """Record a verified Sigstore signature attached to a CRA bundle.

    The package holds the identity that signed, which for a person is an email address.
    """
    log_assessment_event(
        "cra.export.signed",
        user=user,
        assessment=assessment,
        package_id=package_id,
        content_hash=content_hash,
        issuer=issuer,
    )


def log_cra_report_event(
    event: str,
    *,
    user: User | None,
    team_id: int,
    report_id: str,
    detail: dict[str, Any],
) -> None:
    """Record a CRA Article 14 report write: created, edited, filed or deleted."""
    payload = {
        "event": event,
        "user_id": getattr(user, "id", None),
        "team_id": team_id,
        "report_id": report_id,
        "detail": detail,
    }
    _emit(payload, user=user, target=Target("cra_report", report_id))
