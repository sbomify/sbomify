"""Changes an AI agent asks to make to a published advisory, held for a person.

An agent token may draft an advisory and keep editing the draft: nothing in a
draft reaches anyone until a person publishes it, and publishing is the review.
A published advisory is different. Its timeline, fields and product statuses
are what the Trust Center shows and the CSAF document carries, so an agent's
write to one would go out under the workspace's name with nobody having read
it. Here such a write becomes an :class:`AdvisoryProposal` instead.

Every kind of write an agent can make to an advisory has a proposal kind, so
the gate has no gaps: a new update, an edit to an earlier update, an edit to
the advisory's own fields, a product status change, and a product added.
Approving one runs the same service function a person's direct edit runs, so
there is still one implementation of each write and of the rules it enforces.
The events it writes are attributed to the agent's token and carry who
approved it, so the timeline says both.

What makes a proposal readable is the diff. Each one keeps the values it
would replace as they were when it was sent (``baseline``), and the review
shows those against what it proposes, plus a warning when someone has changed
the same thing since.
"""

from __future__ import annotations

from datetime import date
from typing import Any

from django.db import transaction
from django.db.models import Count, Q
from django.utils import timezone

from sbomify.apps.core.markdown_limits import NOTE_TOO_LONG, note_too_long
from sbomify.apps.core.models import Product, Release
from sbomify.apps.core.services.results import ServiceResult
from sbomify.apps.core.services.review_queue import locked, record_decision
from sbomify.apps.security_advisories.models import (
    AdvisoryProductStatus,
    AdvisoryProposal,
    SecurityAdvisory,
    Severity,
)
from sbomify.apps.security_advisories.services import advisories as advisory_service
from sbomify.apps.security_advisories.services.advisories import (
    PRODUCT_STATUS_FIELDS,
    REMEDIATION_META,
    display_date,
)

Kind = AdvisoryProposal.Kind

# The advisory fields an edit proposal may carry, and how the review names them.
ADVISORY_FIELDS: dict[str, str] = {
    "title": "Title",
    "summary": "Summary",
    "description": "Description",
    "severity": "Severity",
    "cvss": "CVSS",
}

EDITABLE_ADVISORY_FIELDS = frozenset({"title", "summary", "description", "severity", "cvss_score", "cvss_vector"})

STATUS_FIELD_LABELS: dict[str, str] = {
    "status": "Status",
    "justification": "Why it is not affected",
    "response": "Response",
    "impact_statement": "Impact",
    "action_statement": "What users should do",
    "recommended_version": "Recommended version",
    "recommended_release_id": "Recommended release",
    "applies_to": "Applies to",
    "introduced_version": "Affected from",
    "fixed_version": "Fixed in",
    "fixed_release_id": "Fixed in release",
}

KIND_META: dict[str, dict[str, str]] = {
    Kind.POST_UPDATE: {"label": "New update", "icon": "fas fa-comment-dots"},
    Kind.EDIT_UPDATE: {"label": "Edit to an update", "icon": "fas fa-pen"},
    Kind.EDIT_ADVISORY: {"label": "Edit to the advisory", "icon": "fas fa-file-pen"},
    Kind.PRODUCT_STATUS: {"label": "Product status", "icon": "fas fa-cube"},
    Kind.ADD_PRODUCT: {"label": "Product added", "icon": "fas fa-cubes"},
}

OUTCOME_VARIANTS: dict[str, str] = {
    AdvisoryProposal.Status.PENDING: "warning",
    AdvisoryProposal.Status.APPROVED: "success",
    AdvisoryProposal.Status.REJECTED: "danger",
    AdvisoryProposal.Status.SUPERSEDED: "secondary",
}

Reason = AdvisoryProposal.RejectionReason

# Each rejection reason, with what an agent should do about it. The reviewer
# picks the reason from these hints; the agent reads the same words back as
# next_step, so the two sides cannot drift apart.
REJECTION_REASONS: dict[str, dict[str, str]] = {
    Reason.INACCURATE: {
        "label": "Not accurate",
        "hint": "It gets a fact wrong.",
        "next_step": "Check the facts named in the note, then send a corrected change.",
    },
    Reason.PREMATURE: {
        "label": "Too early",
        "hint": "Right, but not yet.",
        "next_step": "Wait until what the note describes has happened, then send it again.",
    },
    Reason.WORDING: {
        "label": "Needs rewording",
        "hint": "The substance is right, the words are not.",
        "next_step": "Keep the substance, reword it as the note asks, then send it again.",
    },
    Reason.DUPLICATE: {
        "label": "Already covered",
        "hint": "The advisory already says this.",
        "next_step": "Do not send this change again.",
    },
    Reason.OTHER: {
        "label": "Something else",
        "hint": "The note explains.",
        "next_step": "Read the note before sending anything similar.",
    },
}

# Past this, decided proposals fold into the history count.
RECENT_DECIDED = 10

# Above this many characters a value is long text, which the review shows as
# a block rather than inline.
_LONG_VALUE = 80


def _field_key(field: str) -> str:
    """The reviewed field a payload key belongs to: score and vector are one CVSS."""
    return "cvss" if field.startswith("cvss") else field


def _listed(words: list[str]) -> str:
    if len(words) < 2:
        return "".join(words)
    return ", ".join(words[:-1]) + " and " + words[-1]


def needs_approval(advisory: SecurityAdvisory, channel: str) -> bool:
    """Whether a write from ``channel`` to ``advisory`` must wait for a person.

    Only an AI agent's, and only once the advisory has been published: a draft
    is the agent's to shape, since publishing it is the approval.
    """
    return channel == "agent" and advisory.status != SecurityAdvisory.Status.DRAFT


def find_advisory(team: Any, advisory_id: str) -> SecurityAdvisory | None:
    return SecurityAdvisory.objects.filter(team=team).filter(Q(id=advisory_id) | Q(tracking_id=advisory_id)).first()


class _Invalid(Exception):
    def __init__(self, message: str, status_code: int = 400) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code


def _choice_label(choices: Any, value: Any) -> str:
    if not value:
        return ""
    try:
        return str(choices(value).label)
    except ValueError:
        return str(value)


def _release_label(team_id: Any, release_id: Any) -> str:
    if not release_id:
        return ""
    # The id is whatever the sender wrote: only the workspace's own releases are named.
    release = Release.objects.filter(pk=release_id, product__team_id=team_id).first()
    return release.name if release else str(release_id)


def _status_value_label(team_id: Any, field: str, value: Any) -> str:
    if field == "status":
        return _choice_label(AdvisoryProductStatus.Status, value)
    if field == "justification":
        return _choice_label(AdvisoryProductStatus.Justification, value)
    if field == "response":
        return _choice_label(AdvisoryProductStatus.Response, value)
    if field in ("fixed_release_id", "recommended_release_id"):
        return _release_label(team_id, value)
    return str(value or "")


def _cvss_text(score: Any, vector: Any) -> str:
    if score in (None, ""):
        return ""
    return f"{score} ({vector})" if vector else str(score)


def _advisory_values(advisory_id: str, team: Any) -> dict[str, str]:
    """The advisory's own fields as an edit proposal compares them."""
    projection = advisory_service.get_advisory(team, advisory_id).value or {}
    return {
        "title": projection.get("title", ""),
        "summary": projection.get("summary", ""),
        "description": projection.get("description", ""),
        "severity": projection.get("severity", ""),
        "cvss": _cvss_text(projection.get("cvss_score"), projection.get("cvss_vector", "")),
    }


def _status_link(advisory: SecurityAdvisory, payload: dict[str, Any]) -> tuple[list[AdvisoryProductStatus], str]:
    """The rows a product status proposal edits, and the product's name."""
    rows = AdvisoryProductStatus.objects.select_related(
        "vulnerability", "advisory_product__product", "advisory_component__component"
    ).filter(vulnerability__advisory=advisory)
    if status_id := payload.get("status_id"):
        rows = rows.filter(pk=status_id)
    else:
        product_id = payload.get("product_id", "")
        link = advisory.products.filter(Q(product_id=product_id) | Q(id=product_id)).first()
        if link is None:
            raise _Invalid("This advisory does not name that product.", 404)
        rows = rows.filter(advisory_product=link)
        if vulnerability_id := payload.get("vulnerability_id"):
            rows = rows.filter(vulnerability_id=vulnerability_id)
        if payload.get("applies_to") is not None:
            rows = advisory_service.on_line(rows, payload["applies_to"])
        elif problem := advisory_service.line_choice_problem(link, list(rows)):
            raise _Invalid(problem, 409)
    found = list(rows.order_by("created_at"))
    if not found:
        raise _Invalid("Product status not found", 404)
    return found, advisory_service.status_subject(found[0])


def _status_values(row: AdvisoryProductStatus) -> dict[str, str]:
    snapshot = advisory_service._status_snapshot(row)
    snapshot["fixed_release_id"] = ""
    snapshot["recommended_release_id"] = row.recommended_release.name if row.recommended_release else ""
    return snapshot


def _status_baseline(rows: list[AdvisoryProductStatus], changes: dict[str, Any]) -> dict[str, Any]:
    """Keep every affected vulnerability's values, including the target row ids."""
    snapshots: list[dict[str, Any]] = []
    for row in rows:
        values = _status_values(row)
        snapshots.append(
            {
                "id": row.id,
                "vulnerability": str(row.vulnerability),
                "values": {key: values.get(key, "") for key in changes},
            }
        )
    return {
        "rows": len(rows),
        **snapshots[0]["values"],
        "status_rows": snapshots,
    }


def _prepared(team: Any, advisory: SecurityAdvisory, kind: str, payload: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Check a proposal before it is queued, returning its target and baseline.

    The checks are the ones the agent can act on now: an unknown field, an
    update that does not exist, a note left blank. Everything else, the
    publication rules included, is left to the write itself at approval,
    which is where the advisory's state at that moment is known.
    """
    if kind in (Kind.POST_UPDATE, Kind.EDIT_UPDATE) and note_too_long(payload.get("note") or ""):
        raise _Invalid(NOTE_TOO_LONG)
    if kind == Kind.POST_UPDATE:
        update_kind = (payload.get("kind") or "").strip()
        note = (payload.get("note") or "").strip()
        if update_kind == "update":
            if not note:
                raise _Invalid("An update needs a note.")
        elif update_kind not in SecurityAdvisory.RemediationStatus.values:
            raise _Invalid("Unknown update type.")
        elif update_kind == advisory.remediation_status:
            label = REMEDIATION_META.get(update_kind, {}).get("label", update_kind)
            raise _Invalid(f"The advisory is already {label}.")
        if (occurred_on := payload.get("occurred_on")) and date.fromisoformat(occurred_on) > timezone.localdate():
            raise _Invalid("The date cannot be in the future.")
        return "", {"remediation_status": advisory.remediation_status}

    if kind == Kind.EDIT_UPDATE:
        event, current = advisory_service.current_message(advisory, payload.get("event_id", ""))
        if event is None:
            raise _Invalid("Update not found", 404)
        note = (payload.get("note") or "").strip()
        if not note:
            raise _Invalid("An update needs a note.")
        if note == current:
            raise _Invalid("That is what the update already says.")
        return f"event:{event.id}", {"note": current, "event_kind": event.event_type}

    if kind == Kind.EDIT_ADVISORY:
        fields = payload.get("fields") or {}
        if not fields:
            raise _Invalid("Nothing to change.")
        if unknown := sorted(set(fields) - EDITABLE_ADVISORY_FIELDS):
            raise _Invalid(f"Unknown field: {', '.join(unknown)}.")
        if "title" in fields and not str(fields["title"] or "").strip():
            raise _Invalid("An advisory needs a title.")
        if (severity := fields.get("severity")) and severity not in Severity.values:
            raise _Invalid("Unknown severity.")
        values = _advisory_values(advisory.id, team)
        keys = sorted({_field_key(key) for key in fields})
        return "fields:" + ",".join(keys), {key: values[key] for key in keys}

    if kind == Kind.PRODUCT_STATUS:
        changes = payload.get("changes") or {}
        if not changes:
            raise _Invalid("Nothing to change.")
        if unknown := sorted(set(changes) - PRODUCT_STATUS_FIELDS):
            raise _Invalid(f"Unknown field: {', '.join(unknown)}.")
        rows, subject = _status_link(advisory, payload)
        target = (
            f"status:{payload['status_id']}"
            if payload.get("status_id")
            else (f"product:{payload.get('product_id')}:{payload.get('vulnerability_id') or ''}")
        )
        # Keyed on the line the rows resolve to, so a blank selector and none,
        # which pick the same whole-product rows, are one change.
        if not payload.get("status_id") and (line := rows[0].applies_to.lower()):
            target += f":{line}"
        return target, {"subject": subject, **_status_baseline(rows, changes)}

    if kind == Kind.ADD_PRODUCT:
        product = Product.objects.filter(id=payload.get("product_id", ""), team=team).first()
        if product is None:
            raise _Invalid("Product not found", 404)
        if unknown := sorted(set(payload.get("changes") or {}) - PRODUCT_STATUS_FIELDS):
            raise _Invalid(f"Unknown field: {', '.join(unknown)}.")
        release_ids = list(dict.fromkeys(payload.get("release_ids") or []))
        if Release.objects.filter(id__in=release_ids, product=product).count() != len(release_ids):
            raise _Invalid("Release not found", 404)
        line = str((payload.get("changes") or {}).get("applies_to") or "").strip()
        if problem := advisory_service.missing_line_problem(advisory.products.filter(product=product).first(), line):
            raise _Invalid(problem, 409)
        listed = advisory_service.on_line(
            AdvisoryProductStatus.objects.filter(vulnerability__advisory=advisory, advisory_product__product=product),
            line,
        ).exists()
        # Keyed on the line too: two lines of one product are two changes, and
        # one must not supersede the other while both wait for a person.
        target = f"add:{product.id}" + (f":{line.lower()}" if line else "")
        return target, {"product": f"{product.name} ({line})" if line else product.name, "listed": listed}

    raise _Invalid("Unknown change.")


@transaction.atomic
def submit_proposal(
    team: Any,
    user: Any,
    advisory_id: str,
    *,
    kind: str,
    payload: dict[str, Any],
    context: str = "",
    via: dict[str, str] | None = None,
    token: Any = None,
) -> ServiceResult[AdvisoryProposal]:
    """Queue a change for review instead of applying it.

    A pending proposal from the same token that changes the same thing (the
    same update, product or set of fields) is replaced: an agent that runs on
    a schedule resubmits, and a reviewer should read its latest answer once.
    """
    advisory = advisory_service._locked_advisory(team, advisory_id)
    if advisory is None:
        return ServiceResult.failure("Advisory not found", status_code=404)
    if advisory.status == SecurityAdvisory.Status.WITHDRAWN:
        return ServiceResult.failure("This advisory has been withdrawn, so it is final.", status_code=409)
    try:
        target, baseline = _prepared(team, advisory, kind, payload)
    except _Invalid as invalid:
        return ServiceResult.failure(invalid.message, status_code=invalid.status_code)

    via = via or {}
    if target:
        same_sender = Q(submitted_token=token) if token is not None else Q(submitted_by=user, submitted_token=None)
        advisory.proposals.filter(same_sender, kind=kind, target=target, status=AdvisoryProposal.Status.PENDING).update(
            status=AdvisoryProposal.Status.SUPERSEDED, decided_at=timezone.now()
        )

    proposal = AdvisoryProposal.objects.create(
        team=team,
        advisory=advisory,
        kind=kind,
        target=target,
        payload=payload,
        baseline=baseline,
        context=(context or "").strip(),
        channel=via.get("channel", "agent"),
        submitted_by=user,
        submitted_token=token,
        submitted_token_description=getattr(token, "description", "") or "",
    )
    advisory_service._announce(team, advisory.id, "proposed")
    return ServiceResult.success(proposal)


def _apply(team: Any, proposal: AdvisoryProposal, via: dict[str, str]) -> ServiceResult[str]:
    """Run the write the proposal holds, through the service a person's edit uses."""
    advisory_id = proposal.advisory_id
    actor = proposal.submitted_by
    payload = proposal.payload or {}

    if proposal.kind == Kind.POST_UPDATE:
        occurred_on = payload.get("occurred_on")
        return advisory_service.post_update(
            team,
            actor,
            advisory_id,
            kind=payload.get("kind", ""),
            note=payload.get("note", ""),
            occurred_on=date.fromisoformat(occurred_on) if occurred_on else None,
            via=via,
        )
    if proposal.kind == Kind.EDIT_UPDATE:
        return advisory_service.edit_message(
            team, actor, advisory_id, payload.get("event_id", ""), note=payload.get("note", ""), via=via
        )
    if proposal.kind == Kind.EDIT_ADVISORY:
        fields = payload.get("fields") or {}
        stored = advisory_service.get_advisory(team, advisory_id).value or {}
        cvss_score = cvss_vector = None
        if "cvss_score" in fields or "cvss_vector" in fields:
            score = fields.get("cvss_score", stored.get("cvss_score"))
            cvss_score = "" if score is None else str(score)
            if "cvss_vector" in fields:
                cvss_vector = fields["cvss_vector"] or ""
            else:
                cvss_vector = (stored.get("cvss_vector") or "") if score is not None else ""
        return advisory_service.update_advisory(
            team,
            actor,
            advisory_id,
            title=fields.get("title") or stored.get("title", ""),
            severity=(fields["severity"] or "") if "severity" in fields else None,
            description=(fields["description"] or "") if "description" in fields else stored.get("description", ""),
            summary=(fields["summary"] or "") if "summary" in fields else None,
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            via=via,
        )
    if proposal.kind == Kind.PRODUCT_STATUS:
        changes = payload.get("changes") or {}
        if status_id := payload.get("status_id"):
            return advisory_service.update_product_status(team, actor, advisory_id, status_id, changes=changes, via=via)
        return advisory_service.update_product_statuses(
            team,
            actor,
            advisory_id,
            payload.get("product_id", ""),
            changes=changes,
            vulnerability_id=payload.get("vulnerability_id") or None,
            applies_to=payload.get("applies_to"),
            via=via,
        )
    if proposal.kind == Kind.ADD_PRODUCT:
        product = Product.objects.filter(id=payload.get("product_id", ""), team=team).first()
        if product is None:
            return ServiceResult.failure("The product has been deleted since this was sent.", status_code=409)
        releases = list(Release.objects.filter(id__in=payload.get("release_ids") or [], product=product))
        return advisory_service.add_advisory_product(
            team,
            actor,
            advisory_id,
            product=product,
            affected_releases=releases,
            changes=payload.get("changes") or {},
            via=via,
        )
    return ServiceResult.failure("Unknown change.", status_code=400)


def _locked_pending(team: Any, advisory_id: str, proposal_id: str) -> AdvisoryProposal | ServiceResult[Any]:
    # The advisory first, as every write that touches both does, so a decision and a withdrawal cannot deadlock.
    advisory = advisory_service._locked_advisory(team, advisory_id)
    proposal = (
        locked(
            AdvisoryProposal.objects.filter(team=team, advisory=advisory).select_related(
                "submitted_by", "submitted_token"
            ),
            proposal_id,
        )
        if advisory is not None
        else None
    )
    if proposal is None:
        return ServiceResult.failure("Proposed change not found", status_code=404)
    if proposal.status != AdvisoryProposal.Status.PENDING:
        return ServiceResult.failure(
            f"This change has already been decided: {proposal.get_status_display().lower()}.", status_code=409
        )
    return proposal


@transaction.atomic
def approve_proposal(
    team: Any, user: Any, advisory_id: str, proposal_id: str, *, note: str | None = None, decision_note: str = ""
) -> ServiceResult[AdvisoryProposal]:
    """Apply a proposed change, optionally with the reviewer's own wording.

    ``note`` replaces the proposed text of a new or edited update, so a
    reviewer can fix a sentence instead of rejecting the whole change. If the
    write is refused, say because the advisory has moved on since, the
    proposal stays pending with nothing applied, and the reason comes back.
    """
    found = _locked_pending(team, advisory_id, proposal_id)
    if isinstance(found, ServiceResult):
        return found
    proposal = found

    revised = False
    if note is not None and proposal.kind in (Kind.POST_UPDATE, Kind.EDIT_UPDATE):
        note = note.strip()
        if note != (proposal.payload.get("note") or "").strip():
            proposal.payload = {**proposal.payload, "note": note, "proposed_note": proposal.payload.get("note", "")}
            revised = True

    via = {
        "channel": proposal.channel,
        "token_id": str(proposal.submitted_token_id or ""),
        "proposal_id": proposal.id,
        "approved_by": advisory_service._actor_name(user),
    }
    with transaction.atomic():
        applied = _apply(team, proposal, via)
        if not applied.ok:
            transaction.set_rollback(True)
    if not applied.ok:
        return ServiceResult.failure(applied.error or "Change not applied.", status_code=applied.status_code or 400)

    proposal.revised = revised
    record_decision(
        proposal,
        AdvisoryProposal.Status.APPROVED,
        user=user,
        note=(decision_note or "").strip(),
        also=["payload", "revised"],
    )
    advisory_service._announce(team, proposal.advisory_id, "proposal_decided")
    return ServiceResult.success(proposal)


@transaction.atomic
def reject_proposal(
    team: Any, user: Any, advisory_id: str, proposal_id: str, *, reason: str = "", decision_note: str = ""
) -> ServiceResult[AdvisoryProposal]:
    """Turn a proposed change down. Nothing on the advisory changes.

    A rejection is feedback for the agent, so it needs both halves: the
    reason, which says what to do next and is a value an agent can branch on,
    and a note with the specifics. A bare "no" teaches an agent on a schedule
    nothing, and it sends the same change again on its next run.
    """
    reason = (reason or "").strip()
    note = (decision_note or "").strip()
    if reason not in AdvisoryProposal.RejectionReason.values:
        return ServiceResult.failure("Choose why you are rejecting it.", status_code=400)
    if not note:
        return ServiceResult.failure("Tell the agent what was wrong, so it can do better next time.", status_code=400)
    found = _locked_pending(team, advisory_id, proposal_id)
    if isinstance(found, ServiceResult):
        return found
    proposal = found
    proposal.rejection_reason = reason
    record_decision(proposal, AdvisoryProposal.Status.REJECTED, user=user, note=note, also=["rejection_reason"])
    advisory_service._announce(team, proposal.advisory_id, "proposal_decided")
    return ServiceResult.success(proposal)


def _person(user: Any) -> str:
    if user is None:
        return "A former member"
    return str(user.get_full_name() or user.email or user.username)


def _change(label: str, before: Any, after: Any) -> dict[str, Any]:
    before, after = str(before or ""), str(after or "")
    return {
        "label": label,
        "before": before,
        "after": after,
        "long": len(before) > _LONG_VALUE or len(after) > _LONG_VALUE or "\n" in before + after,
    }


def _changes(proposal: AdvisoryProposal, baseline: dict[str, Any]) -> list[dict[str, Any]]:
    """Each value the proposal changes, before and after, worded for a reader."""
    payload = proposal.payload or {}
    if proposal.kind == Kind.POST_UPDATE and payload.get("occurred_on"):
        return [_change("When it happened (UTC)", "On approval", payload["occurred_on"])]
    if proposal.kind == Kind.EDIT_UPDATE:
        return [_change("Update", baseline.get("note"), payload.get("note"))]
    if proposal.kind == Kind.EDIT_ADVISORY:
        fields = payload.get("fields") or {}
        rows = []
        for key, label in ADVISORY_FIELDS.items():
            if key == "cvss":
                if "cvss_score" in fields or "cvss_vector" in fields:
                    rows.append(
                        _change(
                            label, baseline.get("cvss"), _cvss_text(fields.get("cvss_score"), fields.get("cvss_vector"))
                        )
                    )
            elif key in fields:
                after = fields[key]
                if key == "severity":
                    after = str(after or "").title()
                    rows.append(_change(label, str(baseline.get(key) or "").title(), after))
                else:
                    rows.append(_change(label, baseline.get(key), after))
        return rows
    if proposal.kind == Kind.PRODUCT_STATUS and (status_rows := baseline.get("status_rows")):
        changes = payload.get("changes") or {}
        return [
            _change(
                f"{row['vulnerability']}: {STATUS_FIELD_LABELS.get(key, key)}"
                if len(status_rows) > 1
                else STATUS_FIELD_LABELS.get(key, key),
                row["values"].get(key, ""),
                _status_value_label(proposal.team_id, key, value),
            )
            for row in status_rows
            for key, value in changes.items()
        ]
    if proposal.kind in (Kind.PRODUCT_STATUS, Kind.ADD_PRODUCT):
        changes = payload.get("changes") or {}
        return [
            _change(
                STATUS_FIELD_LABELS.get(key, key),
                baseline.get(key, ""),
                _status_value_label(proposal.team_id, key, value),
            )
            for key, value in changes.items()
        ]
    return []


def _current(proposal: AdvisoryProposal, advisory: SecurityAdvisory, team: Any) -> dict[str, Any] | None:
    """What the values the proposal changes hold now, keyed like its baseline.

    None when nothing it changes can have moved: a new update, or a product
    added. A pending proposal is diffed against this rather than the baseline,
    so "Now" is what approving actually replaces.
    """
    baseline = proposal.baseline or {}
    payload = proposal.payload or {}
    if proposal.kind == Kind.POST_UPDATE:
        if payload.get("kind") == "update":
            return None
        return {"remediation_status": advisory.remediation_status}
    if proposal.kind == Kind.EDIT_UPDATE:
        _event, note = advisory_service.current_message(advisory, payload.get("event_id", ""))
        return {**baseline, "note": note}
    if proposal.kind == Kind.EDIT_ADVISORY:
        values = _advisory_values(advisory.id, team)
        return {key: values.get(key, "") for key in baseline}
    if proposal.kind == Kind.PRODUCT_STATUS:
        try:
            rows, _subject = _status_link(advisory, payload)
        except _Invalid:
            return {}
        return {**baseline, **_status_baseline(rows, payload.get("changes") or {})}
    return None


def _is_stale(proposal: AdvisoryProposal, current: dict[str, Any] | None) -> bool:
    """Whether something the proposal changes has moved since it was sent.

    Approval still applies what was proposed; this is so the reviewer knows
    they are not only reading the agent's change but overwriting a newer one.
    """
    if current is None:
        return False
    baseline = proposal.baseline or {}
    return any(baseline.get(key) != value for key, value in current.items()) or not current


def _previous_rejection(proposal: AdvisoryProposal) -> dict[str, str] | None:
    """The last time a person turned down the same change from the same sender.

    An agent that was told "no, because" and sends again should be read with
    that in mind, so the reviewer sees the earlier reason on the new card and
    can check whether the agent took it.
    """
    if not proposal.target:
        return None
    sender = (
        Q(submitted_token_id=proposal.submitted_token_id)
        if proposal.submitted_token_id
        else Q(submitted_by_id=proposal.submitted_by_id)
    )
    earlier = (
        AdvisoryProposal.objects.filter(
            sender,
            advisory_id=proposal.advisory_id,
            kind=proposal.kind,
            target=proposal.target,
            status=AdvisoryProposal.Status.REJECTED,
            submitted_at__lt=proposal.submitted_at,
        )
        .order_by("-decided_at")
        .first()
    )
    if earlier is None:
        return None
    return {
        "label": REJECTION_REASONS.get(earlier.rejection_reason, {}).get("label", "Rejected"),
        "note": earlier.decision_note,
        "decided_display": display_date(earlier.decided_at) if earlier.decided_at else "",
    }


def proposal_row(
    proposal: AdvisoryProposal, advisory: SecurityAdvisory | None = None, team: Any = None
) -> dict[str, Any]:
    """Everything the review shows for one proposal."""
    payload = proposal.payload or {}
    baseline = proposal.baseline or {}
    meta = KIND_META.get(proposal.kind, {"label": proposal.get_kind_display(), "icon": "fas fa-pen"})
    pending = proposal.status == AdvisoryProposal.Status.PENDING
    current = _current(proposal, advisory, team) if pending and advisory is not None else None
    reason_meta = REJECTION_REASONS.get(proposal.rejection_reason, {}) if proposal.rejection_reason else {}

    update_kind = payload.get("kind", "") if proposal.kind == Kind.POST_UPDATE else ""
    moves_to = REMEDIATION_META.get(update_kind) if update_kind and update_kind != "update" else None
    subject = baseline.get("subject") or baseline.get("product") or ""
    if proposal.kind == Kind.POST_UPDATE:
        headline = f"Move the status to {moves_to['label']}" if moves_to else "Post an update"
    elif proposal.kind == Kind.EDIT_UPDATE:
        headline = "Reword an update"
    elif proposal.kind == Kind.EDIT_ADVISORY:
        labels = [
            ADVISORY_FIELDS[key]
            for key in ADVISORY_FIELDS
            if key in {_field_key(f) for f in payload.get("fields") or {}}
        ]
        headline = "Change the " + _listed([label if label == "CVSS" else label.lower() for label in labels])
    elif proposal.kind == Kind.PRODUCT_STATUS:
        headline = f"Change the status of {subject}"
    else:
        headline = f"Add {subject}" if not baseline.get("listed") else f"Add releases to {subject}"

    releases = []
    if proposal.kind == Kind.ADD_PRODUCT and (release_ids := payload.get("release_ids")):
        releases = list(Release.objects.filter(id__in=release_ids).values_list("name", flat=True))

    return {
        "id": proposal.id,
        "kind": proposal.kind,
        "kind_label": meta["label"],
        "icon": meta["icon"],
        "headline": headline,
        "status": proposal.status,
        "status_label": proposal.get_status_display(),
        "status_variant": OUTCOME_VARIANTS.get(proposal.status, "secondary"),
        "is_pending": pending,
        "from_agent": proposal.channel == "agent",
        "submitted_by": _person(proposal.submitted_by),
        "submitted_via": proposal.submitted_token_description,
        "submitted_at": proposal.submitted_at,
        "submitted_display": display_date(proposal.submitted_at),
        "context": proposal.context,
        # A new update: its text, and the state it moves the advisory to.
        "note": payload.get("note", ""),
        "proposed_note": payload.get("proposed_note", ""),
        "moves_to": moves_to,
        "update_kind": update_kind,
        "occurred_on": payload.get("occurred_on"),
        # An edit to an update: which one, so the timeline can show it in place.
        "event_id": payload.get("event_id", ""),
        "changes": _changes(proposal, current if current is not None else baseline),
        "releases": releases,
        "is_text": proposal.kind in (Kind.POST_UPDATE, Kind.EDIT_UPDATE),
        "is_stale": _is_stale(proposal, current),
        "decided_by": _person(proposal.decided_by) if proposal.decided_at and proposal.decided_by_id else "",
        "decided_at": proposal.decided_at,
        "decided_display": display_date(proposal.decided_at) if proposal.decided_at else "",
        "decision_note": proposal.decision_note,
        "rejection_reason": proposal.rejection_reason,
        "rejection_label": reason_meta.get("label", ""),
        "next_step": reason_meta.get("next_step", ""),
        "revised": proposal.revised,
        "previous_rejection": _previous_rejection(proposal) if pending else None,
    }


def advisory_proposals(team: Any, advisory_id: str) -> ServiceResult[dict[str, Any]]:
    """The review for one advisory: what is waiting, and what was decided lately."""
    advisory = find_advisory(team, advisory_id)
    if advisory is None:
        return ServiceResult.failure("Advisory not found", status_code=404)
    rows = advisory.proposals.select_related("submitted_by", "decided_by")
    pending = [
        proposal_row(p, advisory, team)
        for p in rows.filter(status=AdvisoryProposal.Status.PENDING).order_by("submitted_at")
    ]
    decided_qs = rows.exclude(status=AdvisoryProposal.Status.PENDING).order_by("-decided_at", "-submitted_at")
    decided_total = decided_qs.count()
    decided = [proposal_row(p) for p in decided_qs[:RECENT_DECIDED]]
    return ServiceResult.success(
        {
            "pending": pending,
            "pending_count": len(pending),
            "pending_updates": [p for p in pending if p["kind"] == Kind.POST_UPDATE],
            "pending_edits": {p["event_id"]: p for p in pending if p["kind"] == Kind.EDIT_UPDATE},
            "pending_record": [p for p in pending if p["kind"] not in (Kind.POST_UPDATE, Kind.EDIT_UPDATE)],
            "decided": decided,
            "decided_total": decided_total,
            "stale_count": sum(1 for p in pending if p["is_stale"]),
            "rejection_reasons": [{"value": value, **meta} for value, meta in REJECTION_REASONS.items()],
        }
    )


def get_proposal(team: Any, advisory_id: str, proposal_id: str) -> ServiceResult[dict[str, Any]]:
    advisory = find_advisory(team, advisory_id)
    proposal = (
        advisory.proposals.select_related("submitted_by", "decided_by").filter(pk=proposal_id).first()
        if advisory is not None
        else None
    )
    if proposal is None:
        return ServiceResult.failure("Proposed change not found", status_code=404)
    return ServiceResult.success(proposal_row(proposal, advisory, team))


def sent_proposals(
    team: Any, *, token: Any = None, user: Any = None, status: str = "", since: Any = None, limit: int = 100
) -> list[dict[str, Any]]:
    """What one sender proposed across the workspace, newest decision first.

    The feedback channel for an agent on a schedule: one call returns every
    decision on its changes, rejections with their reason and next step
    included, without knowing in advance which advisories it touched.
    """
    from sbomify.apps.access_tokens.models import AccessToken

    rows = AdvisoryProposal.objects.filter(team=team).select_related("submitted_by", "decided_by", "advisory")
    # A credential with no token row (an MCP OAuth session) reads its person's own, as a session does.
    rows = rows.filter(submitted_token=token) if isinstance(token, AccessToken) else rows.filter(submitted_by=user)
    if status:
        rows = rows.filter(status=status)
    if since is not None:
        rows = rows.filter(Q(decided_at__gte=since) | Q(decided_at__isnull=True, submitted_at__gte=since))
    rows = rows.order_by("-decided_at", "-submitted_at")[:limit]
    return [{**proposal_row(p), "advisory_id": p.advisory_id} for p in rows]


def pending_counts(team: Any) -> dict[str, int]:
    """How many changes wait for review on each of the workspace's advisories."""
    rows = (
        AdvisoryProposal.objects.filter(team=team, status=AdvisoryProposal.Status.PENDING)
        .values("advisory_id")
        .annotate(n=Count("id"))
    )
    return {row["advisory_id"]: row["n"] for row in rows}
