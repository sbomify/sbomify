"""Acting on many reports at once, one report at a time.

Each report goes through the same service a single action uses, so the moves
table and the person-only rules hold exactly as they do one by one. A refusal
skips that report and says why; it never stops the rest.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

from sbomify.apps.core.services.results import ServiceResult

from . import services
from .models import SecurityReport

MAX_REPORTS = 100
ACTIONS = frozenset({"move", "confirm", "assign"})
# What a report id can look like. Anything else is not looked up at all.
_ID = re.compile(r"[A-Za-z0-9]{1,20}")


@dataclass(frozen=True)
class BulkOutcome:
    done: int
    # (report id, why it was skipped)
    skipped: list[tuple[str, str]]


def bulk_act(
    request: Any, team: Any, report_ids: list[str], action: str, *, to: str = "", user_id: int | None = None
) -> ServiceResult[BulkOutcome]:
    """Apply ``action`` to each report of ``team`` in ``report_ids``.

    Only this workspace's reports are acted on: an id from anywhere else is
    skipped as not found, even for someone who belongs to both workspaces.
    """
    if action not in ACTIONS:
        return ServiceResult.failure("Choose what to do with the selected reports.", 400)
    ids = list(dict.fromkeys(report_ids))
    if not ids:
        return ServiceResult.failure("Select at least one report.", 400)
    if len(report_ids) > MAX_REPORTS:
        return ServiceResult.failure(f"Select at most {MAX_REPORTS} reports at a time.", 400)
    looked_up = [report_id for report_id in ids if _ID.fullmatch(report_id)]
    here = set(SecurityReport.objects.filter(team=team, pk__in=looked_up).values_list("pk", flat=True))
    done, skipped = 0, []
    for report_id in ids:
        if report_id not in here:
            skipped.append((report_id, "Report not found."))
            continue
        if action == "move":
            result: ServiceResult[Any] = services.change_status(request, report_id, to)
        elif action == "confirm":
            result = services.confirm_proposal(request, report_id)
        else:
            result = services.assign(request, report_id, user_id)
        if result.ok:
            done += 1
        else:
            skipped.append((report_id, result.error or "Not changed."))
    return ServiceResult.success(BulkOutcome(done, skipped))
