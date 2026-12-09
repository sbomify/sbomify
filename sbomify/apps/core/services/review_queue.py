"""The two steps every review queue repeats: the lock a decision takes, and the record it leaves.

A review queue holds what an agent or a person sent until someone allowed to
decide approves or rejects it: VEX submissions and advisory proposals today.
Each queue keeps its own rules, messages and side effects. These helpers are
only the parts they all share.
"""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from django.db import models
from django.utils import timezone


def locked[M: models.Model](queryset: models.QuerySet[M], pk: Any) -> M | None:
    """The row ``pk`` in ``queryset``, locked until the transaction ends, or None.

    The lock names the row itself. Without ``of=("self",)`` a ``select_related``
    join locks every joined row too, and Postgres refuses ``FOR UPDATE`` on the
    nullable side of an outer join. Two reviewers deciding the same row are kept
    apart by filtering the queryset to the states a decision may start from, or
    by checking the state once the lock is held.
    """
    return queryset.select_for_update(of=("self",)).filter(pk=pk).first()


def record_decision(
    row: Any, status: str, *, user: Any = None, note: str | None = None, also: Iterable[str] = ()
) -> None:
    """Move ``row`` to ``status`` and save when, and who decided and why.

    ``decided_by`` and ``decision_note`` are written only when given: a
    submitter withdrawing, or a newer submission replacing an older one, is not
    a decision anyone made. ``also`` names other fields the caller set on the
    row, saved in the same write.
    """
    row.status = status
    row.decided_at = timezone.now()
    fields = ["status", "decided_at"]
    if user is not None:
        row.decided_by = user
        fields.append("decided_by")
    if note is not None:
        row.decision_note = note
        fields.append("decision_note")
    row.save(update_fields=[*fields, *also])
