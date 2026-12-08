"""Analytics for a workspace that runs into its plan's limits."""

from __future__ import annotations

from typing import TYPE_CHECKING

from sbomify.apps.core.analytics import events
from sbomify.apps.core.posthog_service import capture_for_workspace

if TYPE_CHECKING:
    from sbomify.apps.teams.models import Workspace


def report_plan_limit_reached(
    team: Workspace,
    resource_type: str,
    *,
    limit: int,
    usage: int,
    limit_plan: str | None,
    scheduled_downgrade: bool = False,
) -> None:
    """Send ``billing:plan_limit_reached`` for an action a plan limit refused.

    Call it only where something was actually refused: a product or component
    not created, a member not invited or not let in. Checks that only decide
    what to show must not, or every page view would count as a hit.

    ``limit_plan`` is the plan whose limit refused it. That is the workspace's
    own plan, unless a cancelled subscription is about to drop it to a smaller
    one whose limits already apply; the caller says so with
    ``scheduled_downgrade``. It is not inferred from the two plans differing,
    since a workspace whose plan has no ``BillingPlan`` row is held to the
    community limits without any downgrade.

    Sent under the workspace key with no request, as the other billing events
    are, so it carries nothing about the person who was refused.
    """
    limit_plan = limit_plan or ""
    plan = team.billing_plan or limit_plan
    capture_for_workspace(
        team.key,
        events.BILLING_PLAN_LIMIT_REACHED,
        {
            "resource": resource_type,
            "plan": plan,
            "limit_plan": limit_plan,
            "scheduled_downgrade": scheduled_downgrade,
            "limit": limit,
            "usage": usage,
        },
    )
