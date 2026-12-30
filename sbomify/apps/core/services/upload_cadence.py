"""Whether a component's SBOM uploads have stopped, judged by its own cadence.

This is what remains of the freshness window. Freshness compared an SBOM's age
with a number someone typed and called the result accuracy, but age says
nothing about accuracy. What age can say is that a pipeline which used to
upload has gone quiet. That is a question for the workspace, not a claim for a
trust centre, so there is no setting, no API field and nothing public: the
component's own history sets the bar, and only the private page shows it.
"""

from __future__ import annotations

from datetime import datetime
from statistics import median

from django.db.models.functions import TruncDate
from django.utils import timezone

from sbomify.apps.core.models import Release
from sbomify.apps.core.services.release_lifecycle import tracked_releases
from sbomify.apps.sboms.models import SBOM

# The calibration knobs. Only the most recent upload days set the cadence, so a
# pipeline is judged by how it runs now. Three gaps are the least that make a
# cadence. Quiet counts as stopped past four usual gaps: a daily pipeline is
# flagged after five quiet days, a weekly one after four weeks. A project that
# releases in bursts has a short usual gap and long pauses between bursts, so
# quiet must also run well past the longest pause it came back from.
RECENT_UPLOAD_DAYS = 12
MIN_UPLOAD_DAYS = 4
STOPPED_AFTER_GAPS = 4
STOPPED_AFTER_LONGEST_GAP = 1.5


def stalled_uploads(component_id: str, now: datetime | None = None) -> dict[str, int] | None:
    """``{"quiet_days", "usual_days"}`` when uploads have stopped, else None.

    Upload days, not uploads: a build that uploads CycloneDX and SPDX together
    would otherwise make the usual gap zero. Only SBOMs count, as VEX and CBOMs
    move on their own cadence. Only a component a tracked release still ships
    is asked, since one nobody ships has no pipeline to break.
    """
    days = list(
        SBOM.objects.filter(component_id=component_id, bom_type=SBOM.BomType.SBOM)
        .annotate(day=TruncDate("created_at"))
        .order_by("-day")
        .values_list("day", flat=True)
        .distinct()[:RECENT_UPLOAD_DAYS]
    )
    if len(days) < MIN_UPLOAD_DAYS:
        return None
    gaps = [(newer - older).days for newer, older in zip(days, days[1:])]
    usual = median(gaps)
    quiet = (timezone.localdate(now) - days[0]).days
    if quiet <= max(STOPPED_AFTER_GAPS * usual, STOPPED_AFTER_LONGEST_GAP * max(gaps)):
        return None
    if not tracked_releases(Release.objects.filter(artifacts__sbom__component_id=component_id)).exists():
        return None
    return {"quiet_days": quiet, "usual_days": round(usual)}
