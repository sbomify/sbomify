"""Possible duplicates: earlier reports to one workspace that read like a given text.

PostgreSQL full-text search over the title and the details, the title counting
for more. Every search starts from one workspace's reports, so a report never
surfaces in another customer's results.
"""

from __future__ import annotations

import re
from typing import Any

from django.contrib.postgres.search import SearchQuery, SearchRank, SearchVector

from .models import SecurityReport

_WORD = re.compile(r"\w+")
# The most words one search ranks on. A report's title has fewer.
_MAX_WORDS = 50
_MIN_RANK = 0.01


def search_reports(team: Any, text: str, *, exclude_id: str | None = None, limit: int = 10) -> list[SecurityReport]:
    """The workspace's reports that best match any word of ``text``, best first.

    Only the words are searched, joined with ``or``, so text carrying search
    syntax (quotes, a leading minus) is read as words and never as operators.
    """
    words = _WORD.findall(text)[:_MAX_WORDS]
    if not words:
        return []
    query = SearchQuery(" or ".join(words), search_type="websearch", config="english")
    vector = SearchVector("title", weight="A", config="english") + SearchVector("details", weight="B", config="english")
    reports = SecurityReport.objects.filter(team=team)
    if exclude_id:
        reports = reports.exclude(pk=exclude_id)
    # This ranks every report in the workspace in one sequential scan. Add an expression
    # GIN index on the weighted vector once a workspace holds tens of thousands of reports.
    return list(
        reports.annotate(rank=SearchRank(vector, query))
        .filter(rank__gte=_MIN_RANK)
        .order_by("-rank", "-created_at")[:limit]
    )


def similar_reports(report: SecurityReport, *, limit: int = 5) -> list[SecurityReport]:
    """Other reports to the same workspace that read like this one's title."""
    return search_reports(report.team_id, report.title, exclude_id=report.pk, limit=limit)
