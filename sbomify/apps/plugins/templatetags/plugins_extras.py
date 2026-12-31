"""Template tags and filters for plugins app."""

import logging
import re
from collections.abc import Callable
from typing import Any

from django import template
from django.utils.html import conditional_escape, format_html, format_html_join

from sbomify.apps.core.utils import humanize_token

logger = logging.getLogger(__name__)

register = template.Library()

# Number of packages to show before collapsing with "Show all" toggle
VISIBLE_PACKAGE_COUNT = 5

# The CommonMark an advisory body arrives in. OSV serves GHSA's `details`
# verbatim, so "### Impact", backticked package names and reference links all
# reach us as markup. Images come before links, because an image is a link with
# a bang in front of it. Code spans are not here at all: they are lifted out
# before any of this runs and put back afterwards, so nothing below can read
# their contents as markup.
#
# Every pattern here has to be linear on any input, because the text comes from
# whoever wrote the scan result. A fence, an image or a link that turns out not
# to be one is therefore matched as far as it goes and put back unchanged:
# where that attempt failed, each start inside it would fail at the same place.
_MARKDOWN_PATTERNS: tuple[tuple[re.Pattern[str], str | Callable[[re.Match[str]], str]], ...] = (
    (re.compile(r"^\s*+((?:```|~~~).*$)?", re.MULTILINE), lambda m: "" if m[1] else m[0]),  # code fences
    (re.compile(r"^\s{0,3}#{1,6}\s+", re.MULTILINE), ""),  # ATX headings
    (re.compile(r"^\s{0,3}>\s?", re.MULTILINE), ""),  # block quotes
    # GitHub's alert syntax, which rides inside a block quote and so is left
    # behind once the quote marker goes. GHSA advisories open with it.
    (re.compile(r"\[!(?:NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*", re.IGNORECASE), ""),
    (re.compile(r"^\s{0,3}(?:[-*_]\s*){3,}$", re.MULTILINE), ""),  # thematic breaks
    (re.compile(r"^\s{0,3}(?:[-*+]|\d+[.)])\s+", re.MULTILINE), ""),  # list markers
    # images, kept as their alt text
    (re.compile(r"!\[([^\]]*)(?:\](?:\([^)]*(\))?)?)?"), lambda m: m[1] if m[2] else m[0]),
    # links, kept as their text
    (re.compile(r"\[([^\]]+)(?:\](?:\([^)]*(\))?)?)?"), lambda m: m[1] if m[2] else m[0]),
    (re.compile(r"\*\*(.+?)\*\*", re.DOTALL), r"\1"),  # bold
)

# Emphasis as what opens it and, per marker, what closes it. Run after the
# patterns above, in this order.
_EMPHASIS: tuple[tuple[re.Pattern[str], dict[str, re.Pattern[str]]], ...] = (
    # Underscore bold is guarded where asterisk bold is not: __init__ and
    # __reduce__ are the shape of a dunder, and an advisory about pickle or
    # prototype pollution is full of them. CommonMark would read those as
    # emphasis; a reader would not, and the identifier is what they came for.
    (
        re.compile(r"(?<![\w_])(__)(?!\s)(?![a-z]+__(?![\w_]))"),
        {"__": re.compile(r"(?<!\s)__(?![\w_])")},
    ),
    # Italic, guarded against a doubled marker on either side so __proto__ does
    # not come out as _proto_ once the bold rule above has declined it.
    (
        re.compile(r"(?<![\w*_])(\*|_)(?![\s*_])"),
        {
            "*": re.compile(r"(?<![\s*_])\*(?![\w*_])"),
            "_": re.compile(r"(?<![\s*_])_(?![\w*_])"),
        },
    ),
)

#: Lifted out before the patterns above run, and restored after.
#: One line only, so a fenced block stays the fence pattern's business.
_CODE_SPAN_RE = re.compile(r"`++(?:([^`\n]++)(`++)?)?")

# Same ceiling as format_finding_description: a pathological advisory body must
# not be handed to a dozen regexes.
MAX_DESCRIPTION_CHARS = 100_000


# Every RunReason the SDK defines, plus the two legacy codes still sitting in
# stored rows ("scheduled" predates SCHEDULED_REFRESH, "migration" was written
# by the 0004 backfill). A reason is shown as a plain trigger word, so the
# wording drops the "on_" and "_refresh" the enum carries for its own sake.
RUN_REASONS = {
    "on_upload": "Upload",
    "manual": "Manual",
    "scheduled": "Scheduled",
    "scheduled_refresh": "Scheduled",
    "config_change": "Config Change",
    "plugin_update": "Plugin Update",
    "on_release_association": "Release",
    "dependency_changed": "Dependency Change",
    "migration": "Migration",
}


@register.filter
def format_run_reason(reason: str) -> str:
    """Format an assessment run reason for display.

    Args:
        reason: The run reason code, e.g. ``"on_upload"``.

    Returns:
        Human-readable display string for the reason. A code with no wording of
        its own — a reason added to the SDK after this map, or a value from a
        stored row older than the enum — is humanized rather than printed raw,
        so "on_upload" can never reach a reader as written.
    """
    return RUN_REASONS.get(reason) or humanize_token(reason)


@register.filter
def is_security_category(category: str) -> bool:
    """Check if the category is a security category.

    Args:
        category: The assessment category string.

    Returns:
        True if the category is "security".
    """
    return category == "security"


def _build_package_span_args(packages: list[str]) -> list[tuple[str, str, str]]:
    """Build argument tuples for package spans.

    Args:
        packages: List of package names.

    Returns:
        List of (hidden_class, pkg, pkg) tuples for format_html_join.
    """
    args = []
    for i, pkg in enumerate(packages):
        hidden_class = " pkg-hidden" if i >= VISIBLE_PACKAGE_COUNT else ""
        args.append((hidden_class, pkg, pkg))
    return args


def _strip_emphasis(text: str, opener: re.Pattern[str], closers: dict[str, re.Pattern[str]]) -> str:
    """Drop each opening marker and the first one after it that closes it.

    Left to right in one pass. A marker with no closer left has none for any
    later opening either, so it is not searched for again: as one regex, every
    opening marker read on to the end of the text for a closer.
    """
    closers = dict(closers)
    kept: list[str] = []
    done = pos = 0
    while closers and (start := opener.search(text, pos)):
        pos = start.end()
        closer = closers.get(start[1])
        if closer is None:
            continue
        # At least one character between the two.
        end = closer.search(text, pos + 1)
        if end is None:
            del closers[start[1]]
            continue
        kept += text[done : start.start()], text[pos : end.start()]
        done = pos = end.end()
    return "".join(kept) + text[done:]


@register.filter
def advisory_prose(text: object) -> str:
    """An advisory body as one line of plain prose.

    The pages that show a description show the opening words of it, so the
    markup is removed rather than rendered: a heading is not structure inside a
    twenty-word summary, and flattening first means the truncation that follows
    can only ever cut prose, never leave a code span or a link half-open.

    Whitespace collapses too. The source is written as paragraphs and lists,
    and every newline in it would otherwise arrive as a space in a sentence
    that reads as though a word is missing.
    """
    if not isinstance(text, str) or not text:
        return ""
    if len(text) > MAX_DESCRIPTION_CHARS:
        logger.debug("Skipping markdown flattening: length %d exceeds limit", len(text))
        return text

    # A code span is literal by definition, so its contents are set aside while
    # the rest runs. Everything an advisory puts in backticks is the thing a
    # reader is looking for: a package called *star, a header field with a #
    # in it, a path with an underscore.
    spans: list[str] = []

    def _stash(match: re.Match[str]) -> str:
        if not match[2]:
            return match[0]
        spans.append(match[1])
        return f"\x00{len(spans) - 1}\x00"

    text = _CODE_SPAN_RE.sub(_stash, text)
    for pattern, replacement in _MARKDOWN_PATTERNS:
        text = pattern.sub(replacement, text)
    for opener, closers in _EMPHASIS:
        text = _strip_emphasis(text, opener, closers)
    text = re.sub(r"\x00(\d+)\x00", lambda m: spans[int(m.group(1))], text)
    return " ".join(text.split())


@register.filter
def format_finding_description(description: str) -> str:
    """Format finding description with styled package lists.

    Parses descriptions containing "Missing for:" followed by a list of
    package names/paths and renders them as styled HTML spans for better
    readability. Includes expand/collapse for long lists.

    All user input is properly escaped via format_html/format_html_join.

    Args:
        description: The finding description text. May contain patterns like:
            - "Description text. Missing for: pkg1, pkg2, pkg3 and N more"
            - "Description text. Missing for: pkg1, pkg2, pkg3"

    Returns:
        HTML-safe string with package names wrapped in styled spans.
    """
    if not description:
        return ""

    # Guard against excessively large descriptions (>100KB) to prevent regex backtracking
    if len(description) > 100_000:
        logger.debug("Skipping description formatting: length %d exceeds 100KB limit", len(description))
        return conditional_escape(description)

    # Pattern to match "Missing for: package1, package2, ... and N more"
    pattern = r"(.*?)(Missing for:|Not found in:|Missing in:)\s*(.+)"
    match = re.match(pattern, description, re.IGNORECASE | re.DOTALL)

    if not match:
        return conditional_escape(description)

    prefix_text = match.group(1).strip()
    missing_label = match.group(2)
    packages_text = match.group(3).strip()

    # Split packages by comma
    packages = [p.strip() for p in packages_text.split(",") if p.strip()]

    # Build package spans using format_html_join (properly escapes all args)
    hidden_count = max(0, len(packages) - VISIBLE_PACKAGE_COUNT)
    pkg_span_args = _build_package_span_args(packages)
    pkg_spans_joined = format_html_join(" ", '<span class="pkg{}" title="{}">{}</span>', pkg_span_args)

    # Build the toggle button if needed (static HTML, only integer from len())
    toggle_html = ""
    if hidden_count > 0:
        toggle_html = format_html(
            '<button type="button" class="pkg-toggle" data-expanded="false" '
            'onclick="togglePackages(this)">'
            '<span class="pkg-toggle-more">Show all {}</span>'
            '<span class="pkg-toggle-less" style="display:none;">Show less</span>'
            "</button>",
            len(packages),
        )

    # Build the missing packages section
    packages_html = format_html(
        '<span class="missing-label fw-medium">{}</span> <span class="missing-packages">{} {}</span>',
        missing_label,
        pkg_spans_joined,
        toggle_html,
    )

    # Return with optional prefix
    if prefix_text:
        return format_html("<span>{}</span> {}", prefix_text, packages_html)
    return packages_html


@register.filter
def has_compliance_failures(assessment_runs: dict[str, Any]) -> bool:
    """Check if any compliance-category assessment has failures.

    Used to conditionally show the consulting CTA banner only for
    compliance assessments (NTIA, CISA, CRA, FDA), not for other
    assessment types like security/vulnerabilities or license.

    Args:
        assessment_runs: Dict containing 'latest_runs' list of assessment runs.
            Each run should have 'category', 'status', and optionally 'result'
            with 'summary' containing 'fail_count' and 'error_count'.

    Returns:
        True if any compliance assessment has failures, False otherwise.
    """
    if not assessment_runs:
        return False

    latest_runs = assessment_runs.get("latest_runs", [])
    for run in latest_runs:
        if run.get("category") != "compliance":
            continue
        # Check if the run itself failed (execution error)
        if run.get("status") == "failed":
            return True
        # Check if the run completed but has failing findings
        if run.get("status") == "completed":
            result = run.get("result") or {}
            summary = result.get("summary") or {}
            if summary.get("fail_count", 0) > 0 or summary.get("error_count", 0) > 0:
                return True
    return False


@register.filter
def vulnerability_findings(findings: Any) -> list[Any]:
    """Only the findings that describe vulnerabilities.

    Scanner status markers (dependency-track:no-product, osv:error) ride the
    same findings array so the run panel can explain itself, but they are not
    vulnerabilities: they must not appear in the vulnerabilities list, count
    toward its totals, or grow a Triage button.
    """
    from sbomify.apps.vulnerability_scanning.utils import is_vulnerability

    if not isinstance(findings, (list, tuple)):
        return []
    return [f for f in findings if isinstance(f, dict) and is_vulnerability(f)]


@register.filter
def vulnerability_table_rows(findings: Any, triage: Any = None) -> list[dict[str, Any]]:
    """A page of stored findings as c-vulnerabilities.table rows.

    The shape the component and report pages render, so a scan opened on the
    artifact page reads the same. The shared row builder takes a whole result
    and re-sorts it; a run's page is already filtered, ordered and sliced, so
    each finding goes through on its own. What the builder leaves out and this
    panel always showed rides along: the read-time exploited and malicious
    marks, and the advisory's own text and links.

    ``triage`` carries the component's in-app rulings (``statements``), which
    the component page reads too, and the recorded decisions (``decisions``)
    the triage dialog reopens in their own scope. A result stored before a
    ruling's scope was recorded on it has only these to say whether the ruling
    covers the whole component.
    """
    from sbomify.apps.vulnerability_scanning.utils import _scoped_by_advisory, extract_finding_rows
    from sbomify.apps.vulnerability_scanning.vex import statement_index

    triage = triage if isinstance(triage, dict) else {}
    # Indexed and grouped once for the page; each row would otherwise redo both.
    index = statement_index(triage["statements"]) if triage.get("statements") else None
    decisions = triage.get("decisions") or None
    scoped = _scoped_by_advisory(decisions) if decisions else None
    rows = []
    for finding in vulnerability_findings(findings):
        extracted = extract_finding_rows(
            {"findings": [finding]},
            triage_decisions=decisions,
            vex_index=index,
            scoped_index=scoped,
        )
        if not extracted:
            continue
        references = finding.get("references") or []
        rows.append(
            {
                **extracted[0],
                "kev": bool(finding.get("kev")),
                "euvd": bool(finding.get("euvd")),
                "malicious": bool(finding.get("malicious")) or extracted[0]["malicious"],
                "details": finding.get("description") or "",
                "references": [ref for ref in references if isinstance(ref, str) and ref],
            }
        )
    return rows


@register.filter
def vex_justification_label(value: object) -> str:
    """Human wording for a stored finding's raw VEX justification enum."""
    from sbomify.apps.vulnerability_scanning.utils import justification_label

    return justification_label(value)


@register.filter
def vulnerability_total(summary: object) -> int:
    """How many vulnerabilities a security run actually reported.

    Not ``total_findings``. That counts every row a plugin emitted, and a
    security plugin emits rows that are not vulnerabilities: a scanner that
    stood down records its own notice as one info finding, which is why the
    card had to special-case skipped runs to stop claiming a vulnerability
    nobody reported.

    Summing ``by_severity`` is what the public badge already does
    (``public_assessment_utils._is_passing``), so this brings the private card
    onto the same count rather than inventing a second one.
    """
    if not isinstance(summary, dict):
        return 0
    by_severity = summary.get("by_severity") or {}
    if not isinstance(by_severity, dict):
        return 0
    # bool subclasses int, and a stray True must not count as one vulnerability.
    return sum(value for value in by_severity.values() if isinstance(value, int) and not isinstance(value, bool))


#: Verdicts of a completed scan that produced nothing to list. A skipped scan's
#: caption is the reason, which waiting will not fix.
NO_SCAN_RESULT = ("Could not scan", "No result", "Skipped")


@register.filter
def unfinished_scans(assessment_runs: dict[str, Any] | None) -> list[dict[str, Any]]:
    """Vulnerability scans with no results to read: queued, running, failed, errored or skipped.

    Scans with results are read on the Vulnerabilities list, so the assessments
    card leaves them out. One without has nothing there, and this card is the
    only place its state, and an error, shows. A scanner error is stored as a
    completed run whose summary counts errors, so its verdict is what tells it apart.
    """
    from sbomify.apps.plugins.services.assessment_scorecard import build_scorecards

    return [
        tile
        for tile in build_scorecards(assessment_runs)
        if tile["run"]
        and tile["run"].get("category") == "security"
        and (tile["run"].get("status") in ("pending", "running", "failed") or tile["label"] in NO_SCAN_RESULT)
    ]


@register.filter
def assessment_scorecards(assessment_runs: dict[str, Any] | None) -> list[dict[str, Any]]:
    """One row per assessment, most urgent first. See services/assessment_scorecard.py."""
    from sbomify.apps.plugins.services.assessment_scorecard import build_scorecards

    return build_scorecards(assessment_runs)
