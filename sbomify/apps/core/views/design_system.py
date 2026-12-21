from __future__ import annotations

from datetime import date

from django.conf import settings
from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import Http404, HttpRequest, HttpResponse
from django.shortcuts import render
from django.views import View

from sbomify.apps.billing.plan_features import PLAN_FEATURES
from sbomify.apps.core.htmx import htmx_success_response
from sbomify.apps.documents.models import Document
from sbomify.apps.documents.services.trust_center_badges import BADGE_CATALOGUE, badge_seal_url

# The gallery's index and its section order come from here, so a component can
# never be demoed without appearing in the index (or listed without a demo).
GALLERY_SECTIONS: list[dict[str, str]] = [
    {"id": "settings-controls", "label": "Settings controls", "group": "Layout"},
    {"id": "app-overview", "label": "App chrome and overview", "group": "Layout"},
    {"id": "colors", "label": "Color tokens", "group": "Foundations"},
    {"id": "typography", "label": "Typography", "group": "Foundations"},
    {"id": "icon-chips", "label": "Icon chips", "group": "Foundations"},
    {"id": "metric-chips", "label": "Metric chips", "group": "Foundations"},
    {"id": "assessment-pills", "label": "Assessment pills", "group": "Foundations"},
    {"id": "assessment-list", "label": "Assessment list", "group": "Foundations"},
    {"id": "page-header", "label": "Page & section headers", "group": "Foundations"},
    {"id": "buttons", "label": "Buttons", "group": "Controls"},
    {"id": "forms", "label": "Form controls", "group": "Controls"},
    {"id": "choice-group", "label": "Choice group", "group": "Controls"},
    {"id": "search", "label": "Search input", "group": "Controls"},
    {"id": "visibility", "label": "Visibility", "group": "Controls"},
    {"id": "navigation-search", "label": "Navigation search", "group": "Controls"},
    {"id": "file-upload", "label": "File upload", "group": "Controls"},
    {"id": "date-picker", "label": "Date picker", "group": "Controls"},
    {"id": "cards", "label": "Cards", "group": "Containers"},
    {"id": "plan-cards", "label": "Plan cards", "group": "Containers"},
    {"id": "workspace-cards", "label": "Workspace cards", "group": "Containers"},
    {"id": "collapsible", "label": "Collapsible card", "group": "Containers"},
    {"id": "accordion", "label": "Accordion", "group": "Containers"},
    {"id": "modals", "label": "Modals", "group": "Containers"},
    {"id": "action-tiles", "label": "Action tiles", "group": "Containers"},
    {"id": "select-rows", "label": "Selectable rows", "group": "Containers"},
    {"id": "empty-states", "label": "Empty states", "group": "Containers"},
    {"id": "tables", "label": "Tables", "group": "Data"},
    {"id": "bulk-actions", "label": "Bulk actions", "group": "Data"},
    {"id": "pagination", "label": "Pagination", "group": "Data"},
    {"id": "stats", "label": "Stat cards", "group": "Data"},
    {"id": "severity", "label": "Severity badges", "group": "Data"},
    {"id": "version-summaries", "label": "Version summaries", "group": "Data"},
    {"id": "role-badges", "label": "Role badges", "group": "Data"},
    {"id": "progress", "label": "Progress", "group": "Data"},
    {"id": "badges", "label": "Badges", "group": "Data"},
    {"id": "tags", "label": "Tags", "group": "Data"},
    {"id": "alerts", "label": "Alerts", "group": "Feedback"},
    {"id": "callouts", "label": "Callouts", "group": "Feedback"},
    {"id": "toasts", "label": "Toasts", "group": "Feedback"},
    {"id": "loading", "label": "Loading states", "group": "Feedback"},
    {"id": "tabs", "label": "Tabs", "group": "Navigation"},
    {"id": "breadcrumbs", "label": "Breadcrumbs", "group": "Navigation"},
    {"id": "dropdowns", "label": "Dropdowns", "group": "Navigation"},
    {"id": "actions-menu", "label": "Actions menu", "group": "Navigation"},
    {"id": "stepper", "label": "Stepper", "group": "Navigation"},
    {"id": "avatars", "label": "Avatars", "group": "Misc"},
    {"id": "copy", "label": "Code & tokens", "group": "Misc"},
    {"id": "tooltip", "label": "Tooltip", "group": "Misc"},
    {"id": "branded", "label": "Branded components", "group": "Branded"},
]


def _fix_prompt_demo() -> dict[str, object]:
    from sbomify.apps.vulnerability_scanning.services.fix_prompt import render_fix_prompt, render_triage_prompt

    fix: dict[str, object] = {
        "advisory": "CVE-2026-10001",
        "aliases": ["GHSA-demo-0001-0001"],
        "severity": "high",
        "cvss_score": 7.5,
        "kev": True,
        "malicious": False,
        "title": "Request parser vulnerability",
        "details": "",
        "package": "example-parser",
        "version": "1.0.0",
        "ecosystem": "pypi",
        "purl": "pkg:pypi/example-parser@1.0.0",
        "vex_purl": "pkg:pypi/example-parser@1.0.0",
        "fixed": "1.0.4",
        "references": [],
        "component": "api-gateway",
        "component_id": "demo0000001",
        "sbom_version": "2.4.1",
    }
    fix["prompt"] = render_fix_prompt(fix)
    fix["triage_prompt"] = render_triage_prompt(fix)
    return fix


def _report_entry_demos() -> list[dict[str, object]]:
    from datetime import timedelta

    from django.utils import timezone

    return [
        {"by": "Researcher", "at": timezone.now() - timedelta(days=2), "agent": False, "title": "Submitted"},
        {
            "by": "Jamie Doe",
            "at": timezone.now() - timedelta(hours=5),
            "agent": True,
            "title": "Suggested High severity, 80% sure",
        },
        {
            "by": "Jamie Doe",
            "at": timezone.now() - timedelta(minutes=12),
            "agent": False,
            "body": "Reproduced on staging.\nThe payload <script>alert(1)</script> renders as text.",
        },
    ]


def _advisory_proposal_demos() -> list[dict[str, object]]:
    """Changes an AI agent proposed to a published advisory, as its review list renders them."""
    from datetime import timedelta

    from django.utils import timezone

    base: dict[str, object] = {
        "status": "pending",
        "status_label": "Awaiting review",
        "status_variant": "warning",
        "is_pending": True,
        "from_agent": True,
        "submitted_by": "Jane Doe",
        "submitted_via": "Advisory agent",
        "submitted_at": timezone.now() - timedelta(minutes=8),
        "note": "",
        "moves_to": None,
        "changes": [],
        "releases": [],
        "is_text": False,
        "is_stale": False,
        "context": "",
        "decided_by": "",
        "revised": False,
        "previous_rejection": None,
        "rejection_label": "",
    }
    return [
        {
            **base,
            "id": "demo-update",
            "kind": "post_update",
            "kind_label": "New update",
            "icon": "fas fa-comment-dots",
            "headline": "Move the status to Fix in progress",
            "is_text": True,
            "moves_to": {"label": "Fix in progress", "variant": "violet", "icon": "fas fa-wrench"},
            "note": "A fix is in review in **example/gateway#42**. We expect to ship it in 1.4.3.",
            "context": "The pull request that closes the CVE was opened an hour ago.",
        },
        {
            **base,
            "id": "demo-fields",
            "kind": "edit_advisory",
            "kind_label": "Edit to the advisory",
            "icon": "fas fa-file-pen",
            "headline": "Change the severity and CVSS",
            "is_stale": True,
            "changes": [
                {"label": "Severity", "before": "High", "after": "Critical", "long": False},
                {
                    "label": "CVSS",
                    "before": "7.5",
                    "after": "9.8 (CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H)",
                    "long": False,
                },
            ],
        },
        {
            **base,
            "id": "demo-rejected",
            "kind": "post_update",
            "kind_label": "New update",
            "icon": "fas fa-comment-dots",
            "headline": "Move the status to Resolved",
            "is_text": True,
            "is_pending": False,
            "status": "rejected",
            "status_label": "Rejected",
            "status_variant": "danger",
            "note": "Fixed in 1.4.3.",
            "decided_by": "Jane Doe",
            "decided_display": "25 Oct 2026",
            "rejection_label": "Too early",
            "decision_note": "1.4.3 is tagged but not released. Post this once it is on the downloads page.",
            "next_step": "Wait until what the note describes has happened, then send it again.",
        },
    ]


def _vex_submission_demos() -> list[dict[str, object]]:
    """One submission from an AI agent and one upload sent for approval, as the review tab renders them."""
    from datetime import timedelta

    from django.utils import timezone

    base: dict[str, object] = {
        "status": "pending",
        "status_label": "Awaiting review",
        "component_url": "#vex-submission",
        "submitted_at": timezone.now() - timedelta(minutes=12),
        "would_suppress": 1,
        "already_suppressed": 0,
        "unmatched": 0,
        "ignored": [],
    }
    return [
        {
            **base,
            "id": "demo-agent",
            "component_name": "api-gateway",
            "versions": ["2.4.1", "2.4.0"],
            "version_label": "2.4.1, 2.4.0",
            "display_name": "api-gateway 2.4.1, 2.4.0",
            "from_agent": True,
            "is_file": False,
            "format_label": "Decisions",
            "submitted_by": "Jane Doe",
            "submitted_via": "Claude fix agent",
            "summary": (
                "3 rulings · hides 3 open vulnerabilities in current and released versions"
                ' · Jane Doe via "Claude fix agent"'
            ),
            "context": "example-parser is only imported by the release script, which never ships.\n\nNo code change.",
            "fix_reference": "https://github.com/example/api-gateway/pull/42",
            "fix_url": "https://github.com/example/api-gateway/pull/42",
            "rulings": [
                {
                    "vuln_id": "CVE-2026-10001",
                    "state": "Not affected",
                    "reason": "Code not reachable",
                    "detail": "Only the release script imports it.",
                    "packages": [
                        {"name": "example-parser", "versions": ["1.0.0"]},
                        {
                            "name": "@example-scope/instrumentation-example-database-driver",
                            "versions": ["0.48.0", "0.49.1"],
                        },
                    ],
                }
            ],
        },
        {
            **base,
            "id": "demo-upload",
            "component_name": "billing-worker",
            "display_name": "billing-worker",
            "from_agent": False,
            "source_label": "Upload",
            "is_file": True,
            "format_label": "OpenVEX",
            "submitted_by": "Sam Smith",
            "submitted_via": "",
            "summary": "1 ruling · hides nothing in current and released versions · 1 not included · Sam Smith",
            "context": "",
            "fix_reference": "",
            "fix_url": "",
            "would_suppress": 0,
            "unmatched": 1,
            "ignored": [{"vuln_id": "CVE-2026-20002", "reason": "No package URL; name the package with a purl"}],
            "rulings": [
                {
                    "vuln_id": "CVE-2026-20001",
                    "state": "False positive",
                    "reason": "",
                    "detail": "",
                    "packages": [{"name": "Whole component", "versions": []}],
                }
            ],
        },
    ]


def _workspace_vulnerability_demo() -> dict[str, object]:
    from django.core.paginator import Paginator

    from sbomify.apps.vulnerability_scanning.services.workspace_vulnerabilities import (
        COLUMNS,
        PER_PAGE_CHOICES,
        VulnerabilityQuery,
    )

    rows = [
        {
            "id": "CVE-2026-10001",
            "aliases": ["GHSA-demo-0001-0001"],
            "severity": "high",
            "cvss_score": 7.5,
            "kev": True,
            "malicious": False,
            "package": "example-parser",
            "version": "1.0.0",
            "ecosystem": "pypi",
            "component_name": "api-gateway",
            "component_url": "#vulnerability-browser",
            "sbom_version": "2.4.1",
            "product_names": "Acme Cloud",
            "other_components": 2,
            "sla": {"label": "3 days over", "overdue": True},
            "decision": "Not reviewed",
            "fix_prompt_url": "#vulnerability-browser",
        }
    ]
    page = Paginator(rows, 25).get_page(1)
    return {
        "query": VulnerabilityQuery(),
        "summary": {
            "vulnerabilities": 1,
            "critical_high": 1,
            "exploited": 1,
            "overdue": 1,
            "occurrences": 3,
            "components": 3,
        },
        "unassessed_components": 0,
        "scoped_components": 3,
        "rows": rows,
        "page": page,
        "total": 1,
        "page_range": [1],
        "headers": [
            {"key": key, "label": label, "href": "#vulnerability-browser", "order": "none"} for key, label, _ in COLUMNS
        ],
        "products": [{"id": "demo", "name": "Acme Cloud"}],
        "components": [{"id": "demo", "name": "api-gateway"}],
        "base_url": "#vulnerability-browser",
        "query_string": "",
        "per_page_choices": PER_PAGE_CHOICES,
    }


class DesignSystemView(LoginRequiredMixin, View):
    """Local-development-only gallery showing every design-system component in a single view.

    The URL is only registered when DEBUG is on; this guard is defense in depth so the
    page can never render in production even if the route were exposed by mistake.
    """

    def get(self, request: HttpRequest) -> HttpResponse:
        if not settings.DEBUG:
            raise Http404
        from sbomify.apps.vulnerability_scanning.services.finding_browse import browse_finding_rows, parse_finding_query

        vulnerability_demo = browse_finding_rows(
            [
                {
                    "id": "CVE-2026-10001",
                    "title": "Request parser vulnerability",
                    "severity": "high",
                    "package": "example-parser",
                    "version": "1.0",
                    "purl": "pkg:pypi/example-parser@1.0",
                    "kev": True,
                    "aliases": [],
                    "vex_state": "in_triage",
                    "fixed": "1.1",
                }
            ],
            parse_finding_query(request.GET, prefix="demo_"),
        )
        context = {
            "demo_control_framework": {
                "catalog": {
                    "name": "SOC 2",
                    "is_synced": True,
                    "is_monitored": True,
                    "source_label": "Vanta",
                    "verified_at": date(2026, 12, 1),
                },
                "passing_count": 7,
                "categories": [
                    {
                        "name": "Access control",
                        "controls": [
                            {"control_id": "CC6.1", "title": "Access is reviewed regularly"},
                            {"control_id": "CC6.2", "title": "System credentials are managed"},
                            {"control_id": "CC6.3", "title": "Unique account authentication enforced"},
                            {"control_id": "CC6.6", "title": "Remote access is encrypted"},
                            {"control_id": "CC6.7", "title": "Portable media is encrypted"},
                        ],
                    },
                    {
                        "name": "Incident response",
                        "controls": [
                            {"control_id": "CC7.3", "title": "Incident response plan established"},
                            {"control_id": "CC7.4", "title": "Incidents are reviewed after resolution"},
                        ],
                    },
                ],
            },
            "vulnerability_demo": vulnerability_demo,
            "workspace_vulnerability_demo": _workspace_vulnerability_demo(),
            "fix_prompt_demo": _fix_prompt_demo(),
            "vex_submission_demos": _vex_submission_demos(),
            "advisory_proposal_demos": _advisory_proposal_demos(),
            "report_entry_demos": _report_entry_demos(),
            "demo_plain_text": (
                "Steps to reproduce:\n1. Search for <script>alert(1)</script>\n2. Open the first result\n"
                "https://example.com/a/very/long/link/that/must/wrap/instead/of/widening/the/column/at/all"
            ),
            "plan_card_demos": [
                {
                    "key": "community",
                    "features": PLAN_FEATURES["community"],
                    "name": "Community",
                    "description": "For public projects.",
                    "current": True,
                    "limits": [
                        {"label": "member", "count": 1},
                        {"label": "product", "count": 1},
                        {"label": "component", "count": 5},
                    ],
                },
                {
                    "key": "business",
                    "features": PLAN_FEATURES["business"],
                    "name": "Business",
                    "description": "For teams sharing private artifacts.",
                    "limits": [
                        {"label": "member", "count": 5},
                        {"label": "product", "count": None},
                        {"label": "component", "count": None},
                    ],
                    "prices": [
                        {"period": "monthly", "amount": 199, "unit": "month"},
                        {"period": "annual", "amount": 1990, "unit": "year"},
                    ],
                },
                {
                    "key": "enterprise",
                    "features": PLAN_FEATURES["enterprise"],
                    "name": "Enterprise",
                    "description": "For custom requirements.",
                    "limits": [
                        {"label": "member", "count": None},
                        {"label": "product", "count": None},
                        {"label": "component", "count": None},
                    ],
                },
            ],
            "overview_demo_counts": {"total": 6, "critical": 1, "high": 2, "medium": 2, "low": 1, "other": 3},
            "overview_demo_last_scanned": date(2026, 3, 2),
            "overview_demo_sla": {"label": "3 days over", "overdue": True},
            "overview_demo_evidence": {"component_count": 3, "stale": 1, "missing_sboms": 1},
            "overview_demo_empty": {"is_first_visit": True, "metrics": {"open": 0}},
            # Both panels show a slice of a longer list and say so. The demo
            # carries the totals as well as the rows, because the sentence that
            # states the slice is the part a reviewer cannot see otherwise.
            "overview_demo_digest": {
                "needs_attention": [
                    {
                        "id": "CVE-2026-10001",
                        "component_id": "demo00000001",
                        "component_name": "Example component",
                        "package": "libexample",
                        "version": "1.2.3",
                        "severity": "medium",
                        "kev": True,
                        "malicious": False,
                        "decision": "Not reviewed",
                        "products": ["Example product"],
                        "sla": {"label": "3 days over", "overdue": True},
                    },
                    {
                        "id": "CVE-2026-10002",
                        "component_id": "demo00000001",
                        "component_name": "Example component",
                        "package": "example-runtime",
                        "version": "2.0.0",
                        "severity": "critical",
                        "kev": False,
                        "malicious": False,
                        "decision": "Not reviewed",
                        "products": ["Example product"],
                        "sla": {"label": "Awaiting history", "overdue": False},
                    },
                ],
                "needs_attention_total": 9,
                "metrics": {"open": 14},
            },
            "overview_demo_products": [
                {
                    "id": "demo00000002",
                    "name": "Example product",
                    "component_count": 3,
                    "security_component_count": 3,
                    "counts": {"total": 6, "critical": 1, "high": 2, "medium": 2, "low": 1, "other": 3},
                    "unassessed": 0,
                    "stale": 1,
                    "missing_sboms": 0,
                    "no_policy": 0,
                    "past_sla": 2,
                },
                {
                    "id": "demo00000003",
                    "name": "Example service",
                    "component_count": 0,
                    "security_component_count": 0,
                    "counts": {"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "other": 0},
                    "unassessed": 0,
                    "stale": 0,
                    "missing_sboms": 0,
                    "no_policy": 0,
                    "past_sla": 0,
                },
            ],
            "overview_demo_product_count": 11,
            "scorecard_demo": {
                "issues": [{"tone": "success", "count": 6}, {"tone": "warning", "count": 1}],
                "scan": [
                    {"tone": "critical", "count": 1},
                    {"tone": "high", "count": 1},
                    {"tone": "medium", "count": 2},
                ],
                "passed": [{"tone": "success", "count": 3}],
            },
            "version_summary_demo": {
                "open": {"state": "open", "critical": 3, "high": 13, "other": 11, "new": 2},
                "high_only": {"state": "open", "critical": 0, "high": 1, "other": 0, "new": None},
                "other_only": {"state": "open", "critical": 0, "high": 0, "other": 4, "new": 1},
                "none": {"state": "none"},
                "nothing_scanned": {"state": "nothing_scanned"},
                "not_scanned": {"state": "not_scanned"},
                "fails": {"state": "fails", "first": "BSI TR-03183-2", "more": 5},
                "error": {"state": "error", "first": "GitHub Attestation", "more": 0},
                "checking": {"state": "checking"},
                "meets": {"state": "meets", "total": 3},
            },
            "team": request.session.get("current_workspace", {}),
            "sections": GALLERY_SECTIONS,
            # One row per brand, chosen to show the ink switching rather than to
            # look pretty: navy and violet take white text, amber and mint take
            # dark, and the last row has no brand at all.
            "branded_demos": [
                {"label": "Dark brand", "brand": "#25293F"},
                {"label": "Vivid brand", "brand": "#7C3AED"},
                {"label": "Pale brand", "brand": "#FDE68A"},
                {"label": "Mint brand", "brand": "#6EE7B7"},
                {"label": "No brand set", "brand": ""},
            ],
            # Built from the real badge catalogue, so a certification added to
            # the trust center shows up here without anybody remembering to
            # update the gallery.
            "branded_credentials": [
                {
                    "label": dict(Document.ComplianceSubcategory.choices)[key],
                    "summary": meta["summary"],
                    "image": badge_seal_url(key),
                    "note": "Request the report" if index == 0 else "",
                }
                for index, (key, meta) in enumerate(BADGE_CATALOGUE.items())
            ],
            "demo_tokens": [
                "navy",
                "primary",
                "primary-dark",
                "primary-light",
                "primary-ink",
                "accent",
                "accent-ink",
                "accent-pink",
                "accent-orange",
                "success",
                "success-dark",
                "success-ink",
                "warning",
                "warning-dark",
                "warning-ink",
                "danger",
                "danger-dark",
                "danger-ink",
                "info",
                "info-ink",
                "severity-critical",
                "severity-high",
                "severity-medium",
                "severity-low",
                "background",
                "surface",
                "surface-elevated",
                "surface-hover",
                "border",
                "border-light",
                "border-focus",
                "text",
                "text-secondary",
                "text-muted",
                "text-disabled",
            ],
            "demo_bulk_rows": [
                {
                    "id": f"demo-bulk-{index}",
                    "name": name,
                    "format": fmt,
                    "format_label": "SPDX" if fmt == "spdx" else "CycloneDX",
                    "updated": updated,
                    "locked": locked,
                }
                for index, (name, fmt, updated, locked) in enumerate(
                    [
                        ("acme-gateway-core", "cyclonedx", "10 Aug 2026", False),
                        ("acme-vault-core", "spdx", "2 Aug 2026", False),
                        ("acme-gateway-edge-proxy", "cyclonedx", "28 Jul 2026", False),
                        ("acme-billing-service", "cyclonedx", "21 Jul 2026", False),
                        ("acme-audit-log", "spdx", "14 Jul 2026", True),
                        ("acme-identity-broker", "cyclonedx", "9 Jul 2026", False),
                        ("acme-search-indexer", "spdx", "1 Jul 2026", False),
                        ("acme-report-builder", "cyclonedx", "24 Jun 2026", False),
                    ],
                    start=1,
                )
            ],
            # The toast demo's Alpine handlers now live in the template: a cotton
            # component takes @click directly, so the attrs string this context used
            # to carry (a template tag argument could not hold its double quotes) is
            # gone.
            "demo_select_rows": [
                {
                    "name": "BSI TR-03183-2 v2.1",
                    "version": "v1.0.0",
                    "beta": True,
                    "checked": True,
                    "disabled": False,
                    "description": "Validates SBOMs against BSI Technical Guideline TR-03183-2 v2.1.0.",
                },
                {
                    "name": "CNSA 2.0 Compliance",
                    "version": "v1.0.0",
                    "beta": True,
                    "checked": False,
                    "disabled": False,
                    "description": "Grades cryptographic assets against the NSA CNSA 2.0 suite.",
                },
                {
                    "name": "Dependency Track",
                    "version": "v2.1.0",
                    "beta": False,
                    "checked": False,
                    "disabled": True,
                    "description": "Requires a Business plan — the row is not clickable.",
                },
            ],
            "demo_severities": [
                {"level": "critical", "label": "Critical"},
                {"level": "high", "label": "High"},
                {"level": "medium", "label": "Medium"},
                {"level": "low", "label": "Low"},
                {"level": "unknown", "label": "Unknown"},
            ],
            "demo_copy_values": [
                {"value": "DLyQjCBkNJkB", "title": "Product ID (click to copy)"},
                {"value": "urn:tei:uuid:sbomify.com", "title": "TEI (click to copy)"},
            ],
            "demo_collapsible": [
                {"id": "links", "label": "Product links"},
                {"id": "identifiers", "label": "Product identifiers"},
                {"id": "lifecycle", "label": "Lifecycle"},
            ],
            "demo_accordion": [
                {
                    "id": "org",
                    "label": "Organizational controls",
                    "body": "Policies, roles and supplier relationships.",
                },
                {
                    "id": "tech",
                    "label": "Technological controls",
                    "body": "Access control, cryptography and secure development.",
                },
                {
                    "id": "phys",
                    "label": "Physical controls",
                    "body": "Facilities, equipment and media handling.",
                },
            ],
            "demo_select_options": [
                {"value": "sbom", "label": "SBOM"},
                {"value": "document", "label": "Document"},
                {"value": "release", "label": "Release"},
            ],
            "demo_folding_items": [
                "6282ec8",
                "50c2c31",
                "2e9f06e",
                "c833c95",
                "52836e5",
                "ebb0cfb",
                "fc7f052",
                "2b4ac46",
            ],
            "demo_folding_items_short": ["1.2.0", "From 1.3.0, fixed in 1.4.2"],
            "demo_markdown_table": (
                "Notes can carry a table:\n\n"
                "| Line | Versions | Status |\n"
                "| --- | --- | --- |\n"
                "| Core 24 | From 6.8.0, fixed in 6.8.0-149.149 | **Fixed** |\n"
                "| Core 22 | None | Not affected |"
            ),
            "demo_key_values": {"owner": "platform-team", "cost-centre": "CC-1042", "tier": "critical"},
            # The version check: one product with a span and a pin, one with
            # pinned commits that fold, and one that is not affected at all.
            "demo_version_checks": {
                "gateway": {
                    "suppressed": False,
                    "ranges": [
                        {
                            "label": "From 2.0.0, fixed in 2.4.1",
                            "introduced": "2.0.0",
                            "fixed": "2.4.1",
                            "last_affected": "",
                        },
                        {"label": "1.9.3", "introduced": "1.9.3", "fixed": "", "last_affected": "1.9.3"},
                    ],
                },
                "agent": {
                    "suppressed": False,
                    "ranges": [
                        {"label": sha, "introduced": sha, "fixed": "", "last_affected": sha}
                        for sha in (
                            "6282ec8",
                            "50c2c31",
                            "2e9f06e",
                            "c833c95",
                            "52836e5",
                            "ebb0cfb",
                            "fc7f052",
                            "2b4ac46",
                            "9d1e0aa",
                        )
                    ],
                },
                "console": {"suppressed": True, "ranges": []},
            },
            "demo_version_labels_gateway": ["From 2.0.0, fixed in 2.4.1", "1.9.3"],
            "demo_version_labels_agent": [
                "6282ec8",
                "50c2c31",
                "2e9f06e",
                "c833c95",
                "52836e5",
                "ebb0cfb",
                "fc7f052",
                "2b4ac46",
                "9d1e0aa",
            ],
            "demo_breadcrumbs": [
                {"label": "Products", "url": "#"},
                {"label": "Acme Widget", "url": "#"},
                {"label": "Releases"},
            ],
            "demo_marked_breadcrumbs": [
                {"label": "Acme Trust Center", "url": "#", "icon": "fas fa-shield-alt"},
                {"label": "Acme Widget", "url": "#", "icon": "fas fa-box"},
            ],
            "demo_tabs": [
                {"id": "overview", "label": "Overview", "icon": "fas fa-chart-line"},
                {"id": "sboms", "label": "SBOMs", "icon": "fas fa-file-code"},
                {"id": "documents", "label": "Documents", "icon": "fas fa-file-alt"},
            ],
            "demo_page_range": [1, 2, 3, "…", 8],
            "loading_page_sections": [3, 1],
            "demo_dropdown_items": [
                {"label": "Edit", "icon": "fas fa-pen"},
                {"label": "Duplicate", "icon": "fas fa-copy"},
                {"divider": True},
                {"label": "Delete", "icon": "fas fa-trash", "danger": True},
            ],
            "demo_severity_choices": [
                {
                    "value": "critical",
                    "label": "Critical",
                    "icon": "fas fa-triangle-exclamation",
                    "variant": "severity-critical",
                },
                {"value": "high", "label": "High", "icon": "fas fa-angles-up", "variant": "severity-high"},
                {"value": "medium", "label": "Medium", "icon": "fas fa-angle-up", "variant": "severity-medium"},
                {"value": "low", "label": "Low", "icon": "fas fa-angle-down", "variant": "severity-low"},
            ],
            "demo_status_choices": [
                {
                    "value": "identified",
                    "label": "Identified",
                    "icon": "fas fa-circle-exclamation",
                    "variant": "warning",
                },
                {
                    "value": "investigating",
                    "label": "Investigating",
                    "icon": "fas fa-magnifying-glass",
                    "variant": "info",
                },
                {"value": "fix_in_progress", "label": "Fix in progress", "icon": "fas fa-wrench", "variant": "violet"},
                {"value": "resolved", "label": "Resolved", "icon": "fas fa-circle-check", "variant": "success"},
                {"value": "wont_fix", "label": "Won't fix", "icon": "fas fa-ban", "variant": "secondary"},
            ],
            # Enough rows that the last one's menu has to flip above its trigger.
            "demo_menu_rows": ["Gateway", "Vault", "Edge Agent"],
            "demo_code": (
                'curl -X POST "$SBOMIFY_URL/api/v1/sboms" \\\n'
                '  -H "Authorization: Bearer $TOKEN" \\\n'
                '  -F "file=@bom.cdx.json"'
            ),
        }
        from datetime import datetime, timezone

        from django.core.paginator import Paginator
        from django.urls import reverse

        from sbomify.apps.core.services.inventory_page import COLUMNS, HEADINGS, KINDS

        inventory_url = reverse("core:products_dashboard")
        row = {
            "id": "example",
            "name": "Example product",
            "url": inventory_url,
            "component_count": 3,
            "security_component_count": 3,
            "security_applicable": True,
            "release_count": 2,
            "counts": context["overview_demo_counts"],
            "unassessed": 1,
            "past_sla": 2,
            "stale": 1,
            "missing_sboms": 0,
            "no_policy": 0,
            "visibility": "public",
            "created_at": datetime(2026, 1, 1, tzinfo=timezone.utc),
        }
        context["value_list_demo"] = ["6282ec8", "50c2c31", "2e9f06e", "c833c95", "52836e5", ">= 2.0.0, < 2.4.1"]
        context["inventory_demo"] = {
            "base_url": inventory_url,
            "content_id": "example-inventory",
            "total": 1,
            "singular": "product",
            "kind": "products",
            "params": {"per_page": "10"},
            "products": [],
            "rows": [row],
            "headers": [
                {
                    "key": key,
                    "label": label,
                    "href": f"{inventory_url}?sort={key}&direction=desc",
                    "order": "ascending" if key == "name" else "none",
                }
                for key, label in COLUMNS["products"]
            ],
            "page": Paginator([row], 10).page(1),
            "page_range": [1],
            # Shaped like build_inventory_table's tabs, so c-inventory.tab-link
            # renders here from the same fields it reads on the real page.
            "tabs": [
                {
                    "id": key,
                    "label": key.title(),
                    "is_active": key == "products",
                    "heading": HEADINGS[key][0],
                    "subtitle": HEADINGS[key][1],
                    "document_title": f"{HEADINGS[key][0]} · sbomify",
                    "badge": badge,
                    "href": reverse(f"core:{key}_dashboard"),
                }
                for key, badge in zip(KINDS, ("1", "2", "3"), strict=True)
            ],
        }
        if request.headers.get("HX-Target") == "ds-vulnerability-report":
            return render(request, "core/components/vulnerability_demo.html.j2", context)
        return render(request, "core/design_system.html.j2", context)

    def post(self, request: HttpRequest) -> HttpResponse:
        """The bulk delete demo posts here. It deletes nothing and says what it received."""
        if not settings.DEBUG:
            raise Http404
        count = len(request.POST.getlist("ids"))
        return htmx_success_response(f"Gallery demo: {count} selected, nothing deleted.")
