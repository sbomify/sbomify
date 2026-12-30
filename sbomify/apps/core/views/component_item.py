from __future__ import annotations

from typing import Any

from django.conf import settings
from django.contrib.auth.mixins import LoginRequiredMixin
from django.http import HttpRequest, HttpResponse, HttpResponseNotFound, HttpResponseRedirect
from django.shortcuts import render
from django.urls import reverse
from django.utils.text import Truncator
from django.views import View

from sbomify.apps.core.apis import _build_item_response, get_component
from sbomify.apps.core.authz import can
from sbomify.apps.core.errors import error_response
from sbomify.apps.core.url_utils import (
    add_custom_domain_to_context,
    custom_domain_redirect,
    get_component_public_slug,
    get_public_path,
    get_workspace_public_url,
    resolve_component_identifier,
    should_redirect_to_clean_url,
    should_redirect_to_custom_domain,
)
from sbomify.apps.documents.services.documents import get_document_detail
from sbomify.apps.plugins.latest import latest_run_ids
from sbomify.apps.plugins.models import AssessmentRun
from sbomify.apps.plugins.public_assessment_utils import get_sbom_passing_assessments, passing_assessments_to_dict
from sbomify.apps.plugins.services.requirements import build_requirements
from sbomify.apps.sboms.services.sboms import get_sbom_detail
from sbomify.apps.security_advisories.references import advisory_url
from sbomify.apps.teams.branding import build_branding_context
from sbomify.apps.teams.permissions import GuestAccessBlockedMixin
from sbomify.logging import getLogger

logger = getLogger(__name__)


#: How a scanner is named to a reader. Plugin names are identifiers, not copy.
SCANNER_NAMES = {"osv": "OSV", "dependency-track": "Dependency-Track"}


class ComponentItemPublicView(View):
    @staticmethod
    def _owns_artifact(item_type: str, item_id: str, component_id: str) -> bool:
        """Is the requested artifact one this component actually holds?

        The detail services authorize the artifact's own component and never
        check it against the one in the URL. Without this, a private artifact id
        from elsewhere, requested under a gated component's URL, drew a Request
        Access page for a workspace whose approval could never release it.
        """
        from sbomify.apps.documents.services.documents import document_belongs_to_component
        from sbomify.apps.sboms.services.sboms import sbom_belongs_to_component

        if item_type == "documents":
            return document_belongs_to_component(item_id, component_id)
        return sbom_belongs_to_component(item_id, component_id)

    @staticmethod
    def _gated_denial(request: HttpRequest, component_obj: Any) -> Any:
        """The access result when a gated component is withheld from this reader.

        ``None`` when the component is not gated, when this reader holds a grant,
        or when the fetch was refused by something an access request cannot lift.
        In each of those cases the fetch failed for a reason of its own, and that
        reason is the one to report.

        The refusal is re-read through ``can``, the same front door the artifact
        fetch went through, so the gate speaks for that decision rather than
        offering a second opinion on it. ``can`` gates a scoped API token's
        actions before it consults visibility at all, and no approval widens a
        token's scopes: when the two disagree on why, the denial was not the gate
        and a Request Access page would be an answer to a question nobody asked.
        """
        from sbomify.apps.core.services.access_control import check_component_access
        from sbomify.apps.sboms.models import Component as SbomComponent

        if component_obj.visibility != SbomComponent.Visibility.GATED:
            return None

        decision = can(request, "component:access", component_obj)
        if decision:
            return None

        result = check_component_access(request, component_obj)
        if result.has_access or result.reason != decision.reason or not result.requires_access_request:
            return None
        return result

    @staticmethod
    def _render_access_gate(
        request: HttpRequest,
        result: Any,
        component_obj: Any,
        resolved_id: str,
        identifier: str,
        item_type: str,
    ) -> HttpResponse:
        """The "Request Access" page standing in for a gated artifact."""
        from sbomify.apps.core.services.access_control import gated_denial_copy, pending_request_needs_nda

        team = component_obj.team
        is_custom_domain = getattr(request, "is_custom_domain", False)
        subject = {"documents": "document", "sboms": "SBOM", "vex": "VEX", "cbom": "CBOM"}.get(item_type, "artifact")

        # Built from the identifier the reader arrived on rather than from the
        # component's computed slug. Those differ for a gated component sharing
        # its slug with a public one, where the resolver's public-wins tie-break
        # leaves the id as the only form that comes back here: rebuilding the
        # slug would point the way back, and the NDA action, at the other
        # component's page.
        component_url = get_public_path("component", resolved_id, is_custom_domain=is_custom_domain, slug=identifier)

        # Which position in the access flow this reader is at decides both the
        # message and the action; the service already worked that out.
        message, offer_action, action_is_nda = gated_denial_copy(
            result, subject, nda_outstanding=pending_request_needs_nda(request.user, team)
        )
        action_url = None
        if offer_action:
            # The component page resolves, and where necessary creates, the
            # access request the signing URL needs. That is a write this read
            # path must not do, so the NDA action routes through it.
            if action_is_nda:
                action_url = component_url
            elif team:
                action_url = reverse("documents:request_access", kwargs={"workspace_key": team.key})

        return render(
            request,
            "core/access_denied_message.html.j2",
            {
                # The gate is still the workspace's own Trust Center page, so it
                # wears their logo, title and accent rather than sbomify's.
                "brand": build_branding_context(team),
                "error_message": message,
                "request_access_url": action_url,
                "action_label": "Sign NDA" if action_is_nda else "Request Access",
                "action_icon": "fa-file-signature" if action_is_nda else "fa-key",
                "back_url": component_url,
            },
            status=403,
        )

    def get(self, request: HttpRequest, component_id: str, item_type: str, item_id: str) -> HttpResponse:
        # Resolve component by slug (on custom domains) or ID (on main app)
        component_obj = resolve_component_identifier(request, component_id)
        if not component_obj:
            return error_response(request, HttpResponseNotFound("Component not found"))

        # Use the resolved component's ID for API calls
        resolved_id = component_obj.id
        component_slug = get_component_public_slug(component_obj, request)

        status_code, component = get_component(request, resolved_id, return_instance=True)
        if status_code != 200:
            return error_response(
                request, HttpResponse(status=status_code, content=component.get("detail", "Unknown error"))
            )

        if item_type in ("sboms", "vex", "cbom"):
            result = get_sbom_detail(request, item_id)
        elif item_type == "documents":
            result = get_document_detail(request, item_id)
        else:
            return error_response(request, HttpResponseNotFound("Unknown component type"))

        if result.ok and not self._owns_artifact(item_type, item_id, resolved_id):
            return error_response(request, HttpResponseNotFound("Artifact not found"))

        # A gated component is published — it is listed on the Trust Center and
        # its component page renders a "Request Access" gate. Reaching an
        # artifact inside it without a grant is the same gate, not a dead end:
        # the fetch 403s, and the generic error page left a reader who had just
        # been told to request access with "Forbidden" and nowhere to go.
        #
        # Only a 403, only after the fetch, and only for an artifact this
        # component holds: both services resolve the artifact before they check
        # access, so an id that names nothing is still Not Found rather than a
        # gate for something that was never there, and an id belonging to some
        # other component is that component's answer to give, not this one's.
        denial = None
        if not result.ok and result.status_code == 403 and self._owns_artifact(item_type, item_id, resolved_id):
            denial = self._gated_denial(request, component_obj)
        if not result.ok and denial is None:
            return error_response(
                request,
                HttpResponse(status=result.status_code or 400, content=result.error or "Unknown error"),
            )

        # Redirect to custom domain if team has a verified one and we're not already on it
        # OR redirect from /public/ URL to clean URL on custom domain
        if component.team and (
            should_redirect_to_custom_domain(request, component.team) or should_redirect_to_clean_url(request)
        ):
            path = get_public_path(
                "component",
                resolved_id,
                is_custom_domain=True,
                slug=component_slug,
                item_type=item_type,
                item_id=item_id,
            )
            redirect = custom_domain_redirect(component.team, path, request.is_secure())
            if redirect is not None:
                return redirect

        # After the redirect, so a gated artifact lands on the workspace's own
        # domain exactly as a public one does; a gate served from the app domain
        # would send the reader on to request access somewhere they never were.
        if denial is not None:
            return self._render_access_gate(request, denial, component_obj, resolved_id, component_id, item_type)

        item = result.value

        brand = build_branding_context(component.team)

        # Get workspace public URL for breadcrumbs
        workspace_public_url = get_workspace_public_url(request, component.team)

        # Get passing assessments for SBOMs
        passing_assessments = []
        if item_type == "sboms":
            sbom_passing = get_sbom_passing_assessments(item_id)
            passing_assessments = passing_assessments_to_dict(sbom_passing)

        context = {
            "APP_BASE_URL": settings.APP_BASE_URL,
            "brand": brand,
            "item": item,
            "item_type": item_type,
            "component": _build_item_response(request, component, "component"),
            "passing_assessments": passing_assessments,
            "workspace_public_url": workspace_public_url,
        }
        add_custom_domain_to_context(request, context, component.team)

        return render(request, "core/component_item_public.html.j2", context)


class ComponentItemView(GuestAccessBlockedMixin, LoginRequiredMixin, View):
    def dispatch(self, request: Any, *args: Any, **kwargs: Any) -> Any:
        # On custom domains, serve public content instead
        if getattr(request, "is_custom_domain", False):
            return ComponentItemPublicView.as_view()(request, *args, **kwargs)
        return super().dispatch(request, *args, **kwargs)

    def get(self, request: HttpRequest, component_id: str, item_type: str, item_id: str) -> HttpResponse:
        # Fetch the component for context (needed for title and other template elements)
        # return_instance gives the access-checked model in one query; the
        # template reads attributes/methods off it directly. Error responses
        # are dicts regardless of the flag.
        status_code, component = get_component(request, component_id, return_instance=True)
        if status_code != 200:
            return error_response(
                request, HttpResponse(status=status_code, content=component.get("detail", "Unknown error"))
            )

        # get_component lets anyone in on a public or gated component. This page is the
        # internal one, so everyone else gets the public page, as on the component's own.
        if not can(request, "component:read_internal", component):
            return ComponentItemPublicView().get(request, component_id, item_type, item_id)

        # That answer is about the component in the URL, so the artifact has to be one of its own.
        if not ComponentItemPublicView._owns_artifact(item_type, item_id, component_id):
            return error_response(request, HttpResponseNotFound("Artifact not found"))

        vulnerability_summary = None
        assessment_runs = None
        signature_status = None
        vex_suppressions = None
        vex_suppression_terms: list[str] = []
        vex_suppression_states: list[str] = []
        vex_suppression_scopes: list[str] = []
        vex_statement_limit = None

        # VEX and CBOM artifacts are SBOM-backed rows served under their own paths.
        is_vex = item_type == "vex"
        is_cbom = item_type == "cbom"
        is_sbom_backed = item_type in ("sboms", "vex", "cbom")

        if is_sbom_backed:
            result = get_sbom_detail(request, item_id)
            if not result.ok:
                return error_response(
                    request,
                    HttpResponse(status=result.status_code or 400, content=result.error or "Unknown error"),
                )
            item = result.value

            if item and item.get("signature_blob_key"):
                from sbomify.apps.plugins.services.signature_status import get_signature_status

                status_result = get_signature_status(item_id)
                signature_status = status_result.value if status_result.ok else None

            from sbomify.apps.sboms.models import SBOM
            from sbomify.apps.vulnerability_scanning.vex import vex_suppression_rows

            sbom_row = SBOM.objects.filter(pk=item_id).only("id", "bom_type", "sbom_filename", "version").first()
            actual_bom_type = sbom_row.bom_type if sbom_row else None
            # Keep the URL canonical: a VEX opens under /vex/, a CBOM under /cbom/,
            # everything else under /sboms/. Redirect a mismatched path.
            canonical_type = {SBOM.BomType.VEX.value: "vex", SBOM.BomType.CBOM.value: "cbom"}.get(
                actual_bom_type or "", "sboms"
            )
            if item_type != canonical_type:
                return HttpResponseRedirect(
                    reverse("core:component_item", args=[component_id, canonical_type, item_id])
                )

            # For a VEX artifact, list exactly which vulnerabilities it suppresses.
            if actual_bom_type == SBOM.BomType.VEX:
                vex_suppressions = vex_suppression_rows(sbom_row)

                # A VEX statement usually names one id; the component's scanners
                # know the full alias set (OSV publishes the GHSA↔CVE mapping),
                # so enrich each row from the merged scan findings.
                if vex_suppressions:
                    from sbomify.apps.vulnerability_scanning.utils import merge_findings_by_alias

                    # Scope to the artifact's own component — the URL segment is
                    # only canonical after the redirect above.
                    own_component_id = item.get("component_id") or component_id  # type: ignore[union-attr]
                    latest_sbom_id = (
                        SBOM.objects.filter(component_id=own_component_id, bom_type=SBOM.BomType.SBOM)
                        .order_by("-created_at")
                        .values_list("id", flat=True)
                        .first()
                    )
                    alias_map: dict[str, list[str]] = {}
                    if latest_sbom_id:
                        # Two phases: the winning run ids first, touching no JSON
                        # and no run history, then `result` for just those winners.
                        winner_ids = latest_run_ids(
                            AssessmentRun.objects.filter(category="security", status="completed"), [latest_sbom_id]
                        )
                        provider_results = list(
                            AssessmentRun.objects.filter(id__in=winner_ids).values_list("result", flat=True)
                        )
                        for finding in merge_findings_by_alias(provider_results)["findings"]:
                            id_set = [i for i in [finding.get("id"), *(finding.get("aliases") or [])] if i]
                            for advisory_id in id_set:
                                alias_map[str(advisory_id).lower()] = [str(i) for i in id_set]
                    for row in vex_suppressions:
                        known = {row["id"], *row["aliases"]}
                        for advisory_id in list(known):
                            known.update(alias_map.get(advisory_id.lower(), []))
                        display_id = next((i for i in sorted(known) if i.upper().startswith("CVE-")), row["id"])
                        row["id"] = display_id
                        row["aliases"] = sorted(i for i in known if i != display_id)

                vex_suppression_terms = [
                    f"{r['id']} {' '.join(r['aliases'])} {r['package']} {r['state']} {r['justification']}".lower()
                    for r in vex_suppressions
                ]
                vex_suppression_states = [r["state"] for r in vex_suppressions]
                # A row's full package list goes out once per list, however many
                # rows share it, and the row points at it.
                scope_index: dict[str, int] = {}
                for row in vex_suppressions:
                    scope = row["scope"]
                    row["scope"] = scope_index.setdefault(scope, len(scope_index)) if scope else -1
                vex_suppression_scopes = list(scope_index)
                # The browser gets the rows as data and builds only the page on
                # screen, so the link and the shortened note are worked out here.
                for row in vex_suppressions:
                    row["url"] = advisory_url(row["id"], row["aliases"])
                    row["note"] = row["justification"] or Truncator(row["detail"]).chars(60)
                    if not row["justification"]:
                        row["detail"] = ""

                from sbomify.apps.vulnerability_scanning.vex_formats import MAX_VEX_STATEMENTS

                # Statements past the limit are dropped when the document is read,
                # so reaching it is the only sign some may be missing.
                if len(vex_suppressions) >= MAX_VEX_STATEMENTS:
                    vex_statement_limit = MAX_VEX_STATEMENTS
            # Get latest vulnerability scan for this SBOM from AssessmentRun
            component_id_from_item = item.get("component_id") or component_id  # type: ignore[union-attr]
            has_scan = AssessmentRun.objects.filter(
                sbom_id=item_id,
                sbom__component_id=component_id_from_item,
                category="security",
                status="completed",
            ).exists()
            if has_scan:
                # Actionable counts from every provider's latest run, merged by
                # alias and filtered through the component's VEX — the same math
                # as the component page badge, so the numbers agree everywhere.
                from sbomify.apps.vulnerability_scanning.utils import (
                    extract_finding_rows,
                    merge_findings_by_alias,
                    result_scanned_nothing,
                    severity_counts_from_rows,
                )
                from sbomify.apps.vulnerability_scanning.vex import load_vex_suppressions

                # Two phases, as in the VEX alias-enrichment block above: winner
                # ids first, so no historical rescan's `result` blob is read.
                winner_ids = latest_run_ids(
                    AssessmentRun.objects.filter(category="security", status="completed"), [item_id]
                )
                # Excluded in the database, not in Python: result can be
                # multi-megabyte and TOASTed, and result_skipped exists as a
                # denormalised copy so a reader can tell a skip apart without
                # fetching the blob. Filtering here would have pulled every
                # blob only to discard it, which is worst in exactly the case
                # this fixes, where every run is a skip.
                #
                # A skipped run contributes no vulnerabilities and zero
                # severity counts for the opposite reason a clean one does:
                # nothing was examined. It is not an empty result. It carries
                # bookkeeping of its own, a status finding naming the reason
                # and the counts that go with it, but none of that is a
                # vulnerability and none of it reaches these numbers.
                # Counting such a run here put "0 total findings" and a scan
                # date above a Yocto SBOM whose two scanners had both declined
                # it, which reads as a clean bill of health on a build nothing
                # looked at. Every run skipped means there is no scan to
                # summarise.
                provider_runs = [
                    (name, result, created_at)
                    for name, result, created_at in AssessmentRun.objects.filter(id__in=winner_ids)
                    .exclude(result_skipped=True)
                    .values_list("plugin_name", "result", "created_at")
                    # result_skipped is tri-state and null means "unknown", so
                    # a row written before the column existed still gets read
                    # properly here. Only rows the database kept reach this,
                    # and their result is needed for the counts regardless, so
                    # the second check costs nothing.
                    if not result_scanned_nothing(result)
                ]
                merged = merge_findings_by_alias([result for _, result, _ in provider_runs])
                rows = extract_finding_rows(
                    merged, load_vex_suppressions(component_id_from_item, sbom_row.version if sbom_row else None)
                )
                if rows:
                    counts = severity_counts_from_rows(rows)
                else:
                    # Summary-only results (no findings list) still carry counts.
                    from sbomify.apps.vulnerability_scanning.utils import extract_severity_counts

                    counts = max(
                        (extract_severity_counts(result) for _, result, _ in provider_runs),
                        key=lambda c: c["total"],
                        default={"total": 0, "critical": 0, "high": 0, "medium": 0, "low": 0, "suppressed": 0},
                    )
                if provider_runs:
                    # Dated from the runs the card is actually reporting. Taking
                    # the newest run here would stamp a provider that scanned with
                    # the time a later provider declined, so the card would read
                    # as "scanned then, found nothing" for a moment when nothing
                    # was scanned.
                    vulnerability_summary = {
                        **counts,
                        "provider": ", ".join(sorted({SCANNER_NAMES.get(name, name) for name, _, _ in provider_runs})),
                        "scan_date": max(created_at for _, _, created_at in provider_runs),
                    }

            # Get assessment runs for this SBOM
            try:
                from sbomify.apps.plugins.apis import get_sbom_assessments
                from sbomify.apps.plugins.services.coverage import get_assessment_coverage

                # The card loops `latest_runs` alone, reads counts from each
                # run's summary, and shows one title; the findings list behind
                # it is fetched when a reader opens the card. Asking for the
                # whole response built every finding of every run twice, which
                # is how this page reached 31 MB and a 504 on a
                # four-thousand-finding scan.
                assessment_response = get_sbom_assessments(request, item_id, findings_limit=1, include_history=False)
                # Use mode='json' to ensure datetime objects are serialized as ISO strings
                assessment_runs = assessment_response.model_dump(mode="json")
                coverage = get_assessment_coverage(item_id, component.team, assessment_runs["latest_runs"])
                if coverage.ok and coverage.value is not None:
                    assessment_runs["plugins_enabled"] = coverage.value.plugins_enabled
                    assessment_runs["plan_excludes_plugins"] = coverage.value.plan_excludes_plugins
                    assessment_runs["unassessed_plugins"] = coverage.value.unassessed
                    for run in assessment_runs["latest_runs"]:
                        run["current_version"] = coverage.value.outdated.get(run["plugin_name"])
                        run["run_blocked"] = run["plugin_name"] not in coverage.value.runnable
                requirements = build_requirements(assessment_runs["latest_runs"])
                if requirements.ok:
                    assessment_runs["requirements"] = requirements.value
            except Exception:
                # Degrade to no assessments section rather than failing the page,
                # but leave a trace — a silent None here hides real data problems.
                logger.exception("Failed to fetch assessments for SBOM %s; rendering without them", item_id)
                assessment_runs = None

        elif item_type == "documents":
            result = get_document_detail(request, item_id)
            if not result.ok:
                return error_response(
                    request,
                    HttpResponse(status=result.status_code or 400, content=result.error or "Unknown error"),
                )
            item = result.value

        else:
            return error_response(request, HttpResponseNotFound("Unknown component type"))

        from sbomify.apps.vulnerability_scanning.product_triage import triage_products

        can_triage = can(request, "artifact:publish_vex", component)
        # Same tier the rerun endpoint enforces, so the button is only offered
        # to a caller the API would actually accept.
        can_rerun = can(request, "component:manage", component)
        # sbom:delete is the DELETE tier, which neither a member nor an operator holds.
        can_delete_sbom = can(request, "sbom:delete", component)
        can_manage_plugins = can(request, "workspace:administer", component.team)

        # The header takes the copy chip and breadcrumb trail as lists.
        if is_vex:
            item_kind = "VEX"
        elif is_cbom:
            item_kind = "CBOM"
        elif is_sbom_backed:
            item_kind = "SBOM"
        else:
            item_kind = "Document"
        header_copy_values = [{"value": item_id, "title": f"ID: {item_id} (click to copy)"}]
        breadcrumb_items = [
            {"label": component.name, "url": reverse("core:component_details", args=[component_id])},
            {"label": f"{item_kind} Details"},
        ]

        return render(
            request,
            "core/component_item.html.j2",
            {
                "APP_BASE_URL": settings.APP_BASE_URL,
                "item": item,
                "item_type": item_type,
                "header_copy_values": header_copy_values,
                "breadcrumb_items": breadcrumb_items,
                "component": component,
                "component_id": component_id,
                "vulnerability_summary": vulnerability_summary,
                "assessment_runs": assessment_runs,
                "signature_status": signature_status,
                "vex_suppressions": vex_suppressions,
                "vex_suppression_terms": vex_suppression_terms,
                "vex_suppression_states": vex_suppression_states,
                "vex_suppression_scopes": vex_suppression_scopes,
                "vex_statement_limit": vex_statement_limit,
                "is_vex": is_vex,
                "is_cbom": is_cbom,
                "is_sbom_backed": is_sbom_backed,
                "can_triage": can_triage,
                "triage_products": triage_products(component_id) if can_triage else [],
                "can_rerun": can_rerun,
                "can_delete_sbom": can_delete_sbom,
                "can_manage_plugins": can_manage_plugins,
                "team_key": component.team.key,
            },
        )
