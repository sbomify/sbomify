"""Spotlight destinations: the registry's integrity and the ranking rules.

The registry test is the important one — it fails loudly on a URL name that
does not resolve, so a typo in the JSON cannot ship as a dead palette entry.
"""

from __future__ import annotations

import pytest
from django.urls import reverse

from sbomify.apps.core.spotlight import SECTION_ORDER, initial_suggestions, load_destinations, search_destinations


class TestRegistryIntegrity:
    def test_every_destination_resolves(self):
        """A typo'd url_name would 404 a user; fail here instead."""
        unresolved = [d.url_name for d in load_destinations() if d.resolve(workspace_key="AAAAAAAA") is None]

        assert unresolved == []

    def test_every_section_is_known(self):
        unknown = {d.section for d in load_destinations()} - set(SECTION_ORDER)

        assert unknown == set()

    def test_every_destination_has_keywords(self):
        """The title is matched separately, so keywords exist to carry the
        words we do NOT use in the UI. An entry without them is a missed
        synonym, not a valid minimal entry."""
        bare = [d.title for d in load_destinations() if not d.keywords]

        assert bare == []

    def test_titles_are_unique_within_a_section(self):
        seen = {(d.section, d.title) for d in load_destinations()}

        assert len(seen) == len(load_destinations())

    def test_the_registry_is_not_empty(self):
        assert len(load_destinations()) > 10


class TestRanking:
    def _titles(self, query, **kwargs):
        kwargs.setdefault("role", "owner")
        kwargs.setdefault("workspace_key", "AAAAAAAA")
        return [r["title"] for r in search_destinations(query, **kwargs)]

    def test_a_title_prefix_leads(self):
        assert self._titles("plug")[0] == "Plugins"

    def test_a_synonym_finds_the_page_that_does_not_use_the_word(self):
        """Nothing in the UI says "api key"; someone typing it still wants
        the tokens tab."""
        assert "API tokens" in self._titles("api key")

    def test_another_synonym_path(self):
        assert "Billing" in self._titles("subscription")
        assert "Branding" in self._titles("logo")
        assert "Members" in self._titles("invite")

    def test_an_exact_title_beats_a_keyword_match(self):
        results = self._titles("billing")

        assert results[0] == "Billing"

    def test_an_empty_query_returns_nothing(self):
        assert search_destinations("") == []

    def test_results_are_stable_across_identical_queries(self):
        """A palette that reshuffles under the cursor is worse than a
        slightly worse-ranked one."""
        assert self._titles("se") == self._titles("se")

    def test_the_limit_is_honoured(self):
        assert len(search_destinations("e", role="owner", workspace_key="AAAAAAAA", limit=3)) == 3


class TestRoleVisibility:
    def test_a_guest_does_not_see_admin_destinations(self):
        titles = [r["title"] for r in search_destinations("token", role="guest", workspace_key="AAAAAAAA")]

        assert "API tokens" not in titles

    def test_every_internal_role_finds_what_its_views_admit(self):
        """The API tokens tab (and the MCP server entry that points at it) and
        the vulnerability pages admit every internal role, so search finds them
        for each one, the operator included."""
        from sbomify.apps.core.authz import READ_INTERNAL

        for role in READ_INTERNAL:
            titles = {
                r["title"]
                for query in ("api key", "mcp", "vulnerability scans", "vulnerability trends", "cryptography")
                for r in search_destinations(query, role=role, workspace_key="AAAAAAAA")
            }
            assert {
                "API tokens",
                "MCP server (AI agents)",
                "Vulnerabilities",
                "Vulnerability trends",
                "Cryptography",
            } <= titles, role

    def test_an_owner_sees_owner_only_destinations(self):
        titles = [r["title"] for r in search_destinations("billing", role="owner", workspace_key="AAAAAAAA")]

        assert "Billing" in titles

    def test_an_admin_does_not_see_owner_only_destinations(self):
        titles = [r["title"] for r in search_destinations("billing", role="admin", workspace_key="AAAAAAAA")]

        assert "Billing" not in titles

    def test_a_blank_role_sees_only_unrestricted_entries(self):
        """No workspace in session is the safe default: a palette entry is a
        hint that a feature exists."""
        titles = [r["title"] for r in search_destinations("workspace", role="", workspace_key="AAAAAAAA")]

        assert "Workspace settings" not in titles
        assert "Switch workspace" in titles


class TestUrlBuilding:
    def _find(self, title, **kwargs):
        kwargs.setdefault("role", "owner")
        kwargs.setdefault("workspace_key", "AAAAAAAA")
        for result in search_destinations(title.lower(), **kwargs):
            if result["title"] == title:
                return result
        return None

    def test_a_fragment_destination_carries_its_tab(self):
        result = self._find("API tokens")

        assert result is not None
        assert result["url"].endswith("#tokens")

    def test_a_create_destination_points_at_its_page(self):
        # The create flows are pages now, not dashboard modals, so the
        # destination lands on the form itself.
        result = self._find("New product")

        assert result is not None
        assert result["url"] == "/products/new/"

    def test_a_team_scoped_destination_is_dropped_without_a_workspace(self):
        """Better a missing row than a link that 500s on reverse()."""
        titles = [r["title"] for r in search_destinations("supplier", role="owner", workspace_key="")]

        assert "Suppliers" not in titles


@pytest.mark.django_db
class TestSearchEndpoint:
    def test_destinations_outrank_a_same_named_product(self, client, sample_team_with_owner_member):
        """The whole point of the brief: navigation first, assets last."""
        from sbomify.apps.core.models import Product
        from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session

        member = sample_team_with_owner_member
        Product.objects.create(team=member.team, name="Billing")
        setup_authenticated_client_session(client, member.team, member.user)

        body = client.get(reverse("core:search"), {"q": "billing"}).json()

        assert body["results"][0]["title"] == "Billing"
        assert body["results"][0]["section"] == "settings"
        # The product is still findable, just below.
        assert any(r["section"] == "assets" for r in body["results"])

    def test_the_legacy_keys_still_populate(self, client, sample_team_with_owner_member):
        from sbomify.apps.core.models import Product
        from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session

        member = sample_team_with_owner_member
        Product.objects.create(team=member.team, name="Gateway")
        setup_authenticated_client_session(client, member.team, member.user)

        body = client.get(reverse("core:search"), {"q": "gateway"}).json()

        assert [p["name"] for p in body["products"]] == ["Gateway"]

    def test_a_short_query_returns_the_empty_shape(self, client, sample_team_with_owner_member):
        """Authenticated on purpose: the same body is what an expired session
        used to get, and the point is that these two are now different."""
        from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session

        member = sample_team_with_owner_member
        setup_authenticated_client_session(client, member.team, member.user)

        response = client.get(reverse("core:search"), {"q": "a"})

        assert response.status_code == 200
        assert response.json() == {"products": [], "components": [], "results": []}


@pytest.mark.django_db
class TestWhoIsAsking:
    """A redirect cannot be followed by a fetch, so both mixins answer in JSON.

    They must not answer with the *same* JSON. An empty result set is a true
    answer for a guest and a false one for a session that just expired: it says
    the workspace is empty and hides the reason.
    """

    XHR = {"HTTP_X_REQUESTED_WITH": "XMLHttpRequest"}

    def test_an_expired_session_is_told_so(self, client):
        response = client.get(reverse("core:search"), {"q": "gateway"}, **self.XHR)

        assert response.status_code == 401
        assert response.json()["authenticated"] is False
        # The shape that would have said "your workspace has nothing in it".
        assert "results" not in response.json()

    def test_a_guest_gets_an_empty_result_set(self, client, sample_team_with_owner_member):
        from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
        from sbomify.apps.teams.models import Member

        member = sample_team_with_owner_member
        setup_authenticated_client_session(client, member.team, member.user)
        Member.objects.filter(pk=member.pk).update(role="guest")

        response = client.get(reverse("core:search"), {"q": "gateway"}, **self.XHR)

        assert response.status_code == 200
        assert response.json() == {"products": [], "components": [], "results": []}

    def test_a_browser_navigation_still_redirects(self, client):
        """Without the XHR header this is a page request, and a redirect to the
        login page is the right answer to it."""
        response = client.get(reverse("core:search"), {"q": "gateway"})

        assert response.status_code == 302


class TestRootLevelCoverage:
    """Every root-level page a person can reach by clicking must be reachable
    by typing — the palette is only a navigation tool if it covers the app."""

    def _titles(self, query):
        return [r["title"] for r in search_destinations(query, role="owner", workspace_key="AAAAAAAA")]

    @pytest.mark.parametrize(
        "query,expected",
        [
            ("cra", "Compliance"),
            ("compliance", "Compliance"),
            ("trends", "Vulnerability trends"),
            ("access request", "Access requests"),
            ("nda requests", "Access requests"),
            ("my profile", "My account settings"),
            ("upgrade", "Upgrade plan"),
            ("enterprise", "Contact enterprise sales"),
        ],
    )
    def test_root_level_pages_are_reachable(self, query, expected):
        assert expected in self._titles(query)

    @pytest.mark.parametrize("query", ["ghsa", "pysec", "osv"])
    def test_an_advisory_database_name_finds_vulnerabilities(self, query):
        assert "Vulnerabilities" in self._titles(query)

    def test_a_shorter_title_wins_an_equal_match(self):
        """ "plug" should land on Plugins, not Plugin summary."""
        assert self._titles("plug")[0] == "Plugins"


@pytest.mark.django_db
class TestEntitySearch:
    """The "find my stuff" half: a CVE, a release, a document — the things a
    person pastes into the bar that are not pages."""

    def _search(self, client, member, q):
        from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session

        setup_authenticated_client_session(client, member.team, member.user)
        return client.get(reverse("core:search"), {"q": q}).json()["results"]

    def test_a_release_version_is_findable(self, client, sample_team_with_owner_member):
        from sbomify.apps.core.models import Product, Release

        member = sample_team_with_owner_member
        product = Product.objects.create(team=member.team, name="Gateway Platform")
        Release.objects.create(product=product, name="v4.2.0", version="4.2.0")

        results = self._search(client, member, "4.2.0")

        assert any(r["section"] == "releases" and "Gateway Platform" in r["title"] for r in results)

    def test_an_advisory_is_findable_by_its_cve(self, client, sample_team_with_owner_member):
        from sbomify.apps.security_advisories.models import AdvisoryVulnerability, SecurityAdvisory

        member = sample_team_with_owner_member
        advisory = SecurityAdvisory.objects.create(team=member.team, title="Auth bypass")
        AdvisoryVulnerability.objects.create(advisory=advisory, cve_id="CVE-2026-31337")

        results = self._search(client, member, "CVE-2026-31337")

        assert any(r["section"] == "advisories" and "Auth bypass" in r["title"] for r in results)

    def test_entities_never_outrank_a_destination(self, client, sample_team_with_owner_member):
        from sbomify.apps.core.models import Product, Release

        member = sample_team_with_owner_member
        product = Product.objects.create(team=member.team, name="Zeta")
        Release.objects.create(product=product, name="billing", version="billing")

        results = self._search(client, member, "billing")

        assert results[0]["title"] == "Billing"
        assert results[0]["section"] == "settings"


@pytest.fixture
def triage_store(mocker):
    """In-memory object store for the triage VEX, and no reapply task."""
    store: dict[str, bytes] = {}

    def upload(content: bytes) -> str:
        name = f"vex-{len(store)}.json"
        store[name] = content
        return name

    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_sbom", side_effect=upload)
    mocker.patch("sbomify.apps.core.object_store.StorageClient.get_sbom_data", side_effect=lambda name: store.get(name))
    mocker.patch("sbomify.apps.sboms.services.sboms.schedule_vex_reapply")
    return store


@pytest.mark.django_db
class TestVulnerabilitySearch:
    """A pasted vulnerability id answers "where does this stand here?": what the
    latest scans report, what was decided, and plainly when nothing reports it."""

    def _get(self, client, member, q):
        from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session

        setup_authenticated_client_session(client, member.team, member.user)
        return client.get(reverse("core:search"), {"q": q}).json()

    def _scan(self, component, findings, *, version="1.0"):
        from sbomify.apps.plugins.models import AssessmentRun
        from sbomify.apps.sboms.models import SBOM
        from sbomify.apps.vulnerability_scanning.findings import sync_findings

        sbom = SBOM.objects.create(name=component.name, component=component, version=version, format="cyclonedx")
        run = AssessmentRun.objects.create(
            sbom=sbom,
            plugin_name="osv",
            category="security",
            status="completed",
            result={"findings": findings, "summary": {"total_findings": len(findings)}},
        )
        sync_findings(run)
        return sbom

    def _finding(self, advisory_id, *, aliases=(), state=None):
        finding = {
            "id": advisory_id,
            "aliases": list(aliases),
            "severity": "high",
            "component": {"name": "django", "version": "5.2.17", "ecosystem": "PyPI"},
        }
        if state:
            finding["analysis_state"] = state
        return finding

    def _component(self, member, name):
        from sbomify.apps.core.models import Component

        return Component.objects.create(team=member.team, name=name)

    def _section(self, payload, section):
        return [r for r in payload["results"] if r["section"] == section]

    def test_the_latest_scan_reporting_it_is_found(self, client, sample_team_with_owner_member):
        member = sample_team_with_owner_member
        component = self._component(member, "Python Stack")
        self._scan(component, [self._finding("CVE-2026-990001")])

        payload = self._get(client, member, "CVE-2026-990001")

        [row] = self._section(payload, "findings")
        assert row["title"] == "CVE-2026-990001 · high · Python Stack"
        page = reverse("core:component_details", kwargs={"component_id": component.id})
        assert row["url"] == f"{page}?search=CVE-2026-990001#component-vulnerabilities"
        assert not payload["unreported_vulnerability"]

    def test_an_alias_finds_a_finding_filed_under_another_id(self, client, sample_team_with_owner_member):
        """OSV files a PyPI advisory under GHSA or PYSEC and lists the CVE as an alias."""
        member = sample_team_with_owner_member
        component = self._component(member, "Python Stack")
        self._scan(
            component,
            [
                self._finding("GHSA-aaaa-bbbb-cccc", aliases=["CVE-2026-990002", "PYSEC-2026-1"]),
                self._finding("PYSEC-2026-1", aliases=["CVE-2026-990002"]),
            ],
        )

        payload = self._get(client, member, "cve-2026-990002")

        assert [r["title"] for r in self._section(payload, "findings")] == ["CVE-2026-990002 · high · Python Stack"]

    def test_an_older_sbom_reporting_it_does_not_count(self, client, sample_team_with_owner_member):
        """Fixed in the newest version: the component no longer reports it."""
        from datetime import timedelta

        from django.utils import timezone

        from sbomify.apps.sboms.models import SBOM

        member = sample_team_with_owner_member
        component = self._component(member, "Fixed Stack")
        old = self._scan(component, [self._finding("CVE-2026-990003")], version="1.0")
        SBOM.objects.filter(pk=old.pk).update(created_at=timezone.now() - timedelta(days=1))
        self._scan(component, [], version="1.1")

        payload = self._get(client, member, "CVE-2026-990003")

        assert self._section(payload, "findings") == []
        assert payload["unreported_vulnerability"]

    def test_a_vex_decision_is_shown_on_the_row_not_hidden(self, client, sample_team_with_owner_member):
        """The scan still reports it, so hiding it would say nothing reports it."""
        member = sample_team_with_owner_member
        component = self._component(member, "Ruled-out Gateway")
        self._scan(component, [self._finding("CVE-2026-990004", state="not_affected")])

        payload = self._get(client, member, "CVE-2026-990004")

        [row] = self._section(payload, "findings")
        assert row["title"] == "CVE-2026-990004 · Not affected · Ruled-out Gateway"
        assert "status=decided" in row["url"]

    def test_open_rows_lead_decided_ones(self, client, sample_team_with_owner_member):
        member = sample_team_with_owner_member
        self._scan(self._component(member, "API"), [self._finding("CVE-2026-990012", state="not_affected")])
        self._scan(self._component(member, "Worker"), [self._finding("CVE-2026-990012")])

        payload = self._get(client, member, "CVE-2026-990012")

        assert [r["title"] for r in self._section(payload, "findings")] == [
            "CVE-2026-990012 · high · Worker",
            "CVE-2026-990012 · Not affected · API",
        ]

    def test_a_triage_decision_on_an_unreported_id_is_found(self, client, sample_team_with_owner_member, triage_store):
        from sbomify.apps.vulnerability_scanning.triage import TriageDecision, apply_triage_decisions

        member = sample_team_with_owner_member
        component = self._component(member, "Python Stack")
        apply_triage_decisions(
            component,
            [
                TriageDecision(
                    vuln_id="CVE-2026-990005",
                    state="not_affected",
                    justification="code_not_present",
                    aliases=("GHSA-dddd-eeee-ffff",),
                )
            ],
        )

        payload = self._get(client, member, "ghsa-dddd-eeee-ffff")

        [row] = self._section(payload, "triage")
        assert row["title"] == "GHSA-dddd-eeee-ffff · Not affected · Python Stack"
        assert payload["unreported_vulnerability"]

    def test_a_release_shipping_it_is_found(self, client, sample_team_with_owner_member):
        from sbomify.apps.core.models import Product, Release, ReleaseArtifact

        member = sample_team_with_owner_member
        component = self._component(member, "Python Stack")
        sbom = self._scan(component, [self._finding("CVE-2026-990006")])
        product = Product.objects.create(team=member.team, name="sbomify")
        release = Release.objects.create(product=product, name="v26.12.0", version="26.12.0")
        ReleaseArtifact.objects.create(release=release, sbom=sbom)

        payload = self._get(client, member, "CVE-2026-990006")

        [row] = [r for r in self._section(payload, "releases") if "CVE" in r["title"]]
        assert row["title"] == "26.12.0 · sbomify · CVE-2026-990006"
        page = reverse("vulnerability_scanning:vulnerability_scans", args=[member.team.key])
        assert row["url"] == f"{page}?product={product.id}&release={release.id}&search=CVE-2026-990006"

    def test_unreleased_sboms_do_not_crowd_out_a_release(self, client, sample_team_with_owner_member):
        from sbomify.apps.core.models import Product, Release, ReleaseArtifact
        from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session

        member = sample_team_with_owner_member
        for index in range(6):
            self._scan(self._component(member, f"Unreleased {index}"), [self._finding("CVE-2026-990011")])
        sbom = self._scan(self._component(member, "Shipped"), [self._finding("CVE-2026-990011")])
        release = Release.objects.create(
            product=Product.objects.create(team=member.team, name="sbomify"), name="v1", version="1.0.0"
        )
        ReleaseArtifact.objects.create(release=release, sbom=sbom)
        setup_authenticated_client_session(client, member.team, member.user)

        payload = client.get(reverse("core:search"), {"q": "CVE-2026-990011", "limit": 1}).json()

        assert [r["title"] for r in self._section(payload, "releases")] == ["1.0.0 · sbomify · CVE-2026-990011"]

    def test_nothing_reporting_it_is_said_plainly(self, client, sample_team_with_owner_member):
        payload = self._get(client, sample_team_with_owner_member, "CVE-2026-990007")

        assert payload["results"] == []
        assert payload["unreported_vulnerability"]

    @pytest.mark.parametrize("query", ["python-3.12", "sprint-2025-q1", "beta-2026-rc1"])
    def test_a_name_query_is_not_a_vulnerability_id(self, client, sample_team_with_owner_member, query):
        assert not self._get(client, sample_team_with_owner_member, query)["unreported_vulnerability"]

    def test_a_whole_id_does_not_match_a_longer_one(self, client, sample_team_with_owner_member):
        """CVE-2026-99001 is a prefix of CVE-2026-990013, and a different vulnerability."""
        from sbomify.apps.core.models import Product, Release, ReleaseArtifact

        member = sample_team_with_owner_member
        sbom = self._scan(
            self._component(member, "Python Stack"),
            [self._finding("CVE-2026-990013"), self._finding("GHSA-aaaa-bbbb-ccc1", aliases=["CVE-2026-990014"])],
        )
        release = Release.objects.create(
            product=Product.objects.create(team=member.team, name="sbomify"), name="v1", version="1.0.0"
        )
        ReleaseArtifact.objects.create(release=release, sbom=sbom)

        payload = self._get(client, member, "CVE-2026-99001")

        assert self._section(payload, "findings") == []
        assert self._section(payload, "releases") == []
        assert payload["unreported_vulnerability"]

    def test_another_workspace_is_not_searched(self, client, sample_team_with_owner_member, triage_store):
        from sbomify.apps.core.models import Component
        from sbomify.apps.teams.models import Workspace
        from sbomify.apps.vulnerability_scanning.triage import TriageDecision, apply_triage_decisions

        other = Component.objects.create(team=Workspace.objects.create(name="Elsewhere"), name="Not Ours")
        self._scan(other, [self._finding("CVE-2026-990008")])
        apply_triage_decisions(other, [TriageDecision(vuln_id="CVE-2026-990008", state="in_triage")])

        payload = self._get(client, sample_team_with_owner_member, "CVE-2026-990008")

        assert payload["results"] == []


@pytest.mark.django_db
class TestGuestAccess:
    """A guest must get JSON, not the mixin's HTML redirect — the client
    parses this response and would otherwise show a generic failure."""

    def test_a_guest_gets_an_empty_json_payload(self, client, sample_team_with_owner_member, guest_user):
        from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
        from sbomify.apps.teams.models import Member

        member = sample_team_with_owner_member
        Member.objects.create(user=guest_user, team=member.team, role="guest")
        setup_authenticated_client_session(client, member.team, guest_user)

        response = client.get(reverse("core:search"), {"q": "billing"}, headers={"x-requested-with": "XMLHttpRequest"})

        assert response.status_code == 200
        assert response["Content-Type"].startswith("application/json")
        assert response.json() == {"products": [], "components": [], "results": []}

    def test_a_guest_page_request_still_redirects(self, client, sample_team_with_owner_member, guest_user):
        """Only the fetch path changes; a browser hitting the URL directly
        keeps the mixin's redirect."""
        from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
        from sbomify.apps.teams.models import Member

        member = sample_team_with_owner_member
        Member.objects.create(user=guest_user, team=member.team, role="guest")
        setup_authenticated_client_session(client, member.team, guest_user)

        response = client.get(reverse("core:search"), {"q": "billing"})

        assert response.status_code == 302


@pytest.mark.django_db
class TestUrlsAreReversed:
    """URLs come from reverse(), so a route change cannot silently produce
    dead palette links."""

    def test_asset_and_entity_urls_match_the_router(self, client, sample_team_with_owner_member):
        from sbomify.apps.core.models import Product, Release
        from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session

        member = sample_team_with_owner_member
        product = Product.objects.create(team=member.team, name="Reversed Product")
        release = Release.objects.create(product=product, name="Reversed v7.0.0", version="7.0.0")
        setup_authenticated_client_session(client, member.team, member.user)

        results = client.get(reverse("core:search"), {"q": "Reversed"}).json()["results"]
        urls = {r["url"] for r in results}

        assert reverse("core:product_details", kwargs={"product_id": product.id}) in urls
        assert reverse("core:release_details", kwargs={"product_id": product.id, "release_id": release.id}) in urls


class TestInitialSuggestions:
    def test_pages_and_examples_share_the_registry(self) -> None:
        suggestions = initial_suggestions(role="owner", workspace_key="AAAAAAAA")
        assert {item["section"] for item in suggestions} == {"suggested", "examples"}
        for item in suggestions:
            results = search_destinations(item.get("query", item["title"]), role="owner", workspace_key="AAAAAAAA")
            assert any(result["url"] == item["url"] for result in results)

    @pytest.mark.parametrize("role", ["operator", "member", "admin", "owner", ""])
    def test_examples_follow_destination_permissions(self, role: str) -> None:
        queries = {item.get("query") for item in initial_suggestions(role=role, workspace_key="AAAAAAAA")}
        assert ("api key" in queries) == (role in {"operator", "member", "admin", "owner"})
        assert ("new release" in queries) == (role in {"member", "admin", "owner"})
        assert "versions" in queries

    def test_workspace_examples_are_omitted_without_a_workspace(self) -> None:
        assert "api key" not in {item.get("query") for item in initial_suggestions(role="owner")}


class TestUploadActions:
    """Uploading happens on a component page, so the upload actions go through
    the picker, which ends on that page with its upload dialog open."""

    KINDS = {"Upload SBOM": "sbom", "Upload CBOM": "cbom", "Upload VEX": "vex", "Upload document": "document"}

    def _destination(self, title):
        return next(d for d in load_destinations() if d.title == title)

    def _titles(self, query, role="member"):
        return [r["title"] for r in search_destinations(query, role=role, workspace_key="AAAAAAAA")]

    @pytest.mark.parametrize("title", KINDS)
    def test_roles_mirror_the_upload_gate(self, title):
        """Derived from the tiers, not written out, so a tier change fails here
        instead of quietly drifting: the page renders the uploader on MANAGE,
        the API accepts on PUBLISH, and a VEX file also needs TRIAGE."""
        from django.conf import settings

        from sbomify.apps.core.authz import MANAGE, PUBLISH, TRIAGE

        human_roles = {key for key, _label in settings.WORKSPACE_SUPPORTED_ROLES} - {"bot"}
        expected = {r for r in human_roles if r in MANAGE and r in PUBLISH}
        if self.KINDS[title] == "vex":
            expected = {r for r in expected if r in TRIAGE}

        assert set(self._destination(title).roles) == expected

    @pytest.mark.parametrize(("title", "kind"), KINDS.items())
    def test_each_points_at_the_picker_for_its_type(self, title, kind):
        url = self._destination(title).resolve(workspace_key="AAAAAAAA")

        assert url == f"{reverse('core:artifact_upload')}?type={kind}"

    def test_vex_leads_with_the_upload_and_keeps_vulnerabilities(self):
        titles = self._titles("vex")

        assert titles[0] == "Upload VEX"
        assert titles.index("Vulnerabilities") > 0

    def test_typing_the_action_is_an_exact_match(self):
        result = search_destinations("upload vex", role="member", workspace_key="AAAAAAAA")[0]

        assert (result["title"], result["score"]) == ("Upload VEX", 100)

    def test_cbom_ranks_the_upload_above_cryptography(self):
        titles = self._titles("cbom")

        assert titles.index("Upload CBOM") < titles.index("Cryptography")

    @pytest.mark.parametrize(
        ("query", "expected"),
        [
            ("openvex", "Upload VEX"),
            ("csaf", "Upload VEX"),
            ("import sbom", "Upload SBOM"),
            ("upload document", "Upload document"),
            ("upload a document", "Upload document"),
            ("documents", "Upload document"),
            ("sboms", "Upload SBOM"),
            ("sbom upload", "Upload SBOM"),
            ("vex upload", "Upload VEX"),
            ("cbom upload", "Upload CBOM"),
        ],
    )
    def test_the_words_people_type_find_the_upload(self, query, expected):
        assert expected in self._titles(query)

    @pytest.mark.parametrize(
        ("query", "expected"),
        [("upload an sbom", "Upload SBOM"), ("upload a vex", "Upload VEX"), ("upload a cbom", "Upload CBOM")],
    )
    def test_the_old_titles_and_the_app_copy_still_lead(self, query, expected):
        """These were the action titles before, and the app's own copy still says
        "Upload an SBOM", so someone typing what they just read lands on it."""
        assert self._titles(query)[0] == expected

    def test_bom_offers_both_bom_uploads(self):
        """Both titles contain "bom", so they tie on a title match and the
        tiebreak is alphabetical: CBOM lists first. Accepted, as both show."""
        assert self._titles("bom")[:2] == ["Upload CBOM", "Upload SBOM"]

    def test_upload_offers_every_kind(self):
        assert set(self.KINDS) <= set(self._titles("upload"))

    @pytest.mark.parametrize("role", ["owner", "admin", "member"])
    def test_upload_roles_see_every_kind(self, role):
        assert set(self.KINDS) <= set(self._titles("upload", role=role))

    @pytest.mark.parametrize("role", ["operator", "guest", ""])
    def test_other_roles_see_none(self, role):
        assert not set(self.KINDS) & set(self._titles("upload", role=role))

    def test_an_operator_searching_vex_still_finds_where_it_triages(self):
        titles = self._titles("vex", role="operator")

        assert "Vulnerabilities" in titles
        assert "Upload VEX" not in titles
