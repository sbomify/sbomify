"""What changed between two releases: components added/removed/bumped,
vulnerabilities introduced/resolved."""

from __future__ import annotations

import json

import pytest

from sbomify.apps.core.models import Component, Product, Release, ReleaseArtifact
from sbomify.apps.core.services import csv_exports, release_diff
from sbomify.apps.plugins.models import AssessmentRun
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.vulnerability_scanning.findings import sync_findings


def _doc(packages: list[tuple[str, str] | dict]) -> dict:
    """A CycloneDX document. A package is `(name, version)`, or a dict of component fields."""
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "components": [
            {"type": "library", "name": package[0], "version": package[1], "licenses": [{"expression": "MIT"}]}
            if isinstance(package, tuple)
            else {"type": "library", **package}
            for package in packages
        ],
    }


def _scan(
    sbom: SBOM,
    vulns: list[tuple[str, str]],
    *,
    release: Release | None = None,
    statements: list | None = None,
    project: bool = True,
    package: tuple[str, str] = ("requests", "1"),
) -> AssessmentRun:
    """A completed security run, projected into Finding rows the way scan completion does it."""
    run = AssessmentRun.objects.create(
        sbom=sbom,
        plugin_name="osv",
        plugin_version="1",
        plugin_config_hash="",
        category="security",
        run_reason="on_upload",
        status="completed",
        result={
            "summary": {"total_findings": len(vulns)},
            "findings": [
                {"id": vuln_id, "severity": severity, "component": {"name": package[0], "version": package[1]}}
                for vuln_id, severity in vulns
            ],
        },
    )
    if release is not None:
        run.releases.add(release)
    if project:
        sync_findings(run, statements=statements or [])
    return run


@pytest.fixture
def release_maker(sample_team_with_owner_member, monkeypatch):
    """`make(version, packages, vulns)` pins one scanned SBOM into a new release of one product."""
    team = sample_team_with_owner_member.team
    product = Product.objects.create(name="Prod", team=team)
    component = Component.objects.create(name="app", team=team)
    component.products.add(product)

    docs: dict[str, dict] = {}

    def make(
        version: str,
        packages: list[tuple[str, str] | dict],
        vulns: list[tuple[str, str]],
        *,
        package: tuple[str, str] = ("requests", "1"),
    ) -> Release:
        sbom = SBOM.objects.create(
            name="app",
            version=version,
            format="cyclonedx",
            format_version="1.6",
            sbom_filename=f"{version}.json",
            component=component,
        )
        docs[sbom.id] = _doc(packages)
        _scan(sbom, vulns, package=package)
        release = Release.objects.create(product=product, name=f"v{version}")
        ReleaseArtifact.objects.create(release=release, sbom=sbom)
        return release

    def fake(sbom, max_bytes):
        return sbom, json.dumps(docs[sbom.id]).encode()

    monkeypatch.setattr(csv_exports, "get_sbom_data_bytes", fake)
    return team, product, make


@pytest.fixture
def two_releases(release_maker):
    team, product, make = release_maker
    old = make("1.4", [("requests", "2.31.0"), ("dropped-lib", "1.0")], [("CVE-OLD", "high")])
    new = make("1.5", [("requests", "2.32.3"), ("added-lib", "3.1")], [("CVE-NEW", "critical")])
    return team, product, old, new


@pytest.mark.django_db
class TestDiffService:
    def test_component_add_remove_bump(self, two_releases):
        team, _, old, new = two_releases
        result = release_diff.diff_releases(team, old, new)
        assert result.ok
        diff = result.value
        assert [c["name"] for c in diff["components"]["added"]] == ["added-lib"]
        assert [c["name"] for c in diff["components"]["removed"]] == ["dropped-lib"]
        changed = diff["components"]["changed"]
        assert changed == [{"name": "requests", "from_version": "2.31.0", "to_version": "2.32.3"}]

    def test_vulnerability_introduced_and_resolved(self, two_releases):
        team, _, old, new = two_releases
        diff = release_diff.diff_releases(team, old, new).value
        assert [v["id"] for v in diff["vulnerabilities"]["introduced"]] == ["CVE-NEW"]
        assert [v["id"] for v in diff["vulnerabilities"]["resolved"]] == ["CVE-OLD"]

    def test_findings_not_indexed_yet_are_reported_not_read_as_resolved(self, two_releases):
        """A scan that reports totals but has no listed findings is named, not read as clean."""
        team, _, old, _ = two_releases
        sbom = old.artifacts.get().sbom
        _scan(sbom, [("CVE-OLD", "high")], project=False)

        diff = release_diff.diff_releases(team, old, old).value
        assert diff["pending_artifacts"] == [sbom.id]

    def test_releases_of_different_products_are_refused(self, two_releases):
        team, _, old, _ = two_releases
        other_product = Product.objects.create(name="Other", team=team)
        foreign = Release.objects.create(product=other_product, name="vX")
        result = release_diff.diff_releases(team, old, foreign)
        assert not result.ok


@pytest.mark.django_db
class TestPackageIdentity:
    """A package is its purl without the version, else its group and name: never its bare name."""

    def test_packages_that_share_a_name_stay_apart(self, release_maker):
        team, _, make = release_maker
        old = make(
            "1.0",
            [
                {"group": "@sentry", "name": "core", "version": "11.24.0", "purl": "pkg:npm/%40sentry/core@11.24.0"},
                {"group": "@babel", "name": "core", "version": "7.29.7", "purl": "pkg:npm/%40babel/core@7.29.7"},
            ],
            [],
        )
        new = make(
            "1.1",
            [{"group": "@sentry", "name": "core", "version": "11.27.0", "purl": "pkg:npm/%40sentry/core@11.27.0"}],
            [],
        )

        components = release_diff.diff_releases(team, old, new).value["components"]
        assert components == {
            "added": [],
            "removed": [{"name": "@babel/core", "version": "7.29.7"}],
            "changed": [{"name": "@sentry/core", "from_version": "11.24.0", "to_version": "11.27.0"}],
        }

    def test_one_package_spelled_two_ways_is_one_row(self, release_maker):
        """A CycloneDX group and name, and an SPDX-style scoped name with a raw purl."""
        team, _, make = release_maker
        old = make(
            "1.0",
            [
                {
                    "group": "@sentry",
                    "name": "browser",
                    "version": "11.24.0",
                    "purl": "pkg:npm/%40sentry/browser@11.24.0",
                }
            ],
            [],
        )
        new = make(
            "1.1", [{"name": "@sentry/browser", "version": "11.27.0", "purl": "pkg:npm/@sentry/browser@11.27.0"}], []
        )

        components = release_diff.diff_releases(team, old, new).value["components"]
        assert components == {
            "added": [],
            "removed": [],
            "changed": [{"name": "@sentry/browser", "from_version": "11.24.0", "to_version": "11.27.0"}],
        }

    def test_purl_qualifiers_do_not_split_a_package(self, release_maker):
        team, _, make = release_maker
        old = make(
            "1.0", [{"name": "glibc", "version": "2.44-r33", "purl": "pkg:apk/wolfi/glibc@2.44-r33?arch=x86_64"}], []
        )
        new = make(
            "1.1",
            [{"name": "glibc", "version": "2.44-r35", "purl": "pkg:apk/wolfi/glibc@2.44-r35?arch=x86_64&distro=wolfi"}],
            [],
        )

        components = release_diff.diff_releases(team, old, new).value["components"]
        assert components["changed"] == [{"name": "glibc", "from_version": "2.44-r33", "to_version": "2.44-r35"}]
        assert components["added"] == components["removed"] == []

    def test_a_package_without_a_purl_is_its_group_and_name(self, release_maker):
        team, _, make = release_maker
        old = make("1.0", [{"group": "org.example", "name": "core", "version": "1.0"}], [])
        new = make(
            "1.1",
            [
                {"group": "org.example", "name": "core", "version": "1.1"},
                {"group": "com.other", "name": "core", "version": "1.0"},
            ],
            [],
        )

        components = release_diff.diff_releases(team, old, new).value["components"]
        assert components["added"] == [{"name": "com.other/core", "version": "1.0"}]
        assert components["changed"] == [{"name": "org.example/core", "from_version": "1.0", "to_version": "1.1"}]


@pytest.mark.django_db
class TestScanChangesOnUnchangedPackages:
    """A release introduces what it changed. A scan that reads the same package version differently did not."""

    def test_a_new_finding_on_a_package_both_releases_ship_is_newly_reported(self, release_maker):
        team, _, make = release_maker
        stdlib = ("stdlib", "go1.27.4")
        old = make("1.0", [stdlib], [], package=stdlib)
        new = make("1.1", [stdlib], [("CVE-2015-5739", "medium")], package=stdlib)

        diff = release_diff.diff_releases(team, old, new).value
        assert diff["vulnerabilities"]["introduced"] == []
        assert [v["id"] for v in diff["vulnerabilities"]["newly_reported"]] == ["CVE-2015-5739"]
        assert diff["counts"]["introduced"] == 0
        assert diff["counts"]["newly_reported"] == 1

    def test_a_finding_gone_from_a_package_both_releases_ship_is_no_longer_reported(self, release_maker):
        team, _, make = release_maker
        stdlib = ("stdlib", "go1.27.4")
        old = make("1.0", [stdlib], [("CVE-2015-5739", "medium")], package=stdlib)
        new = make("1.1", [stdlib], [], package=stdlib)

        diff = release_diff.diff_releases(team, old, new).value
        assert diff["vulnerabilities"]["resolved"] == []
        assert [v["id"] for v in diff["vulnerabilities"]["no_longer_reported"]] == ["CVE-2015-5739"]
        assert diff["counts"]["resolved"] == 0
        assert diff["counts"]["no_longer_reported"] == 1

    def test_a_finding_on_an_upgraded_package_is_introduced(self, release_maker):
        team, _, make = release_maker
        old = make("1.0", [("stdlib", "go1.27.3")], [], package=("stdlib", "go1.27.3"))
        new = make("1.1", [("stdlib", "go1.27.4")], [("CVE-2026-0001", "high")], package=("stdlib", "go1.27.4"))

        diff = release_diff.diff_releases(team, old, new).value
        assert [v["id"] for v in diff["vulnerabilities"]["introduced"]] == ["CVE-2026-0001"]
        assert diff["vulnerabilities"]["newly_reported"] == []


@pytest.mark.django_db
class TestDiffPageCopy:
    def _page(self, client, product, new, old):
        return client.get(f"/product/{product.id}/release/{new.id}/diff/{old.id}/").content.decode()

    def test_one_vulnerability_reads_in_the_singular(self, authenticated_web_client, two_releases, sample_user):
        from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session

        team, product, old, new = two_releases
        setup_authenticated_client_session(authenticated_web_client, team, sample_user)
        content = self._page(authenticated_web_client, product, new, old)
        assert "1 vulnerability introduced" in content
        assert "1 vulnerability resolved" in content
        assert "1 vulnerabilities" not in content

    def test_a_scan_change_on_an_unchanged_package_says_so(self, authenticated_web_client, release_maker, sample_user):
        from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session

        team, product, make = release_maker
        stdlib = ("stdlib", "go1.27.4")
        old = make("1.0", [stdlib], [], package=stdlib)
        new = make("1.1", [stdlib], [("CVE-2015-5739", "medium"), ("CVE-2016-3958", "medium")], package=stdlib)
        setup_authenticated_client_session(authenticated_web_client, team, sample_user)
        content = self._page(authenticated_web_client, product, new, old)
        assert "2 newly reported" in content
        assert "Newly reported" in content
        assert "0 vulnerabilities introduced" in content


@pytest.mark.django_db
class TestDiffEndpoint:
    def test_json_endpoint(self, authenticated_api_client, two_releases):
        client, token = authenticated_api_client
        from sbomify.apps.core.tests.shared_fixtures import get_api_headers

        _, _, old, new = two_releases
        response = client.get(
            f"/api/v1/release-diff?from_release_id={old.id}&to_release_id={new.id}",
            **get_api_headers(token),
        )
        assert response.status_code == 200
        payload = response.json()
        assert payload["components"]["added"][0]["name"] == "added-lib"

    def test_foreign_release_is_not_found(self, authenticated_api_client, two_releases, guest_user):
        client, token = authenticated_api_client
        from sbomify.apps.core.tests.shared_fixtures import get_api_headers
        from sbomify.apps.teams.models import Member, Workspace

        _, _, old, _ = two_releases
        foreign_team = Workspace.objects.create(name="Foreign")
        Member.objects.create(user=guest_user, team=foreign_team, role="owner")
        foreign_product = Product.objects.create(name="FP", team=foreign_team)
        foreign_release = Release.objects.create(product=foreign_product, name="vF")

        response = client.get(
            f"/api/v1/release-diff?from_release_id={old.id}&to_release_id={foreign_release.id}",
            **get_api_headers(token),
        )
        assert response.status_code == 404


@pytest.mark.django_db
class TestDiffPage:
    def test_page_renders_sections(self, authenticated_web_client, two_releases, sample_user):
        team, product, old, new = two_releases
        from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session

        setup_authenticated_client_session(authenticated_web_client, team, sample_user)
        response = authenticated_web_client.get(f"/product/{product.id}/release/{new.id}/diff/{old.id}/")
        assert response.status_code == 200
        body = response.content.decode()
        assert "added-lib" in body
        assert "dropped-lib" in body
        assert "CVE-NEW" in body
        assert "CVE-OLD" in body

    def test_page_opens_whatever_workspace_is_selected(self, authenticated_web_client, two_releases, sample_user):
        """A diff link opens from another selected workspace, as the release page it came from does."""
        from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
        from sbomify.apps.teams.models import Member, Workspace

        _, product, old, new = two_releases
        elsewhere = Workspace.objects.create(name="Elsewhere")
        Member.objects.create(user=sample_user, team=elsewhere, role="owner")
        setup_authenticated_client_session(authenticated_web_client, elsewhere, sample_user)

        response = authenticated_web_client.get(f"/product/{product.id}/release/{new.id}/diff/{old.id}/")
        assert response.status_code == 200
        assert "CVE-NEW" in response.content.decode()

    def test_page_is_not_found_for_someone_outside_the_workspace(self, client, two_releases, guest_user):
        from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
        from sbomify.apps.teams.models import Member, Workspace

        _, product, old, new = two_releases
        own = Workspace.objects.create(name="Own")
        Member.objects.create(user=guest_user, team=own, role="owner")
        client.force_login(guest_user)
        setup_authenticated_client_session(client, own, guest_user)

        response = client.get(f"/product/{product.id}/release/{new.id}/diff/{old.id}/")
        assert response.status_code == 404

    def test_release_page_offers_compare_whatever_workspace_is_selected(
        self, authenticated_web_client, two_releases, sample_user
    ):
        from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
        from sbomify.apps.teams.models import Member, Workspace

        _, product, old, new = two_releases
        elsewhere = Workspace.objects.create(name="Elsewhere")
        Member.objects.create(user=sample_user, team=elsewhere, role="owner")
        setup_authenticated_client_session(authenticated_web_client, elsewhere, sample_user)

        response = authenticated_web_client.get(f"/product/{product.id}/release/{new.id}/")
        assert response.status_code == 200
        assert f"/diff/{old.id}/" in response.content.decode()

    def test_release_page_links_to_compare(self, authenticated_web_client, two_releases, sample_user):
        team, product, old, new = two_releases
        from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session

        setup_authenticated_client_session(authenticated_web_client, team, sample_user)
        response = authenticated_web_client.get(f"/product/{product.id}/release/{new.id}/")
        assert response.status_code == 200
        assert f"/diff/{old.id}/" in response.content.decode()


@pytest.mark.django_db
class TestUnreadableArtifacts:
    def test_unreadable_pinned_sbom_is_reported_not_skipped(self, two_releases, monkeypatch):
        team, _, old, new = two_releases

        def broken(sbom, max_bytes):
            raise csv_exports.SBOMDataError("gone")

        monkeypatch.setattr(csv_exports, "get_sbom_data_bytes", broken)
        diff = release_diff.diff_releases(team, old, new).value
        assert len(diff["unreadable_artifacts"]) == 2


@pytest.mark.django_db
def test_an_artifact_both_releases_pin_is_read_once(two_releases, monkeypatch):
    team, product, old, new = two_releases
    component = Component.objects.create(name="shared", team=team)
    component.products.add(product)
    for number in range(3):
        sbom = SBOM.objects.create(
            name=f"shared-{number}", version=str(number), format="cyclonedx", format_version="1.6", component=component
        )
        for release in (old, new):
            ReleaseArtifact.objects.create(release=release, sbom=sbom)
    unshared = {artifact.sbom_id for release in (old, new) for artifact in release.artifacts.all()} - set(
        SBOM.objects.filter(component=component).values_list("id", flat=True)
    )
    read = []

    def fake(sbom, max_bytes):
        read.append(sbom.id)
        if sbom.name == "shared-2":
            raise csv_exports.SBOMDataError("gone")
        packages = [("common", "1"), (sbom.name, "1")] if sbom.component_id == component.id else [(sbom.version, "1")]
        return sbom, json.dumps(_doc(packages)).encode()

    monkeypatch.setattr(csv_exports, "get_sbom_data_bytes", fake)
    diff = release_diff.diff_releases(team, old, new).value

    assert len(read) == len(set(read)) == 5
    assert unshared <= set(read)
    assert diff["components"] == {
        "added": [{"name": "1.5", "version": "1"}],
        "removed": [{"name": "1.4", "version": "1"}],
        "changed": [],
    }
    assert diff["unreadable_artifacts"] == ["shared (shared-2 2)"]


@pytest.mark.django_db
class TestPerReleaseScans:
    """Each release reads the scan that covers it, as its Vulnerabilities list does.

    Two releases can pin one SBOM while each holds its own scan, annotated with
    that release's VEX decisions. Reading the newest scan for both would show
    one release's decisions in the other's diff.
    """

    def test_a_decision_made_in_one_release_shows_as_resolved(self, sample_team_with_owner_member, monkeypatch):
        team = sample_team_with_owner_member.team
        product = Product.objects.create(name="Prod", team=team)
        component = Component.objects.create(name="app", team=team)
        component.products.add(product)
        sbom = SBOM.objects.create(
            name="app",
            version="2.0",
            format="cyclonedx",
            format_version="1.6",
            sbom_filename="2.0.json",
            component=component,
        )
        monkeypatch.setattr(
            csv_exports,
            "get_sbom_data_bytes",
            lambda sbom, max_bytes: (sbom, json.dumps(_doc([("requests", "1")])).encode()),
        )
        before = Release.objects.create(product=product, name="v2.0")
        after = Release.objects.create(product=product, name="v2.0.1")
        for release in (before, after):
            ReleaseArtifact.objects.create(release=release, sbom=sbom)

        _scan(sbom, [("CVE-SHARED", "high")], release=before)
        not_affected = {
            "ids": {"cve-shared"},
            "state": "not_affected",
            "justification": "code_not_reachable",
            "source": "vex-import",
            "product_scoped": True,
            "packages": set(),
        }
        _scan(sbom, [("CVE-SHARED", "high")], release=after, statements=[not_affected])

        forward = release_diff.diff_releases(team, before, after).value["vulnerabilities"]
        assert [v["id"] for v in forward["resolved"]] == ["CVE-SHARED"]
        assert forward["introduced"] == []

        backward = release_diff.diff_releases(team, after, before).value["vulnerabilities"]
        assert [v["id"] for v in backward["introduced"]] == ["CVE-SHARED"]
        assert backward["resolved"] == []


def _release_with(product: Product, component: Component, version: str, findings: list[dict] | None) -> Release:
    """A release pinning one new SBOM of ``component``, scanned with ``findings`` unless None."""
    sbom = SBOM.objects.create(
        name=component.name,
        version=version,
        format="cyclonedx",
        format_version="1.6",
        sbom_filename=f"{version}.json",
        component=component,
    )
    if findings is not None:
        run = AssessmentRun.objects.create(
            sbom=sbom,
            plugin_name="osv",
            plugin_version="1",
            plugin_config_hash="",
            category="security",
            run_reason="on_upload",
            status="completed",
            result={"summary": {"total_findings": len(findings)}, "findings": findings},
        )
        sync_findings(run, statements=[])
    release = Release.objects.create(product=product, name=f"v{version}")
    ReleaseArtifact.objects.create(release=release, sbom=sbom)
    return release


def _finding(vuln_id: str, package: str, aliases: list[str] | None = None) -> dict:
    return {
        "id": vuln_id,
        "aliases": aliases or [],
        "severity": "high",
        "component": {"name": package, "version": "1"},
    }


@pytest.fixture
def one_component(sample_team_with_owner_member, monkeypatch):
    team = sample_team_with_owner_member.team
    product = Product.objects.create(name="Prod", team=team)
    component = Component.objects.create(name="app", team=team)
    component.products.add(product)
    monkeypatch.setattr(
        csv_exports,
        "get_sbom_data_bytes",
        lambda sbom, max_bytes: (sbom, json.dumps(_doc([("requests", "1")])).encode()),
    )
    return team, product, component


@pytest.mark.django_db
class TestIncompleteScans:
    """A release whose scan has not run or failed is named, never read as clean."""

    def test_an_unscanned_release_is_named(self, one_component):
        team, product, component = one_component
        scanned = _release_with(product, component, "1.4", [_finding("CVE-OLD", "requests")])
        unscanned = _release_with(product, component, "1.5", None)

        diff = release_diff.diff_releases(team, scanned, unscanned).value
        assert diff["unscanned_components"] == ["app"]
        assert diff["failed_scan_components"] == []

    def test_a_failed_scan_is_named(self, one_component):
        team, product, component = one_component
        scanned = _release_with(product, component, "1.4", [_finding("CVE-OLD", "requests")])
        failed = _release_with(product, component, "1.5", None)
        AssessmentRun.objects.create(
            sbom=failed.artifacts.get().sbom,
            plugin_name="osv",
            plugin_version="1",
            plugin_config_hash="",
            category="security",
            run_reason="on_upload",
            status="completed",
            result={
                "summary": {"total_findings": 1, "error_count": 1},
                "findings": [{"id": "osv-scanner-error", "severity": "info", "description": "scanner crashed"}],
            },
        )

        diff = release_diff.diff_releases(team, scanned, failed).value
        assert diff["failed_scan_components"] == ["app"]


@pytest.mark.django_db
class TestFindingIdentity:
    """A vulnerability is one vulnerability in one package, whatever id a scanner reports it under."""

    def test_one_vulnerability_under_two_ids_is_unchanged(self, one_component):
        team, product, component = one_component
        old = _release_with(product, component, "1.4", [_finding("GHSA-aaaa-bbbb-cccc", "requests")])
        new = _release_with(
            product, component, "1.5", [_finding("CVE-2026-1111", "requests", aliases=["GHSA-aaaa-bbbb-cccc"])]
        )

        delta = release_diff.diff_releases(team, old, new).value["vulnerabilities"]
        assert delta == {"introduced": [], "resolved": [], "newly_reported": [], "no_longer_reported": []}

    def test_a_vulnerability_moving_to_another_package_is_resolved_and_introduced(self, one_component):
        team, product, component = one_component
        old = _release_with(product, component, "1.4", [_finding("CVE-2026-2222", "liba")])
        new = _release_with(product, component, "1.5", [_finding("CVE-2026-2222", "libb")])

        delta = release_diff.diff_releases(team, old, new).value["vulnerabilities"]
        assert [(v["id"], v["package"]) for v in delta["introduced"]] == [("CVE-2026-2222", "libb")]
        assert [(v["id"], v["package"]) for v in delta["resolved"]] == [("CVE-2026-2222", "liba")]


@pytest.mark.django_db
class TestDiffEndpointAuthorization:
    def test_a_ci_bot_of_the_workspace_may_read_the_diff(self, client, two_releases):
        from django.contrib.auth import get_user_model

        from sbomify.apps.access_tokens.models import AccessToken
        from sbomify.apps.access_tokens.utils import create_personal_access_token
        from sbomify.apps.core.tests.shared_fixtures import get_api_headers
        from sbomify.apps.teams.models import Member

        team, _, old, new = two_releases
        bot = get_user_model().objects.create_user(username="ci-bot", email="ci-bot@example.com")
        member = Member(user=bot, team=team, role="bot")
        # The OIDC provisioning path sets this; a bot member exists nowhere else.
        member._is_oidc_bot_provisioning = True
        member.save()
        token = AccessToken.objects.create(
            user=bot, encoded_token=create_personal_access_token(bot), description="CI", team=team
        )

        response = client.get(
            f"/api/v1/release-diff?from_release_id={old.id}&to_release_id={new.id}", **get_api_headers(token)
        )
        assert response.status_code == 200
        assert response.json()["counts"]["introduced"] == 1


@pytest.mark.django_db
class TestCompareOptionsAccess:
    def test_someone_outside_the_workspace_is_offered_no_compare(self, client, two_releases, guest_user):
        from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
        from sbomify.apps.teams.models import Member, Workspace

        _, product, old, new = two_releases
        product.is_public = True
        product.save(update_fields=["is_public"])
        own = Workspace.objects.create(name="Own")
        Member.objects.create(user=guest_user, team=own, role="owner")
        client.force_login(guest_user)
        setup_authenticated_client_session(client, own, guest_user)

        response = client.get(f"/product/{product.id}/release/{new.id}/")
        assert "/diff/" not in response.content.decode()
