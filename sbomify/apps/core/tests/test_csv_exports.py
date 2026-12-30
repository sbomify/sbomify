"""The four auditor-facing CSV exports: inventory, licenses, findings, vulnerabilities.

Everything a row carries — package names, licence ids, vulnerability titles —
originates in uploaded artifacts or scanner output, so the writer must be the
CSV-injection-safe one and unreadable artifacts must surface as explicit rows
rather than silently shrinking the export.
"""

from __future__ import annotations

import csv
import io
import json

import pytest

from sbomify.apps.core.models import Component, Product, Release, ReleaseArtifact
from sbomify.apps.core.services import csv_exports
from sbomify.apps.core.services.component_security import build_component_vulnerabilities
from sbomify.apps.plugins.models import AssessmentRun
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.vulnerability_scanning.services.finding_browse import FindingQuery

CYCLONEDX = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "version": 1,
    "components": [
        {
            "type": "library",
            "name": "requests",
            "version": "2.32.3",
            "purl": "pkg:pypi/requests@2.32.3",
            "supplier": {"name": "PSF"},
            "licenses": [{"license": {"id": "Apache-2.0"}}],
        },
        {
            "type": "library",
            "name": "=cmd|calc",
            "version": "1.0",
            "licenses": [{"expression": "MIT"}],
        },
    ],
}

SPDX = {
    "spdxVersion": "SPDX-2.3",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": "spdx-doc",
    "packages": [
        {
            "name": "left-pad",
            "versionInfo": "1.3.0",
            "supplier": "Organization: npm",
            "licenseDeclared": "MIT",
            "externalRefs": [
                {
                    "referenceCategory": "PACKAGE_MANAGER",
                    "referenceType": "purl",
                    "referenceLocator": "pkg:npm/left-pad@1.3.0",
                }
            ],
        }
    ],
}


@pytest.fixture
def inventory(sample_team_with_owner_member):
    team = sample_team_with_owner_member.team
    product = Product.objects.create(name="Prod", team=team)
    c1 = Component.objects.create(name="frontend", team=team)
    c2 = Component.objects.create(name="backend", team=team)
    c1.products.add(product)
    c2.products.add(product)
    s1 = SBOM.objects.create(
        name="frontend",
        version="1.0",
        format="cyclonedx",
        format_version="1.6",
        sbom_filename="f.json",
        component=c1,
    )
    s2 = SBOM.objects.create(
        name="backend",
        version="2.0",
        format="spdx",
        format_version="2.3",
        sbom_filename="b.json",
        component=c2,
    )
    return team, product, {s1.id: CYCLONEDX, s2.id: SPDX}


@pytest.fixture
def stub_sbom_bytes(inventory, monkeypatch):
    _, _, docs = inventory

    def fake(sbom_id):
        sbom = SBOM.objects.get(id=sbom_id)
        return sbom, json.dumps(docs[sbom_id]).encode()

    monkeypatch.setattr(csv_exports, "get_sbom_data_bytes", fake)
    return docs


@pytest.mark.django_db
class TestInventoryCsv:
    def test_packages_across_both_formats(self, inventory, stub_sbom_bytes):
        team, product, _ = inventory
        result = csv_exports.export_inventory_csv(team, product=product)
        assert result.ok
        body = result.value
        assert "requests,2.32.3,PSF,Apache-2.0,pkg:pypi/requests@2.32.3" in body
        assert "left-pad,1.3.0,npm,MIT,pkg:npm/left-pad@1.3.0" in body

    def test_formula_injection_is_neutralised(self, inventory, stub_sbom_bytes):
        team, _, _ = inventory
        import csv as stdlib_csv
        import io

        result = csv_exports.export_inventory_csv(team)
        assert "'=cmd" in result.value
        for record in stdlib_csv.reader(io.StringIO(result.value)):
            for cell in record:
                assert not cell.startswith(("=", "+", "@", "\t"))

    def test_unreadable_sbom_gets_an_explicit_row(self, inventory, monkeypatch):
        team, _, docs = inventory

        def broken(sbom_id):
            raise csv_exports.SBOMDataError("gone")

        monkeypatch.setattr(csv_exports, "get_sbom_data_bytes", broken)
        result = csv_exports.export_inventory_csv(team)
        assert result.ok
        assert result.value.count("(unreadable artifact)") == 2

    def test_only_latest_sbom_per_component(self, inventory, monkeypatch):
        team, _, docs = inventory
        component = Component.objects.get(name="frontend", team=team)
        newer = SBOM.objects.create(
            name="frontend",
            version="1.1",
            format="cyclonedx",
            format_version="1.6",
            sbom_filename="f2.json",
            component=component,
        )
        docs[newer.id] = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}

        def fake(sbom_id):
            return SBOM.objects.get(id=sbom_id), json.dumps(docs[sbom_id]).encode()

        monkeypatch.setattr(csv_exports, "get_sbom_data_bytes", fake)
        result = csv_exports.export_inventory_csv(team)
        assert "requests" not in result.value


@pytest.mark.django_db
class TestLicensesCsv:
    def test_licences_aggregate_with_counts(self, inventory, stub_sbom_bytes):
        team, product, _ = inventory
        result = csv_exports.export_licenses_csv(team, product=product)
        assert result.ok
        lines = result.value.splitlines()
        assert lines[0] == "License,Packages,Components"
        assert "Apache-2.0,1,1" in lines
        assert "MIT,2,2" in lines


@pytest.mark.django_db
class TestFindingsCsv:
    def test_latest_compliance_run_rows(self, inventory):
        team, _, docs = inventory
        sbom = SBOM.objects.filter(component__team=team).first()
        AssessmentRun.objects.create(
            sbom=sbom,
            plugin_name="ntia",
            plugin_version="1",
            plugin_config_hash="",
            category="compliance",
            run_reason="on_upload",
            status="completed",
            result={
                "findings": [
                    {"id": "ntia:supplier", "title": "Supplier", "status": "fail", "description": "missing"},
                ]
            },
        )
        result = csv_exports.export_findings_csv(sbom)
        assert result.ok
        assert "ntia,ntia:supplier,Supplier,fail,missing" in result.value


@pytest.mark.django_db
class TestVulnerabilitiesCsv:
    def test_rows_carry_analysis_state(self, inventory):
        team, product, docs = inventory
        sbom = SBOM.objects.filter(component__team=team, format="cyclonedx").first()
        AssessmentRun.objects.create(
            sbom=sbom,
            plugin_name="osv",
            plugin_version="1",
            plugin_config_hash="",
            category="security",
            run_reason="on_upload",
            status="completed",
            result={
                "findings": [
                    {
                        "id": "CVE-2025-1",
                        "severity": "high",
                        "cvss_score": 8.1,
                        "component": {"name": "requests", "version": "2.32.3"},
                        "analysis_state": "not_affected",
                    },
                    {
                        "id": "CVE-2025-2",
                        "severity": "critical",
                        "component": {"name": "requests", "version": "2.32.3"},
                    },
                ]
            },
        )
        result = csv_exports.export_vulnerabilities_csv(team, component=sbom.component)
        assert result.ok
        assert "CVE-2025-2,critical" in result.value
        suppressed_line = next(line for line in result.value.splitlines() if line.startswith("CVE-2025-1"))
        assert "not_affected" in suppressed_line

    def test_release_scope_uses_pinned_sboms(self, inventory):
        team, product, docs = inventory
        release = Release.objects.create(product=product, name="v1")
        result = csv_exports.export_vulnerabilities_csv(team, release=release)
        assert result.ok
        assert result.value.splitlines()[0].startswith("Vulnerability")

    def test_a_component_lists_what_its_page_lists(self, inventory):
        """Every earlier upload keeps its scan, and none of them is what the component ships now."""
        team, _, _ = inventory
        component = Component.objects.get(team=team, name="frontend")
        self._scan(SBOM.objects.get(component=component), "CVE-2020-1", "CVE-2020-2")
        self._scan(self._upload(component, "1.1"), "CVE-2020-2", "CVE-2020-3")
        newest = self._upload(component, "1.2")
        self._scan(newest, "CVE-2020-3", plugin="dependency-track")
        self._scan(newest, "CVE-2020-3", "CVE-2020-4")

        listed = self._listed(csv_exports.export_vulnerabilities_csv(team, component=component))

        assert listed == ["CVE-2020-3", "CVE-2020-4"]
        assert listed == sorted(row["id"] for row in self._on_page(component))
        assert listed == self._listed(csv_exports.export_vulnerabilities_csv(team))

    def test_the_upload_history_costs_nothing(self, inventory, django_assert_num_queries):
        from django.db import connection
        from django.test.utils import CaptureQueriesContext

        team, _, _ = inventory
        component = Component.objects.get(team=team, name="frontend")
        self._scan(SBOM.objects.get(component=component), "CVE-2020-1")
        with CaptureQueriesContext(connection) as alone:
            csv_exports.export_vulnerabilities_csv(team, component=component)
        for minor in range(1, 6):
            self._scan(self._upload(component, f"1.{minor}"), "CVE-2020-1")

        with django_assert_num_queries(len(alone)):
            result = csv_exports.export_vulnerabilities_csv(team, component=component)
        assert self._listed(result) == ["CVE-2020-1"]

    def test_a_release_reads_the_runs_that_cover_it(self, inventory):
        """One SBOM in two releases holds a run for each, annotated with that release's own VEX."""
        team, product, _ = inventory
        sbom = SBOM.objects.get(component__team=team, format="cyclonedx")
        cleared, other = (Release.objects.create(product=product, name=name) for name in ("v1", "v2"))
        for release in (cleared, other):
            ReleaseArtifact.objects.create(release=release, sbom=sbom)
        self._scan(sbom, "CVE-2020-1", state="not_affected").releases.set([cleared])
        self._scan(sbom, "CVE-2020-1").releases.set([other])

        [row] = self._rows(csv_exports.export_vulnerabilities_csv(team, release=cleared))
        assert (row["Analysis State"], row["Suppressed"]) == ("not_affected", "yes")
        [row] = self._rows(csv_exports.export_vulnerabilities_csv(team, release=other))
        assert (row["Analysis State"], row["Suppressed"]) == ("", "")

    def test_a_newer_vex_does_not_clear_a_release_that_pins_its_own(self, inventory, monkeypatch):
        """The page reads the release's pinned VEX, so the file may not read the component's newest."""
        team, product, _ = inventory
        sbom = SBOM.objects.get(component__team=team, format="cyclonedx")
        release = Release.objects.create(product=product, name="v1")
        pinned = self._upload(sbom.component, sbom.version, bom_type="vex", source="manual_upload", name="pinned")
        self._upload(sbom.component, sbom.version, bom_type="vex", source="manual_upload", name="newest")
        for artifact in (sbom, pinned):
            ReleaseArtifact.objects.create(release=release, sbom=artifact)
        self._scan(sbom, "CVE-2020-1").releases.set([release])
        clears = {
            "bomFormat": "CycloneDX",
            "vulnerabilities": [
                {
                    "id": "CVE-2020-1",
                    "analysis": {"state": "not_affected"},
                    "affects": [{"ref": "pkg:pypi/requests@2.32.3"}],
                }
            ],
        }
        monkeypatch.setattr(
            "sbomify.apps.vulnerability_scanning.vex._document_from_vex_sbom",
            lambda row, **_: clears if row.name == "newest" else {"bomFormat": "CycloneDX", "vulnerabilities": []},
        )

        [row] = self._rows(csv_exports.export_vulnerabilities_csv(team, component=sbom.component))
        [on_page] = self._on_page(sbom.component)
        assert (row["Suppressed"] == "yes") is on_page["vex_suppressed"] is False

    @staticmethod
    def _on_page(component):
        return build_component_vulnerabilities(str(component.id), FindingQuery()).panel["rows"]

    @staticmethod
    def _upload(component, version, *, bom_type="sbom", source="api", name="upload"):
        return SBOM.objects.create(
            name=name, version=version, format="cyclonedx", component=component, bom_type=bom_type, source=source
        )

    @staticmethod
    def _scan(sbom, *advisories, plugin="osv", state=None):
        findings = [
            {
                "id": advisory,
                "severity": "high",
                "component": {"name": "requests", "version": "2.32.3", "ecosystem": "PyPI"},
            }
            | ({"analysis_state": state} if state else {})
            for advisory in advisories
        ]
        return AssessmentRun.objects.create(
            sbom=sbom, plugin_name=plugin, category="security", status="completed", result={"findings": findings}
        )

    @staticmethod
    def _rows(result):
        assert result.ok
        return list(csv.DictReader(io.StringIO(result.value)))

    def _listed(self, result):
        return sorted(row["Vulnerability"] for row in self._rows(result))


@pytest.mark.django_db
class TestEndpoints:
    def test_inventory_endpoint_returns_csv(self, authenticated_api_client, inventory, stub_sbom_bytes):
        client, token = authenticated_api_client
        from sbomify.apps.core.tests.shared_fixtures import get_api_headers

        team, _, _ = inventory
        response = client.get("/api/v1/exports/inventory.csv", **get_api_headers(token))
        assert response.status_code == 200
        assert response["Content-Type"].startswith("text/csv")
        assert "attachment" in response["Content-Disposition"]

    def test_every_export_is_private_and_uncacheable(self, authenticated_api_client, inventory, stub_sbom_bytes):
        """CDNs cache .csv by extension and ignore Vary: Cookie, so any export
        endpoint that drops the header leaks a workspace-scoped response into
        a shared cache. Asserted per endpoint so one switching off
        _csv_response() fails here, not in production."""
        client, token = authenticated_api_client
        from sbomify.apps.core.tests.shared_fixtures import get_api_headers

        _, _, docs = inventory
        sbom_id = next(iter(docs))
        for url in (
            "/api/v1/exports/inventory.csv",
            "/api/v1/exports/licenses.csv",
            f"/api/v1/exports/findings.csv?sbom_id={sbom_id}",
            "/api/v1/exports/vulnerabilities.csv",
        ):
            response = client.get(url, **get_api_headers(token))
            assert response.status_code == 200, url
            assert response["Cache-Control"] == "private, no-store", url

    def test_every_csv_response_in_the_tree_refuses_a_shared_cache(self):
        """The list above is hand-written, which is how three CSV endpoints were
        missed: the crypto cipher-suite export and both controls exports built
        their own HttpResponse and set no directive at all.

        A CDN caches .csv by extension and ignores Vary: Cookie, so an
        authorised body with no directive is handed to the next caller,
        authorised or not. That was reproduced against a gated component: the
        origin answered 403 while the edge answered 200 from cache.

        This walks the source rather than a list, so the next CSV endpoint is
        covered the day it is written. It scans every module, not just apis.py,
        because one app already routes from api.py, and it looks for the header
        being *assigned* an uncacheable value rather than merely mentioned: a
        comment about Cache-Control sitting near a response would otherwise
        pass a check that only searched for the words.
        """
        import pathlib
        import re

        root = pathlib.Path(__file__).resolve().parents[3]
        # The invariant core.apis._csv_response established is both directives
        # together, so accept nothing weaker: "private" alone still lets a
        # browser keep a copy, and a guard that accepts half the rule stops
        # describing the rule.
        assigns_uncacheable = re.compile(
            r"""\[["']Cache-Control["']\]\s*=\s*(["'])(?=[^"']*\bprivate\b)(?=[^"']*\bno-store\b)[^"']*\1""",
            re.IGNORECASE,
        )
        # Quoting and spacing around the content type are the author's choice,
        # and a detector that misses one is worse than a checker that does: the
        # endpoint would never be looked at.
        builds_csv = re.compile(r"""content_type\s*=\s*["']text/csv""", re.IGNORECASE)
        offenders = []
        for path in root.rglob("*.py"):
            parts = path.parts
            if "tests" in parts or "migrations" in parts or ".venv" in parts:
                continue
            lines = path.read_text(encoding="utf-8", errors="replace").splitlines()
            for index, line in enumerate(lines):
                if not builds_csv.search(line):
                    continue
                # The directive belongs with the response it is set on, so look
                # only at the few lines that build and return this one.
                window = "\n".join(lines[index : index + 12])
                if not assigns_uncacheable.search(window):
                    offenders.append(f"{path.relative_to(root)}:{index + 1}")

        assert offenders == [], (
            "CSV responses that never assign an uncacheable Cache-Control, "
            f"reachable through a CDN that caches by extension: {offenders}"
        )

    def test_another_user_sees_none_of_this_workspaces_data(self, inventory, stub_sbom_bytes, guest_user, client):
        """Signup gives every user their own workspace, so the export succeeds —
        against their workspace, never this one."""
        client.force_login(guest_user)
        response = client.get("/api/v1/exports/inventory.csv")
        if response.status_code == 200:
            body = response.content.decode()
            assert "requests" not in body
            assert "frontend" not in body
        else:
            assert response.status_code in (401, 403)


SCOPED = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "components": [
        {
            "type": "library",
            "group": "@sentry",
            "name": "core",
            "version": "11.27.0",
            "purl": "pkg:npm/%40sentry/core@11.27.0",
            "licenses": [{"license": {"id": "MIT"}}],
        },
        {
            "type": "library",
            "group": "@babel",
            "name": "core",
            "version": "11.27.0",
            "purl": "pkg:npm/%40babel/core@11.27.0",
            "licenses": [{"license": {"id": "MIT"}}],
        },
    ],
}


@pytest.fixture
def scoped_packages(inventory, monkeypatch):
    """Two unrelated npm packages that share a bare name and a version."""
    monkeypatch.setattr(
        csv_exports, "get_sbom_data_bytes", lambda sbom_id: (SBOM.objects.get(id=sbom_id), json.dumps(SCOPED).encode())
    )
    return inventory


@pytest.mark.django_db
class TestPackageIdentity:
    """A package is its group and name, not its bare name: `@sentry/core` is not `@babel/core`."""

    def test_the_notice_names_each_package_with_its_group(self, scoped_packages):
        team, _, _ = scoped_packages
        body = csv_exports.export_notice_text(team).value
        assert "@sentry/core 11.27.0" in body
        assert "@babel/core 11.27.0" in body

    def test_the_inventory_names_each_package_with_its_group(self, scoped_packages):
        team, _, _ = scoped_packages
        body = csv_exports.export_inventory_csv(team).value
        assert "@sentry/core,11.27.0" in body
        assert "@babel/core,11.27.0" in body

    def test_the_licence_count_keeps_same_named_packages_apart(self, scoped_packages):
        team, _, _ = scoped_packages
        body = csv_exports.export_licenses_csv(team).value
        assert "MIT,2,1" in body


@pytest.mark.django_db
class TestNoticeReport:
    def test_text_notice_groups_and_flags_unknown(self, inventory, stub_sbom_bytes):
        team, product, docs = inventory
        result = csv_exports.export_notice_text(team, product=product)
        assert result.ok
        body = result.value
        assert "Third-Party Notices" in body
        assert "requests 2.32.3" in body
        assert "Apache-2.0" in body
        # the =cmd|calc package has a licence (MIT); nothing lands in unknown here
        assert "left-pad 1.3.0" in body

    def test_packages_without_licence_land_in_unknown_section(self, inventory, monkeypatch):
        team, _, docs = inventory
        bare = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{"type": "library", "name": "mystery", "version": "0.1"}],
        }

        def fake(sbom_id):
            return SBOM.objects.get(id=sbom_id), json.dumps(bare).encode()

        monkeypatch.setattr(csv_exports, "get_sbom_data_bytes", fake)
        result = csv_exports.export_notice_text(team)
        assert "Components without license data" in result.value
        assert "mystery 0.1" in result.value

    def test_html_notice_escapes_supplier_controlled_strings(self, inventory, monkeypatch):
        team, _, docs = inventory
        hostile = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {
                    "type": "library",
                    "name": "<script>alert(1)</script>",
                    "version": "1.0",
                    "licenses": [{"expression": "MIT"}],
                    "copyright": "(c) <b>Evil</b>",
                }
            ],
        }

        def fake(sbom_id):
            return SBOM.objects.get(id=sbom_id), json.dumps(hostile).encode()

        monkeypatch.setattr(csv_exports, "get_sbom_data_bytes", fake)
        result = csv_exports.export_notice_html(team)
        assert result.ok
        assert "<script>alert(1)</script>" not in result.value
        assert "&lt;script&gt;" in result.value

    def test_html_notice_uses_no_dashes_or_fixed_colours(self, inventory, stub_sbom_bytes):
        """The page is copy a customer hands on: no em dash, and no palette the reader's theme cannot override."""
        team, _, _ = inventory
        result = csv_exports.export_notice_html(team)
        assert result.ok
        assert "\u2014" not in result.value
        assert "color:#" not in result.value

    def test_release_aggregate_covers_pinned_sboms(self, inventory, stub_sbom_bytes):
        team, product, docs = inventory
        from sbomify.apps.core.models import ReleaseArtifact

        release = Release.objects.create(product=product, name="v1")
        for sbom in SBOM.objects.filter(component__team=team):
            ReleaseArtifact.objects.create(release=release, sbom=sbom)
        result = csv_exports.export_notice_text(team, release=release)
        assert "requests 2.32.3" in result.value
        assert "left-pad 1.3.0" in result.value

    def test_notice_endpoint_serves_both_formats(self, authenticated_api_client, inventory, stub_sbom_bytes):
        client, token = authenticated_api_client
        from sbomify.apps.core.tests.shared_fixtures import get_api_headers

        text = client.get("/api/v1/exports/notice?format=text", **get_api_headers(token))
        assert text.status_code == 200
        assert text["Content-Type"].startswith("text/plain")
        html = client.get("/api/v1/exports/notice?format=html", **get_api_headers(token))
        assert html.status_code == 200
        assert html["Content-Type"].startswith("text/html")

    def test_notice_endpoint_is_private_and_uncacheable(self, authenticated_api_client, inventory, stub_sbom_bytes):
        """The NOTICE carries the same workspace-scoped data as the CSV exports,
        so a shared cache must not keep it either."""
        client, token = authenticated_api_client
        from sbomify.apps.core.tests.shared_fixtures import get_api_headers

        for fmt in ("text", "html"):
            response = client.get(f"/api/v1/exports/notice?format={fmt}", **get_api_headers(token))
            assert response.status_code == 200, fmt
            assert response.get("Cache-Control") == "private, no-store", fmt

    def test_non_string_names_and_versions_do_not_break_the_notice(self, inventory, monkeypatch):
        """Artifacts are untrusted. A numeric name, or one name with both a string
        and a numeric version, made the sort raise and the whole notice a 500."""
        team, _, _ = inventory
        odd = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [
                {"type": "library", "name": 123, "version": "1.0"},
                {"type": "library", "name": "lib", "version": 2},
                {"type": "library", "name": "lib", "version": "1.0"},
            ],
        }

        def fake(sbom_id):
            return SBOM.objects.get(id=sbom_id), json.dumps(odd).encode()

        monkeypatch.setattr(csv_exports, "get_sbom_data_bytes", fake)
        result = csv_exports.export_notice_text(team)
        assert result.ok
        assert "123 1.0" in result.value
        assert "lib 1.0" in result.value
        assert "lib 2" in result.value


@pytest.mark.django_db
class TestUnreadableSurfacing:
    def test_licenses_csv_counts_unreadable_artifacts(self, inventory, monkeypatch):
        team, _, _ = inventory

        def broken(sbom_id):
            raise csv_exports.SBOMDataError("gone")

        monkeypatch.setattr(csv_exports, "get_sbom_data_bytes", broken)
        result = csv_exports.export_licenses_csv(team)
        assert "(unreadable artifact)" in result.value

    def test_notice_lists_unreadable_artifacts(self, inventory, monkeypatch):
        team, _, _ = inventory

        def broken(sbom_id):
            raise csv_exports.SBOMDataError("gone")

        monkeypatch.setattr(csv_exports, "get_sbom_data_bytes", broken)
        result = csv_exports.export_notice_text(team)
        assert "Artifacts that could not be read" in result.value

    def test_unknown_notice_format_is_rejected(self, authenticated_api_client, inventory, stub_sbom_bytes):
        client, token = authenticated_api_client
        from sbomify.apps.core.tests.shared_fixtures import get_api_headers

        response = client.get("/api/v1/exports/notice?format=pdf", **get_api_headers(token))
        assert response.status_code == 400
