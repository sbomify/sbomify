"""What seed_demo_data writes: a whole catalogue once, through the same rules as a real workspace."""

from __future__ import annotations

from dataclasses import replace
from io import StringIO

import pytest
from django.contrib.auth import get_user_model
from django.core.management import call_command

from sbomify.apps.core.management.commands import seed_demo_data as seed
from sbomify.apps.core.models import LATEST_RELEASE_NAME, Component, Product, Release, ReleaseArtifact
from sbomify.apps.core.utils import number_to_random_token
from sbomify.apps.documents.models import Document
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.security_advisories.models import (
    AdvisoryEvent,
    AdvisoryVersionRange,
    SecurityAdvisory,
    Severity,
    validate_publishable,
)
from sbomify.apps.teams.models import Member, Workspace

pytestmark = pytest.mark.django_db

Doc = Document.DocumentType

# One product with every kind of component, in place of the 13 of a real catalogue.
SMALL = (
    seed.ProductSpec(
        "Gateway",
        "One product.",
        True,
        (
            seed.ComponentSpec("firmware", seed.BOM, seed.PUBLIC),
            seed.ComponentSpec("manual", seed.DOC, seed.PUBLIC, documents=(seed._doc("Manual", Doc.MANUAL),)),
            seed.ComponentSpec("empty shelf", seed.DOC, seed.PUBLIC),
            seed.ComponentSpec(
                "evidence",
                seed.DOC,
                seed.GATED,
                seed.APPROVAL_NDA,
                documents=(seed._doc("Pentest", Doc.PENTEST_REPORT),),
            ),
        ),
    ),
)


@pytest.fixture(autouse=True)
def development(settings, mocker):
    """The command is for development. Files go to a mocked bucket."""
    settings.DEBUG = True
    mocker.patch("boto3.resource")
    Workspace.objects.all().delete()


@pytest.fixture
def small_catalogue(monkeypatch):
    monkeypatch.setattr(seed, "CATALOGUES", (SMALL,))


def _workspace(name: str, role: str | None = "owner") -> Workspace:
    team = Workspace.objects.create(name=name)
    team.key = number_to_random_token(team.pk)
    team.save()
    if role:
        user = get_user_model().objects.create_user(username=f"{role}-of-{team.pk}")
        member = Member(team=team, user=user, role=role)
        # Set by the OIDC provisioning path. A bot member exists nowhere else.
        member._is_oidc_bot_provisioning = role == "bot"
        member.save()
    return team


def _seed(*arguments: str) -> str:
    out = StringIO()
    call_command("seed_demo_data", *arguments, stdout=out)
    return out.getvalue()


def _numbers(block: str) -> dict[str, int]:
    lines = block.strip().splitlines()
    return {label.strip(): int(value) for label, value in (line.rsplit(maxsplit=1) for line in lines)}


def _created(output: str) -> dict[str, int]:
    """The "Created this run" block of the report."""
    return _numbers(output.split("Created this run")[1].split("Totals in the database")[0])


def _totals(output: str) -> dict[str, int]:
    """The "Totals in the database" block of the report."""
    return _numbers(output.split("Totals in the database")[1].split("Done.")[0])


def _stored() -> dict[str, list[dict]]:
    models = (Product, Component, SBOM, Document, Release, ReleaseArtifact, SecurityAdvisory, AdvisoryEvent)
    return {model.__name__: list(model.objects.order_by("pk").values()) for model in models}


def test_every_page_of_a_seeded_workspace_has_something_to_show():
    """The one test that uploads the real catalogue and all of its sample files."""
    _workspace("Acme")

    output = _seed()

    products = {product.name: product for product in Product.objects.all()}
    assert {name: p.is_public for name, p in products.items()} == {s.name: s.is_public for s in seed.SLICE_A}
    for spec in seed.SLICE_A:
        product = products[spec.name]
        assert {(link.link_type, link.url) for link in product.links.all()} == {
            (kind, f"{base_url}{product.slug}") for kind, _, base_url in seed.PRODUCT_LINKS
        }
        assert product.identifiers.get().value.startswith("SKU-")
        components = {c.name: c for c in product.components.all()}
        assert components.keys() == {c.name for c in spec.components}
        for wanted in spec.components:
            component = components[wanted.name]
            assert (component.component_type, component.visibility) == (wanted.kind, wanted.visibility)
            versions = SBOM.objects.filter(component=component, format="cyclonedx", bom_type="sbom")
            expected = seed.VERSION_LADDER[: wanted.sboms] if wanted.kind == seed.BOM else ()
            assert set(versions.values_list("version", flat=True)) == set(expected)
            assert set(component.document_set.values_list("name", flat=True)) == {d[0] for d in wanted.documents}

    # The busiest component has more than one format and kind of artifact.
    busiest = SBOM.objects.filter(component__name="atlas-gateway-firmware")
    assert set(busiest.exclude(format="cyclonedx", bom_type="sbom").values_list("format", "bom_type", "version")) == {
        ("cyclonedx", "cbom", "1.0.0"),
        ("spdx", "sbom", "1.0.0"),
    }

    releases = Release.objects.filter(product=products["Atlas Edge Gateway"])
    pinned = {release.name: release.artifacts.count() for release in releases}
    assert pinned.pop(LATEST_RELEASE_NAME) > 0
    assert pinned == {"v3.1.0": 4, "v3.0.0": 2, "v3.2.0-rc1": 0}
    assert [release.version for release in releases if release.is_prerelease] == ["3.2.0-rc1"]

    assert _created(output) == {
        "products": Product.objects.count(),
        "components": Component.objects.count(),
        "sboms": SBOM.objects.count(),
        "documents": Document.objects.count(),
        "releases": Release.objects.exclude(name=LATEST_RELEASE_NAME).count(),
        "release artifacts": ReleaseArtifact.objects.exclude(release__name=LATEST_RELEASE_NAME).count(),
        "advisories": len(seed.ADVISORY_SPECS),
    }
    # The database was empty, so the totals are what the run created and what comes with it.
    totals = _created(output)
    del totals["release artifacts"]
    assert _totals(output) == totals | {
        "workspaces": 1,
        "releases": Release.objects.count(),
        "advisory vulnerabilities": sum(1 + len(spec.extra_cves) for spec in seed.ADVISORY_SPECS),
        "advisory products": sum(len(spec.product_indexes) for spec in seed.ADVISORY_SPECS),
    }


def test_seeded_advisories_follow_the_rules_of_a_real_disclosure(monkeypatch):
    products_only = tuple(replace(product, components=()) for product in seed.SLICE_A)
    monkeypatch.setattr(seed, "CATALOGUES", (products_only,))
    team = _workspace("Acme")

    _seed()

    advisories = SecurityAdvisory.objects.filter(team=team)
    for field, expected in (
        ("severity", ["", *Severity.values]),
        ("status", SecurityAdvisory.Status.values),
        ("remediation_status", SecurityAdvisory.RemediationStatus.values),
    ):
        assert set(advisories.values_list(field, flat=True)) == set(expected)
    for spec in seed.ADVISORY_SPECS:
        advisory = advisories.get(title=spec.title)
        assert (advisory.summary, advisory.remediation_status) == (spec.summary, spec.remediation)
        assert [link.url for link in advisory.references.exclude(url="")] == list(spec.references)
        vulnerabilities = advisory.vulnerabilities.all()
        assert {vulnerability.severity for vulnerability in vulnerabilities} == {spec.severity}
        assert all(vulnerability.recommendation for vulnerability in vulnerabilities)
        # Only a resolved advisory can name the version with the fix, and it does so for each product.
        fixes = vulnerabilities.count() * advisory.products.count() if spec.remediation == "resolved" else 0
        ranges = AdvisoryVersionRange.objects.filter(product_status__vulnerability__advisory=advisory)
        assert list(ranges.values_list("introduced", "fixed")) == [("3.0.0", "3.1.0")] * fixes
        assert list(
            advisory.events.filter(event_type=AdvisoryEvent.EventType.UPDATE)
            .order_by("created_at")
            .values_list("body", flat=True)
        ) == list(spec.updates)
        if spec.publish:
            assert validate_publishable(advisory) == []
            assert (advisory.visibility, bool(advisory.tracking_id)) == (spec.publish, True)
        else:
            assert (advisory.status, advisory.visibility, advisory.published_at) == ("draft", "private", None)

    notice = advisories.get(advisory_type=SecurityAdvisory.AdvisoryType.WORKSPACE_NOTICE)
    assert not notice.products.exists()
    withdrawn = advisories.get(status=SecurityAdvisory.Status.WITHDRAWN)
    assert withdrawn.withdrawn_at and withdrawn.withdrawal_reason
    assert withdrawn.events.filter(event_type=AdvisoryEvent.EventType.WITHDRAWN).count() == 1
    two_cves = advisories.get(title=seed.ADVISORY_SPECS[0].title)
    assert {v.cve_id: v.product_statuses.count() for v in two_cves.vulnerabilities.all()} == {
        "CVE-2026-21001": 2,
        "CVE-2026-21002": 2,
    }


def test_a_second_run_changes_nothing(small_catalogue):
    team = _workspace("Acme")
    first = _created(_seed())
    team.refresh_from_db()
    before, branding = _stored(), team.branding_info

    second = _created(_seed())

    assert min(first.values()) > 0
    assert set(second.values()) == {0}
    team.refresh_from_db()
    assert (_stored(), team.branding_info) == (before, branding)


def test_a_second_run_puts_back_what_is_missing(small_catalogue):
    """A workspace seeded by an older version gets what that version did not write."""
    team = _workspace("Acme")
    _seed()
    certificate = Document.objects.get(component__team=team, name="ISO 27001 certificate")
    Document.objects.filter(pk=certificate.pk).update(compliance_subcategory=None)
    Component.objects.get(team=team, name="firmware").delete()
    evidence = Component.objects.get(team=team, name="evidence")
    nda = evidence.nda_document
    Component.objects.filter(pk=evidence.pk).update(nda_document=None)
    Workspace.objects.filter(pk=team.pk).update(branding_info={"accent_color": "#123456"})

    created = _created(_seed())

    assert (created["components"], created["sboms"], created["documents"]) == (1, 1, 0)
    certificate.refresh_from_db()
    evidence.refresh_from_db()
    team.refresh_from_db()
    assert certificate.compliance_subcategory == Document.ComplianceSubcategory.ISO27001
    assert evidence.nda_document == nda
    assert team.branding_info == {"accent_color": "#123456", "company_nda_document_id": nda.id}


def test_gated_evidence_asks_for_the_workspace_nda(small_catalogue):
    team = _workspace("Acme")

    _seed()

    evidence = Component.objects.get(team=team, name="evidence")
    team.refresh_from_db()
    assert evidence.nda_document.document_type == Doc.NDA
    assert evidence.nda_document.component.is_global
    assert team.branding_info["company_nda_document_id"] == evidence.nda_document_id
    assert Component.objects.get(team=team, name="manual").nda_document is None


def test_one_workspace_alone_gets_the_catalogue_it_would_get_with_the_others(monkeypatch):
    monkeypatch.setattr(seed, "CATALOGUES", (SMALL, (seed.ProductSpec("Ledger", "Another product.", False),)))
    first, second = _workspace("Acme"), _workspace("Globex")

    _seed("--workspace", f" {second.key} ")

    assert [p.name for p in Product.objects.filter(team=second)] == ["Ledger"]
    assert not Product.objects.filter(team=first).exists()


def test_a_workspace_for_testing_and_one_without_a_key_are_left_alone(small_catalogue):
    _workspace("Test bench")
    Workspace.objects.filter(pk=_workspace("Placeholder").pk).update(key=None)

    assert "No workspace found" in _seed()

    real = _workspace("Acme")
    _seed()
    assert set(Product.objects.values_list("team", flat=True)) == {real.pk}


def test_an_unknown_workspace_key_seeds_nothing(small_catalogue):
    _workspace("Acme")

    assert "'nowhere' not found" in _seed("--workspace", "nowhere")
    assert not Product.objects.exists()


@pytest.mark.parametrize("role", [None, "bot"])
def test_a_workspace_without_a_person_is_skipped(role, small_catalogue):
    _workspace("Acme", role)

    assert "No member to act as" in _seed()
    assert not Product.objects.exists()


def test_without_an_owner_it_acts_as_another_member(small_catalogue):
    team = _workspace("Acme", "admin")

    _seed()

    member = Member.objects.get(team=team)
    assert SBOM.objects.filter(component__team=team).exists()
    assert set(SecurityAdvisory.objects.values_list("created_by", flat=True)) == {member.user_id}


def test_an_upload_the_member_may_not_make_is_reported_and_not_stored(small_catalogue):
    """The uploads go through the real permission check, which refuses a guest."""
    _workspace("Acme", "guest")

    output = _seed()

    assert "firmware 1.0.0: 403 Forbidden" in output
    assert not SBOM.objects.exists()


def test_missing_sample_files_are_reported_and_the_rest_is_seeded(monkeypatch, tmp_path):
    """A release that would pin an artifact of a component without one goes without it."""
    monkeypatch.setattr(seed, "TEST_DATA", tmp_path)
    monkeypatch.setattr(seed, "CATALOGUES", (seed.SLICE_A[:1],))
    team = _workspace("Acme")

    output = _seed()

    for name in (*seed.CDX_FILES, seed.SPDX_FILE, seed.CBOM_FILE):
        assert f"Missing sample file {name}" in output
    assert not SBOM.objects.exists()
    release = Release.objects.get(product__team=team, name="v3.1.0")
    assert [artifact.document.name for artifact in release.artifacts.all()] == ["Atlas security architecture"]


def test_a_short_catalogue_gets_no_release_or_advisory_for_a_product_it_lacks(small_catalogue):
    team = _workspace("Acme")

    _seed()

    assert set(Release.objects.values_list("product__name", flat=True)) == {"Gateway"}
    expected = {spec.title for spec in seed.ADVISORY_SPECS if spec.notice or 0 in spec.product_indexes}
    assert set(SecurityAdvisory.objects.filter(team=team).values_list("title", flat=True)) == expected
    assert 0 < len(expected) < len(seed.ADVISORY_SPECS)


@pytest.mark.parametrize(
    ("values", "message", "status"),
    [
        ({"publish": "everyone"}, "Choose whether to publish", "draft"),
        ({"publish": "public", "remediation": "forgotten"}, "Unknown update type", "published"),
    ],
    ids=["visibility", "remediation"],
)
def test_an_advisory_step_the_rules_refuse_is_reported(values, message, status, small_catalogue, monkeypatch):
    spec = seed.AdvisorySpec(
        **{"title": "Odd one", "summary": "s", "severity": "low", "identifier": "", "remediation": "identified"}
        | {"product_indexes": (0,)}
        | values
    )
    monkeypatch.setattr(seed, "ADVISORY_SPECS", (spec,))
    _workspace("Acme")

    output = _seed()

    assert f"Odd one: {message}" in output
    advisory = SecurityAdvisory.objects.get()
    assert (advisory.status, advisory.remediation_status) == (status, "identified")
