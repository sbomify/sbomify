import re

import pytest
from django.utils import timezone
from playwright.sync_api import Page, expect

from sbomify.apps.core.tests.e2e.fixtures import *  # noqa: F403
from sbomify.apps.security_advisories.models import SecurityAdvisory
from sbomify.apps.security_advisories.services.advisories import create_advisory


@pytest.fixture
def advisories(team_with_business_plan):  # noqa: F811
    """Twelve advisories across the statuses, so the list shows every status
    badge, both publication states and a second page for the pager."""
    statuses = [
        SecurityAdvisory.Status.DRAFT,
        SecurityAdvisory.Status.PUBLISHED,
        SecurityAdvisory.Status.WITHDRAWN,
    ]
    published_at = timezone.now()
    created = []
    for i in range(12):
        status = statuses[i % len(statuses)]
        # A published or withdrawn advisory has been published once, so the
        # model requires the stamp and the tracking id.
        extra: dict = {}
        if status != SecurityAdvisory.Status.DRAFT:
            extra = {"published_at": published_at, "tracking_id": f"ACME-SA-2026-{i:04d}"}
        if status == SecurityAdvisory.Status.WITHDRAWN:
            # Withdrawal carries its own stamp and reason.
            extra |= {"withdrawn_at": published_at, "withdrawal_reason": "Superseded by a later advisory."}
        created.append(
            SecurityAdvisory.objects.create(
                team=team_with_business_plan,
                title=f"Advisory {i:02d} in Acme Gateway",
                status=status,
                **extra,
            )
        )
    # The e2e suite freezes the clock, so auto_now_add stamps all twelve rows
    # with the same instant and the list's -created_at ordering becomes a
    # twelve-way tie postgres breaks arbitrarily. The snapshot then only
    # matches its baseline when the arbitrary order happens to repeat.
    # Distinct timestamps make the render deterministic: Advisory 11 first.
    # Set on the instances and bulk-updated, so a test reading created_at off
    # the fixture sees the same value the database holds.
    for i, advisory in enumerate(created):
        advisory.created_at = published_at - timezone.timedelta(minutes=len(created) - i)
    SecurityAdvisory.objects.bulk_update(created, ["created_at"])
    yield created


@pytest.mark.django_db
@pytest.mark.parametrize("width", [1920, 992, 576, 375])
class TestSecurityAdvisoriesListSnapshot:
    def test_security_advisories_list_snapshot(
        self,
        authenticated_page: Page,
        advisories,
        snapshot,
        width: int,
    ) -> None:
        authenticated_page.goto("/security-advisories/")
        authenticated_page.wait_for_load_state("networkidle")

        baseline = snapshot.get_or_create_baseline_screenshot(authenticated_page, width=width)
        current = snapshot.take_screenshot(authenticated_page, width=width)

        snapshot.assert_screenshot(baseline.as_posix(), current.as_posix())


@pytest.mark.django_db
@pytest.mark.parametrize("width", [375, 1920])
def test_empty_advisory_search_can_clear_filters(authenticated_page: Page, advisories: list, width: int) -> None:
    page = authenticated_page
    page.set_viewport_size({"width": width, "height": 1080})
    page.goto("/security-advisories/")
    search = page.get_by_role("searchbox", name="Search advisories")
    search.fill("no-advisory-has-this-title")
    panel = page.locator("[data-empty-state]").filter(has=page.get_by_role("heading", name="No matching advisories"))
    expect(panel.get_by_role("heading", name="No matching advisories")).to_be_visible()
    expect(page.get_by_role("table", name="Security advisories")).to_be_hidden()
    bounds = panel.bounding_box()
    assert bounds is not None
    assert bounds["x"] >= 0 and bounds["x"] + bounds["width"] <= width
    panel.get_by_role("button", name="Clear filters").click()
    expect(search).to_have_value("")
    expect(panel).to_be_hidden()
    expect(page.get_by_role("table", name="Security advisories")).to_be_visible()


@pytest.fixture
def eight_pages_of_advisories(team_with_business_plan):  # noqa: F811
    """Seventy-five drafts: eight pages at ten a page, so the pager can skip
    pages on both sides of the current one."""
    return [
        SecurityAdvisory.objects.create(team=team_with_business_plan, title=f"Advisory {i:02d} in Acme Gateway")
        for i in range(75)
    ]


@pytest.mark.django_db
def test_the_pager_numbers_its_pages(authenticated_page: Page, eight_pages_of_advisories: list) -> None:
    """Each page in the window is a numbered button, and a gap on each side of
    the window shows its own ellipsis."""
    page = authenticated_page
    page.set_viewport_size({"width": 1280, "height": 1080})
    warnings: list[str] = []
    page.on("console", lambda message: warnings.append(message.text))
    page.goto("/security-advisories/")
    pager = page.get_by_role("navigation", name="Pagination")

    for number in ("2", "3", "4"):
        pager.get_by_role("button", name=number, exact=True).click()

    expect(pager.get_by_role("button", name="4", exact=True)).to_have_attribute("data-active", "true")
    numbered = pager.get_by_role("button").filter(has_text=re.compile(r"^\d+$"))
    expect(numbered).to_have_text(["1", "3", "4", "5", "8"])
    expect(pager.get_by_text("...", exact=True)).to_have_count(2)
    expect(page.get_by_text("Showing 31 to 40 of 75 entries")).to_be_visible()
    assert not [text for text in warnings if "x-for" in text]


@pytest.mark.django_db
def test_a_phone_gets_the_compact_pager(authenticated_page: Page, eight_pages_of_advisories: list) -> None:
    """Seven pages and two arrows are wider than a phone, so the numbered
    window gives way to the compact pager and Next stays on screen."""
    page = authenticated_page
    page.set_viewport_size({"width": 375, "height": 900})
    page.goto("/security-advisories/")

    expect(page.get_by_role("navigation", name="Pagination")).to_be_hidden()
    next_page = page.get_by_role("button", name="Next page", exact=True)
    next_page.click()
    expect(page.get_by_text("Page 2 / 8", exact=True)).to_be_visible()
    bounds = next_page.bounding_box()
    assert bounds is not None
    assert bounds["x"] + bounds["width"] <= 375


@pytest.mark.django_db
@pytest.mark.parametrize("width", [1920, 375])
def test_bulk_delete_asks_first_and_removes_the_rows(authenticated_page: Page, advisories: list, width: int) -> None:
    page = authenticated_page
    page.set_viewport_size({"width": width, "height": 1080})
    page.goto("/security-advisories/")
    table = page.get_by_role("table", name="Security advisories")
    bar = page.locator("[data-bulk-bar]")
    first = page.get_by_role("checkbox", name="Select Advisory 11 in Acme Gateway")
    second = page.get_by_role("checkbox", name="Select Advisory 10 in Acme Gateway")

    # Ticking a box selects the row; it does not open the advisory the row links to.
    first.click()
    expect(page).to_have_url("/security-advisories/")
    expect(bar).to_contain_text("1 advisory selected")
    second.focus()
    page.keyboard.press("Enter")
    expect(page).to_have_url("/security-advisories/")
    second.check()
    expect(bar).to_contain_text("2 advisories selected")

    bar.get_by_role("button", name="Delete").click()
    dialog = page.get_by_role("alertdialog")
    expect(dialog).to_contain_text("Delete 2 advisories?")
    expect(dialog).to_contain_text("Advisory 11 in Acme Gateway")
    expect(dialog).to_contain_text("Advisory 10 in Acme Gateway")
    expect(dialog).to_contain_text("Published advisories disappear from your Trust Center.")

    dialog.get_by_role("button", name="Delete 2 advisories").click()
    expect(dialog).to_be_hidden()
    expect(table.get_by_text("Advisory 11 in Acme Gateway")).to_have_count(0)
    expect(table.get_by_text("Advisory 10 in Acme Gateway")).to_have_count(0)
    expect(bar).to_be_hidden()
    assert SecurityAdvisory.objects.filter(team=advisories[0].team).count() == 10


@pytest.fixture
def advisory_detail(team_with_business_plan, sample_user, product_factory):  # noqa: F811
    """One advisory carrying everything the detail page renders: a severity, a
    description, a CVE, an affected product and an opening timeline entry."""
    product = product_factory("Acme Gateway")
    result = create_advisory(
        team_with_business_plan,
        sample_user,
        title="Path traversal in the Acme Gateway upload handler",
        severity="high",
        description=(
            "A crafted upload path escapes the storage directory and can overwrite files "
            "the service can write to. Only deployments with uploads enabled are affected."
        ),
        identifier="CVE-2026-0001",
        remediation_status="investigating",
        cvss_score=8.6,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N",
        products=[product],
    )
    yield SecurityAdvisory.objects.get(id=result.value)


@pytest.mark.django_db
@pytest.mark.parametrize("width", [1920, 992, 576, 375])
class TestSecurityAdvisoryDetailSnapshot:
    """One advisory: the clamped header, the timeline with its composer and the
    details sidebar with the affected product and the reference list."""

    def test_security_advisory_detail_snapshot(
        self,
        authenticated_page: Page,
        advisory_detail,
        snapshot,
        width: int,
    ) -> None:
        authenticated_page.goto(f"/security-advisories/{advisory_detail.id}/")
        authenticated_page.wait_for_load_state("networkidle")

        baseline = snapshot.get_or_create_baseline_screenshot(authenticated_page, width=width)
        current = snapshot.take_screenshot(authenticated_page, width=width)

        snapshot.assert_screenshot(baseline.as_posix(), current.as_posix())


@pytest.mark.django_db
@pytest.mark.parametrize("width", [1920, 375])
def test_many_affected_releases_fold_inside_the_sidebar(
    authenticated_page: Page,
    team_with_business_plan,  # noqa: F811
    sample_user,  # noqa: F811
    product_factory,  # noqa: F811
    width: int,
) -> None:
    """Dozens of affected versions once ran off the sidebar as one comma-joined
    line. They now list one per line, fold past five and stay in the column."""
    from sbomify.apps.core.models import Release

    product = product_factory("Acme Gateway")
    releases = [
        Release.objects.create(product=product, name=f"v1.{n}.0", version=f"{n:07x}abcdef{n:02d}") for n in range(24)
    ]
    result = create_advisory(
        team_with_business_plan,
        sample_user,
        title="Many releases",
        products=[product],
        affected_releases=releases,
    )
    page = authenticated_page
    page.set_viewport_size({"width": width, "height": 1080})
    page.goto(f"/security-advisories/{result.value}/")

    releases_list = page.get_by_role("list", name="Affected versions of Acme Gateway")
    items = releases_list.locator("li")
    expect(items).to_have_count(24)
    expect(items.nth(4)).to_be_visible()
    expect(items.nth(5)).to_be_hidden()
    bounds = releases_list.bounding_box()
    assert bounds is not None
    assert bounds["x"] + bounds["width"] <= width

    # A native disclosure: it works without Alpine and the browser exposes
    # its expanded state, so neither is wired up by hand.
    fold = page.locator("details", has=page.get_by_text("Show all 24"))
    fold.get_by_text("Show all 24").click()
    expect(fold).to_have_attribute("open", "")
    expect(items.nth(23)).to_be_visible()
    fold.get_by_text("Show fewer").click()
    expect(items.nth(5)).to_be_hidden()
    expect(fold.get_by_text("Show all 24")).to_be_visible()


@pytest.mark.django_db
@pytest.mark.parametrize("width", [1920, 375])
def test_a_product_status_is_edited_from_its_row(authenticated_page: Page, advisory_detail, width: int) -> None:
    """The dialog is filled from the row it was opened on, its justification
    only appears for "Not affected", and saving lands back on the table."""
    from sbomify.apps.security_advisories.models import AdvisoryProductStatus

    page = authenticated_page
    page.set_viewport_size({"width": width, "height": 1080})
    page.goto(f"/security-advisories/{advisory_detail.id}/")

    table = page.get_by_role("table", name="Product statuses")
    expect(table.get_by_text("Under investigation")).to_be_visible()
    table.get_by_role("button", name="Edit status for Acme Gateway").click()

    dialog = page.locator("#productStatusModal")
    expect(dialog.get_by_label("Status")).to_have_value("in_triage")
    dialog.get_by_label("Status").select_option("not_affected")
    expect(dialog.get_by_label("Why it is not affected")).to_be_visible()
    dialog.get_by_label("Status").select_option("resolved")
    expect(dialog.get_by_label("Why it is not affected")).to_be_hidden()
    dialog.get_by_label("Fixed in version").fill("2.4.1")
    dialog.get_by_label("What users should do").fill("Upgrade to 2.4.1.")
    page.get_by_role("button", name="Save status").click()

    expect(table.get_by_text("Fixed", exact=True)).to_be_visible()
    expect(table.get_by_text("Upgrade to 2.4.1.")).to_be_visible()
    row = AdvisoryProductStatus.objects.get(vulnerability__advisory=advisory_detail)
    assert (row.status, row.recommended_version) == ("resolved", "2.4.1")


@pytest.mark.django_db
def test_a_missed_product_is_added_with_its_releases(authenticated_page: Page, advisory_detail) -> None:
    """The dialog fetches the picked product's releases rather than shipping every release with the page."""
    from sbomify.apps.core.models import Product, Release

    late = Product.objects.create(name="Acme CLI", team=advisory_detail.team)
    Release.objects.create(product=late, name="v3.1.0", version="v3.1.0")
    page = authenticated_page
    page.goto(f"/security-advisories/{advisory_detail.id}/")

    page.get_by_role("button", name="Add product").first.click()
    dialog = page.locator("#addAdvisoryProductModal")
    dialog.get_by_label("Product").select_option(label="Acme CLI")
    dialog.get_by_label("v3.1.0").check()
    dialog.page.get_by_role("button", name="Add product").last.click()

    table = page.get_by_role("table", name="Product statuses")
    expect(table.get_by_text("Acme CLI")).to_be_visible()
    link = advisory_detail.products.get(product=late)
    assert link.statuses.get().version_ranges.get().last_affected == "v3.1.0"


@pytest.mark.django_db
@pytest.mark.parametrize("width", [1920, 992, 576, 375])
class TestSecurityAdvisoryNewSnapshot:
    """The new advisory form. The product_details fixture gives the affected
    products picker a product with three versions, so both panes have rows."""

    def test_security_advisory_new_snapshot(
        self,
        authenticated_page: Page,
        product_details,  # noqa: F811
        snapshot,
        width: int,
    ) -> None:
        authenticated_page.goto("/security-advisories/new/")
        authenticated_page.wait_for_load_state("networkidle")

        baseline = snapshot.get_or_create_baseline_screenshot(authenticated_page, width=width)
        current = snapshot.take_screenshot(authenticated_page, width=width)

        snapshot.assert_screenshot(baseline.as_posix(), current.as_posix())


@pytest.mark.django_db
def test_empty_preview_returns_to_write_and_matches_saved_markdown(authenticated_page: Page, advisory_detail):
    page = authenticated_page
    page.goto(f"/security-advisories/{advisory_detail.id}/")
    page.wait_for_load_state("networkidle")
    page.bring_to_front()
    page.get_by_text("Open editor", exact=True).click()
    editor = page.locator("#timelineEditorForm")
    preview = editor.get_by_text("Preview", exact=True)
    note = editor.locator("#timelineEditorNote")
    submit = page.locator('button[form="timelineEditorForm"]')
    preview.click()
    expect(editor.get_by_text("Nothing to preview.")).to_be_visible()
    submit.click()
    expect(note).to_be_focused()
    note.fill("Initial draft")
    preview.click()
    expect(editor.get_by_text("Initial draft", exact=True)).to_be_visible()
    page.keyboard.press("Escape")
    page.locator("#composerNote").fill("Revised draft")
    page.get_by_text("Open editor", exact=True).click()
    expect(note).to_be_visible()
    expect(note).to_have_value("Revised draft")
    heading = "Mitigation verified"
    note.fill(f"    # {heading}   ")
    preview.click()
    expect(editor.locator("strong").filter(has_text=heading)).to_be_visible()
    submit.click()
    expect(editor).to_be_hidden()
    expect(page.locator("strong").filter(has_text=heading)).to_be_visible()
