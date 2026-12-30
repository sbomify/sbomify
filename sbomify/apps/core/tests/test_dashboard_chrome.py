"""The shared chrome must follow live capabilities and keep working links."""

import json
import re

import pytest
from django.test import Client
from django.urls import reverse
from pytest_mock import MockerFixture

from sbomify.apps.core.models import User
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.teams.models import Member, Workspace

pytestmark = pytest.mark.django_db


def test_chrome_reflects_demotion_without_waiting_for_fragment_cache(
    client: Client, sample_user: User, sample_team_with_owner_member: Member, mocker: MockerFixture
) -> None:
    member = sample_team_with_owner_member
    workspace = member.team
    setup_authenticated_client_session(client, workspace, sample_user)
    session = client.session
    session["current_workspace"]["has_completed_wizard"] = True
    session.save()
    mocker.patch("sbomify.apps.billing.config.needs_plan_selection", return_value=False)

    owner_page = client.get(reverse("core:dashboard"))
    assert owner_page.status_code == 200
    assert b'aria-label="Compliance"' in owner_page.content
    assert b'aria-label="Plugins"' in owner_page.content
    assert b"Set up your first repository" in owner_page.content
    assert reverse("core:component_new").encode() in owner_page.content
    owner_suggestions = re.search(
        rb'<script id="navbar-search-suggestions" type="application/json">(.*?)</script>', owner_page.content
    )
    assert owner_suggestions
    assert "api key" in {item.get("query") for item in json.loads(owner_suggestions[1])}

    member.role = "member"
    member.save(update_fields=["role"])
    contributor_page = client.get(reverse("core:dashboard"))
    assert contributor_page.status_code == 200
    assert b'aria-label="Compliance"' not in contributor_page.content
    assert b'aria-label="Plugins"' not in contributor_page.content
    assert b"Set up your first repository" in contributor_page.content
    assert reverse("core:component_new").encode() in contributor_page.content
    assert b'aria-current="page"' in contributor_page.content
    assert b"<c-" not in contributor_page.content
    member_suggestions = re.search(
        rb'<script id="navbar-search-suggestions" type="application/json">(.*?)</script>', contributor_page.content
    )
    assert member_suggestions
    # Every internal role may open the API tokens tab, so a member keeps that example.
    assert "api key" in {item.get("query") for item in json.loads(member_suggestions[1])}

    member.role = "operator"
    member.save(update_fields=["role"])
    operator_page = client.get(reverse("core:dashboard"))
    assert operator_page.status_code == 200
    operator_suggestions = re.search(
        rb'<script id="navbar-search-suggestions" type="application/json">(.*?)</script>', operator_page.content
    )
    assert operator_suggestions
    assert "new release" not in {item.get("query") for item in json.loads(operator_suggestions[1])}

    member.role = "guest"
    member.save(update_fields=["role"])
    guest_page = client.get(reverse("core:dashboard"))
    assert guest_page.status_code == 302
    assert guest_page.url != reverse("core:dashboard")


@pytest.mark.parametrize(
    ("path", "label"),
    [
        ("/products/", "Products"),
        ("/components/", "Components"),
        ("/releases/", "Products"),
    ],
)
@pytest.mark.parametrize("partial", [False, True])
def test_inventory_navigation_tracks_selected_view(
    client: Client, sample_user: User, sample_team_with_owner_member: Member, path: str, label: str, partial: bool
) -> None:
    setup_authenticated_client_session(client, sample_team_with_owner_member.team, sample_user)
    headers = {"HX-Target": "inventory-content", "HX-Request": "true"} if partial else {}
    response = client.get(path, headers=headers)
    assert response.status_code == 200
    nav = re.search(r'(<div\s+id="inventory-navigation"[^>]*>)(.*?)</div>', response.content.decode(), re.DOTALL)
    assert nav is not None
    links = re.findall(r"<a\s[^>]*>", nav[2])
    assert [re.search(r'aria-label="([^"]+)"', link)[1] for link in links] == ["Products", "Components"]
    current = [link for link in links if 'aria-current="page"' in link]
    assert len(current) == 1
    assert f'aria-label="{label}"' in current[0]
    assert ('hx-swap-oob="outerHTML"' in nav[1]) is partial


def test_cryptography_is_reachable_from_the_rail(
    client: Client, sample_user: User, sample_team_with_owner_member: Member, mocker: MockerFixture
) -> None:
    """The workspace crypto page lost its only entry point in the prototype
    migration: the Overview quick-actions tile that used to link to it was
    replaced by a creation-only strip, and nothing took its place. The page
    kept working, so only a link check catches it."""
    member = sample_team_with_owner_member
    workspace = member.team
    setup_authenticated_client_session(client, workspace, sample_user)
    session = client.session
    session["current_workspace"]["has_completed_wizard"] = True
    session.save()
    mocker.patch("sbomify.apps.billing.config.needs_plan_selection", return_value=False)

    destination = reverse("sboms:workspace_crypto", args=[workspace.key]).encode()

    owner_page = client.get(reverse("core:dashboard"))
    assert owner_page.status_code == 200
    assert b'aria-label="Cryptography"' in owner_page.content
    assert destination in owner_page.content

    # WorkspaceCryptoView admits every role but guest, so a contributor keeps it.
    member.role = "member"
    member.save(update_fields=["role"])
    contributor_page = client.get(reverse("core:dashboard"))
    assert contributor_page.status_code == 200
    assert b'aria-label="Cryptography"' in contributor_page.content
    assert destination in contributor_page.content


def test_trends_page_hands_its_filters_to_the_fragment_it_fetches(
    client: Client, sample_user: User, sample_team_with_owner_member: Member, mocker: MockerFixture
) -> None:
    """A bookmarked or shared Trends link opened on the defaults.

    The page fetches its own content, so a filter in the address bar has to
    travel with that fetch. The chart view is not one of them: only the browser
    reads that, and sending it would mean the server rendered it too.
    """
    workspace = sample_team_with_owner_member.team
    setup_authenticated_client_session(client, workspace, sample_user)
    session = client.session
    session["current_workspace"]["has_completed_wizard"] = True
    session.save()
    mocker.patch("sbomify.apps.billing.config.needs_plan_selection", return_value=False)
    fragment = reverse("vulnerability_scanning:vulnerability_trends")

    bare = client.get(reverse("core:dashboard_trends"))
    assert f'hx-get="{fragment}?show_product_filter=true"'.encode() in bare.content

    filtered = client.get(
        reverse("core:dashboard_trends"),
        {"days": "7", "release_id": "", "chart": "severity", "not_a_filter": "x"},
    )
    assert filtered.status_code == 200
    hx_get = re.search(rb'hx-get="([^"]+)"', filtered.content)
    assert hx_get
    assert hx_get[1].decode() == f"{fragment}?show_product_filter=true&amp;release_id=&amp;days=7"


def test_sidebar_links_point_at_the_workspace_the_page_is_about(
    client: Client, sample_user: User, sample_team_with_owner_member: Member, mocker: MockerFixture
) -> None:
    """The capability flags describe the URL's workspace, so the links have to go there too.

    Built from the session's workspace, they sent an operator on another
    workspace's page to links its flags were never checked against.
    """
    from sbomify.apps.teams.models import Workspace

    other = Workspace.objects.create(name="Other workspace")
    Member.objects.create(team=other, user=sample_user, role="operator")
    setup_authenticated_client_session(client, sample_team_with_owner_member.team, sample_user)
    session = client.session
    session["current_workspace"]["has_completed_wizard"] = True
    session.save()
    mocker.patch("sbomify.apps.billing.config.needs_plan_selection", return_value=False)

    page = client.get(reverse("vulnerability_scanning:vulnerability_scans", kwargs={"workspace_key": other.key}))

    assert page.status_code == 200
    sidebar = re.search(r'<aside id="sidebar".*?</aside>', page.content.decode(), re.S)
    assert sidebar
    for url in (
        reverse("vulnerability_scanning:vulnerability_scans", kwargs={"workspace_key": other.key}),
        reverse("sboms:workspace_crypto", kwargs={"workspace_key": other.key}),
        reverse("workspaces:team_settings_tab", kwargs={"workspace_key": other.key, "tab": "tokens"}),
        reverse("workspaces:team_settings", kwargs={"workspace_key": other.key}),
    ):
        assert f'href="{url}"' in sidebar[0], url
        # The switcher lists the session's workspace as current; only these links must not.
        assert f'href="{url.replace(other.key, sample_team_with_owner_member.team.key)}"' not in sidebar[0], url


def test_the_overview_metric_labels_are_not_second_person(
    client: Client, sample_user: User, sample_team_with_owner_member: Member, mocker: MockerFixture
) -> None:
    """Three of the four metric labels never addressed the reader; the fourth did.

    Asserted on the page rather than on the gallery, because the gallery copy
    was already right while the page's own card had quietly gone back to the
    old wording in a merge.
    """
    from sbomify.apps.core.models import Component
    from sbomify.apps.sboms.models import SBOM

    workspace = sample_team_with_owner_member.team
    # The metric cards only render once the workspace holds an artifact;
    # before that the page is repository setup and has no labels to check.
    component = Component.objects.create(name="Example component", team=workspace, component_type="bom")
    SBOM.objects.create(name="example.json", component=component, format="cyclonedx")
    setup_authenticated_client_session(client, workspace, sample_user)
    session = client.session
    session["current_workspace"]["has_completed_wizard"] = True
    session.save()
    mocker.patch("sbomify.apps.billing.config.needs_plan_selection", return_value=False)

    page = client.get(reverse("core:dashboard"))

    assert page.status_code == 200
    assert b"Past patch SLA" in page.content
    assert b"Past your patch SLA" not in page.content


def test_only_those_who_can_write_advisories_are_offered_one(
    client: Client, sample_user: User, sample_team_with_owner_member: Member, mocker: MockerFixture
) -> None:
    """Writing an advisory takes ADMINISTER. A member offered the link landed on a 404."""
    from sbomify.apps.core.models import Product

    member = sample_team_with_owner_member
    workspace = member.team
    Product.objects.create(team=workspace, name="Advisory target")
    setup_authenticated_client_session(client, workspace, sample_user)
    session = client.session
    session["current_workspace"]["has_completed_wizard"] = True
    session.save()
    mocker.patch("sbomify.apps.billing.config.needs_plan_selection", return_value=False)
    new_advisory = reverse("core:security_advisory_new").encode()

    for role, offered in (("owner", True), ("admin", True), ("member", False)):
        member.role = role
        member.save(update_fields=["role"])
        for page in (reverse("core:dashboard"), reverse("core:products_dashboard")):
            response = client.get(page)
            assert response.status_code == 200
            assert (new_advisory in response.content) is offered, f"{role} on {page}"


def test_an_open_browser_of_a_deactivated_account_is_asked_to_sign_in(
    client: Client, sample_user: User, sample_team_with_owner_member: Member
) -> None:
    setup_authenticated_client_session(client, sample_team_with_owner_member.team, sample_user)
    sample_user.is_active = False
    sample_user.save(update_fields=["is_active"])

    response = client.get(reverse("core:dashboard"))

    assert response.status_code == 302
    assert "/login/" in response["Location"]


def test_a_removed_member_is_moved_to_another_workspace_of_theirs(
    client: Client, sample_user: User, sample_team_with_owner_member: Member
) -> None:
    other = Workspace.objects.create(name="Still a member")
    Member.objects.create(team=other, user=sample_user, role="member")
    setup_authenticated_client_session(client, sample_team_with_owner_member.team, sample_user)
    Member.objects.filter(pk=sample_team_with_owner_member.pk).delete()

    response = client.get(reverse("core:dashboard"))

    assert response.status_code == 302
    assert response["Location"] == reverse("core:dashboard")
    assert client.session["current_workspace"]["key"] == other.key
