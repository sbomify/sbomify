"""The API answers a reader from outside a workspace with what the public pages show.

The public pages show the checks an SBOM passes and never a vulnerability scan. The
assessment and badge routes answer without a sign-in too, so they keep to the same
rule, and those who may read the component's results still get all of them.
"""

from datetime import timedelta
from typing import Any

import pytest
from django.contrib.auth import get_user_model
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from sbomify.apps.access_tokens.models import AccessToken
from sbomify.apps.access_tokens.utils import TOKEN_TYPE_OIDC, create_personal_access_token
from sbomify.apps.core.authz import SCOPE_PRESETS
from sbomify.apps.core.models import Component, Product, Release
from sbomify.apps.core.tests.shared_fixtures import get_api_headers, register_plugin, setup_authenticated_client_session
from sbomify.apps.documents.access_models import AccessRequest
from sbomify.apps.documents.models import Document
from sbomify.apps.oidc.models import OIDCBinding
from sbomify.apps.oidc.services import provision_bot_user_for_binding
from sbomify.apps.plugins.models import AssessmentRun
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.teams.models import Member, Workspace

pytestmark = pytest.mark.django_db

EVERY_PLUGIN = {"osv", "ntia", "bsi", "fda"}


@pytest.fixture
def team():
    return Workspace.objects.create(name="Publisher", is_public=True, billing_plan="business")


def _user(name: str, team: Workspace | None = None, role: str = "") -> Any:
    user = get_user_model().objects.create_user(username=name, email=f"{name}@example.com")
    if team is not None:
        Member.objects.create(team=team, user=user, role=role)
    return user


def _client(user: Any = None) -> Client:
    client = Client()
    if user is not None:
        client.force_login(user)
    return client


def _run(sbom: SBOM, plugin: str, category: str, summary: dict[str, Any], **fields: Any) -> AssessmentRun:
    register_plugin(plugin, category)
    return AssessmentRun.objects.create(
        sbom=sbom,
        plugin_name=plugin,
        plugin_version="1.0.0",
        category=category,
        run_reason="on_upload",
        status=fields.pop("status", "completed"),
        result={
            "plugin_name": plugin,
            "plugin_version": "1.0.0",
            "category": category,
            "assessed_at": "2026-07-01T00:00:00Z",
            "summary": {"total_findings": 1, "fail_count": 0, "error_count": 0, **summary},
            "findings": [{"id": f"{plugin}-finding", "title": "t", "description": "secret note"}],
            "metadata": {"standard_name": plugin.upper(), "file_path": "/tmp/secret"},
        },
        **fields,
    )


def _assessed_sbom(team: Workspace, visibility: str) -> SBOM:
    """An SBOM with an open vulnerability, one check passed, one failed now, one that never ran."""
    component = Component.objects.create(name="app", team=team, visibility=visibility, component_type="bom")
    sbom = SBOM.objects.create(
        name="app", version="1.0", format="cyclonedx", format_version="1.6", sbom_filename="a.json", component=component
    )
    _run(sbom, "osv", "security", {"by_severity": {"critical": 1}})
    passed = _run(sbom, "ntia", "compliance", {"pass_count": 1}, error_message="secret first attempt")
    _run(sbom, "bsi", "compliance", {"pass_count": 1})
    _run(sbom, "bsi", "compliance", {"pass_count": 0, "fail_count": 1})
    _run(sbom, "fda", "compliance", {}, status="failed", error_message="secret host refused")
    product = Product.objects.create(name="secret product", team=team, is_public=False)
    passed.releases.add(Release.objects.create(name="secret release", product=product))
    return sbom


def _plugins(client: Client, sbom: SBOM, **headers: str) -> set[str]:
    """The plugins the assessment route names, which the badge must name too."""
    full = client.get(f"/api/v1/plugins/assessments/{sbom.id}", **headers)
    badge = client.get(f"/api/v1/plugins/assessments/{sbom.id}/badge", **headers)
    assert (full.status_code, badge.status_code) == (200, 200)
    named = {run["plugin_name"] for run in full.json()["latest_runs"]}
    assert {plugin["name"] for plugin in badge.json()["plugins"]} == named
    assert badge.json()["total_assessments"] == len(named)
    return named


@pytest.mark.parametrize("signed_in", [False, True])
def test_a_public_component_shows_an_outsider_the_checks_it_passed(team, signed_in):
    sbom = _assessed_sbom(team, Component.Visibility.PUBLIC)
    client = _client(_user("outsider", Workspace.objects.create(name="Elsewhere"), "owner") if signed_in else None)

    assert _plugins(client, sbom) == {"ntia"}

    answer = client.get(f"/api/v1/plugins/assessments/{sbom.id}")
    assert "secret" not in answer.content.decode()
    data = answer.json()
    assert data["status_summary"]["overall_status"] == "all_pass"
    assert data["status_summary"]["total_assessments"] == 1
    # The pass the BSI check held before it failed is not listed either.
    assert [run["plugin_name"] for run in data["all_runs"]] == ["ntia"]
    assert data["all_runs_total"] == 1
    run = data["latest_runs"][0]
    assert run["result"]["summary"]["pass_count"] == 1
    assert run["result"]["findings"] == []
    assert run["result"]["metadata"] == {"standard_name": "NTIA"}
    assert (run["release_ids"], run["release_names"], run["error_message"]) == ([], [], None)


def test_the_answer_keeps_its_shape_for_an_outsider(team):
    sbom = _assessed_sbom(team, Component.Visibility.PUBLIC)
    path = f"/api/v1/plugins/assessments/{sbom.id}"

    member, outsider = (client.get(path).json() for client in (_client(_user("m", team, "member")), Client()))

    assert member.keys() == outsider.keys()
    assert member["status_summary"].keys() == outsider["status_summary"].keys()
    seen = next(run for run in member["latest_runs"] if run["plugin_name"] == "ntia")
    assert seen.keys() == outsider["latest_runs"][0].keys()
    assert seen["result"].keys() == outsider["latest_runs"][0]["result"].keys()


def test_the_history_knobs_hold_for_an_outsider(team):
    sbom = _assessed_sbom(team, Component.Visibility.PUBLIC)
    path = f"/api/v1/plugins/assessments/{sbom.id}"

    for query in ({"include_history": "false"}, {"history_limit": "0"}):
        data = Client().get(path, query).json()
        assert (len(data["latest_runs"]), data["all_runs"], data["all_runs_total"]) == (1, [], 1)


def test_a_result_with_odd_metadata_still_answers(team):
    sbom = _assessed_sbom(team, Component.Visibility.PUBLIC)
    run = AssessmentRun.objects.get(sbom=sbom, plugin_name="ntia")
    run.result = {**run.result, "metadata": ["not", "a", "mapping"]}
    run.save()

    assert Client().get(f"/api/v1/plugins/assessments/{sbom.id}").status_code == 200


@pytest.mark.parametrize("visibility", [Component.Visibility.PUBLIC, Component.Visibility.GATED])
@pytest.mark.parametrize("role", ["owner", "admin", "member", "operator"])
def test_everyone_in_the_workspace_still_reads_every_result(team, role, visibility):
    sbom = _assessed_sbom(team, visibility)
    client = _client(_user("insider", team, role))

    assert _plugins(client, sbom) == EVERY_PLUGIN
    data = client.get(f"/api/v1/plugins/assessments/{sbom.id}").json()
    assert data["all_runs_total"] == 5
    osv = next(run for run in data["latest_runs"] if run["plugin_name"] == "osv")
    assert osv["result"]["findings"][0]["description"] == "secret note"


@pytest.mark.parametrize("scopes", [None, SCOPE_PRESETS["read_only"]])
def test_a_token_that_may_read_still_reads_every_result(team, scopes):
    sbom = _assessed_sbom(team, Component.Visibility.PUBLIC)
    user = _user("ci", team, "member")
    token = AccessToken.objects.create(
        user=user, encoded_token=create_personal_access_token(user), description="ci", scopes=scopes
    )

    assert _plugins(Client(), sbom, **get_api_headers(token)) == EVERY_PLUGIN


def _publisher_headers(component: Component) -> dict[str, str]:
    """The headers of a CI job that publishes to the component with its short-lived token."""
    binding = OIDCBinding.objects.create(component=component, repository="acme/widget")
    bot = provision_bot_user_for_binding(binding)
    binding.bot_user = bot
    binding.save(update_fields=["bot_user"])
    expires_at = timezone.now() + timedelta(minutes=15)
    encoded = create_personal_access_token(bot, expires_at=expires_at.timestamp(), token_type=TOKEN_TYPE_OIDC)
    token = AccessToken.objects.create(
        user=bot, team=component.team, encoded_token=encoded, token_type=TOKEN_TYPE_OIDC, expires_at=expires_at
    )
    return get_api_headers(token)


def test_a_trusted_publisher_still_reads_every_result_of_its_own_component(team):
    """A pipeline that gates on the badge must not turn green because the failures were left out."""
    sbom = _assessed_sbom(team, Component.Visibility.PUBLIC)
    headers = _publisher_headers(sbom.component)

    assert _plugins(Client(), sbom, **headers) == EVERY_PLUGIN
    badge = Client().get(f"/api/v1/plugins/assessments/{sbom.id}/badge", **headers).json()
    assert badge["overall_status"] == "has_failures"


def test_a_trusted_publisher_is_an_outsider_on_any_other_component(team):
    sbom = _assessed_sbom(team, Component.Visibility.PUBLIC)
    other = Component.objects.create(name="other", team=team, visibility=Component.Visibility.PUBLIC)

    assert _plugins(Client(), sbom, **_publisher_headers(other)) == {"ntia"}


def test_a_trusted_publisher_of_a_component_that_changed_workspace_is_an_outsider(team):
    sbom = _assessed_sbom(team, Component.Visibility.PUBLIC)
    headers = _publisher_headers(sbom.component)
    Component.objects.filter(pk=sbom.component_id).update(team=Workspace.objects.create(name="New owner"))

    assert _plugins(Client(), sbom, **headers) == {"ntia"}


def test_an_approved_guest_of_a_gated_component_still_reads_every_result(team):
    sbom = _assessed_sbom(team, Component.Visibility.GATED)
    guest = _user("guest", team, "guest")
    AccessRequest.objects.create(team=team, user=guest, status=AccessRequest.Status.APPROVED)

    assert _plugins(_client(guest), sbom) == EVERY_PLUGIN


@pytest.mark.parametrize("visibility", [Component.Visibility.GATED, Component.Visibility.PRIVATE])
def test_a_component_that_is_not_public_shows_an_outsider_nothing(team, visibility):
    assert _plugins(Client(), _assessed_sbom(team, visibility)) == set()


@pytest.mark.parametrize(("role", "status"), [("", 404), ("member", 200)])
def test_the_findings_of_a_run_open_for_the_workspace_only(team, role, status):
    sbom = _assessed_sbom(team, Component.Visibility.PUBLIC)
    client = _client(_user("reader", team if role else None, role))
    run = AssessmentRun.objects.get(sbom=sbom, plugin_name="osv")

    response = client.get(reverse("plugins:assessment_run_findings", args=[run.id]), HTTP_HX_REQUEST="true")

    assert response.status_code == status


def test_the_internal_artifact_page_is_the_public_one_for_an_outsider(team):
    sbom = _assessed_sbom(team, Component.Visibility.PUBLIC)
    url = reverse("core:component_item", args=[sbom.component_id, "sboms", sbom.id])
    insider = _user("insider", team, "member")
    member = Client()
    setup_authenticated_client_session(member, team, insider)

    seen = _client(_user("outsider")).get(url)
    own = member.get(url)

    assert (seen.status_code, own.status_code) == (200, 200)
    assert "core/component_item_public.html.j2" in [template.name for template in seen.templates]
    assert "core/component_item_public.html.j2" not in [template.name for template in own.templates]
    assert "osv-finding" not in seen.content.decode()


@pytest.mark.parametrize("item_type", ["sboms", "documents"])
def test_the_internal_artifact_page_opens_only_what_the_component_in_its_address_holds(team, item_type):
    """It asks who the reader is on that component, which says nothing about an artifact of another one."""
    sbom = _assessed_sbom(team, Component.Visibility.PUBLIC)
    document = Document.objects.create(name="manual", component=sbom.component, document_filename="m.pdf")
    item_id = sbom.id if item_type == "sboms" else document.id
    mine = Workspace.objects.create(name="Mine")
    reader, client = _user("reader", mine, "owner"), Client()
    setup_authenticated_client_session(client, mine, reader)
    own = Component.objects.create(name="own", team=mine)

    assert client.get(reverse("core:component_item", args=[own.id, item_type, item_id])).status_code == 404

    Member.objects.create(team=team, user=reader, role="member")
    assert client.get(reverse("core:component_item", args=[sbom.component_id, item_type, item_id])).status_code == 200
