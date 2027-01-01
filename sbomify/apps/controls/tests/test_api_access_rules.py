"""Who may call each controls endpoint, and that no id from another workspace is accepted."""

from __future__ import annotations

import json

import pytest
from django.test import Client

from sbomify.apps.access_tokens.models import AccessToken
from sbomify.apps.access_tokens.utils import create_personal_access_token
from sbomify.apps.controls.models import (
    Control,
    ControlCatalog,
    ControlEvidence,
    ControlMapping,
    ControlStatus,
    ControlStatusLog,
)
from sbomify.apps.core.authz import SCOPE_PRESETS
from sbomify.apps.core.models import Component, Product
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.core.utils import number_to_random_token
from sbomify.apps.plugins.models import AssessmentRun
from sbomify.apps.plugins.sdk.enums import RunStatus
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.teams.models import Member, Workspace

pytestmark = pytest.mark.django_db

OSCAL = {
    "catalog": {
        "metadata": {"title": "Imported", "version": "1.0"},
        "groups": [{"title": "Access", "controls": [{"id": "ac-1", "title": "Policy"}]}],
    }
}
MAPPING = {"source_control_id": "<control>", "target_control_id": "<other_control>", "relation_type": "related"}

READS = [
    "/catalogs/",
    "/catalogs/<catalog>/",
    "/catalogs/<catalog>/controls/",
    "/catalogs/<catalog>/export/csv",
    "/catalogs/<catalog>/export/summary-csv",
    "/controls/<control>/mappings/",
    "/controls/<control>/evidence/",
    "/automation/mappings/",
]
WRITES = [
    ("post", "/catalogs/activate/", {"catalog_name": "soc2-type2"}),
    ("post", "/catalogs/import-oscal/", OSCAL),
    ("patch", "/catalogs/<catalog>/", {"is_active": False}),
    ("delete", "/catalogs/<catalog>/", None),
    ("put", "/controls/<control>/status/", {"status": "compliant"}),
    ("post", "/status/bulk/", {"items": [{"control_id": "<control>", "status": "compliant"}]}),
    ("post", "/mappings/", MAPPING),
    ("post", "/mappings/bulk/", {"items": [MAPPING]}),
    ("post", "/controls/<control>/evidence/", {"evidence_type": "note", "title": "Reviewed"}),
    ("delete", "/evidence/<evidence>/", None),
    ("post", "/automation/sync/", None),
]
ENDPOINTS = [("get", path, None) for path in READS] + WRITES


def _framework(team: Workspace) -> dict[str, str]:
    """Two frameworks of ``team``, a control in each and one piece of evidence, as the ids a request names.

    A passing scan proves both controls, so that an automation sync has something to change.
    """
    control, other_control = (
        Control.objects.create(
            catalog=ControlCatalog.objects.create(team=team, name=name, version="1"),
            group="Security",
            control_id="CC6.8",
            title="Control",
        )
        for name in ("First", "Second")
    )
    status = ControlStatus.objects.create(control=control)
    evidence = ControlEvidence.objects.create(control_status=status, evidence_type="note", title="Note")
    product = Product.objects.create(team=team, name="Product")
    component = Component.objects.create(team=team, name="Component")
    AssessmentRun.objects.create(
        sbom=SBOM.objects.create(component=component, name="sbom"),
        plugin_name="osv",
        status=RunStatus.COMPLETED.value,
        result={"summary": {"by_severity": {}}},
    )
    return {
        "<catalog>": control.catalog_id,
        "<control>": control.id,
        "<other_control>": other_control.id,
        "<evidence>": evidence.id,
        "<product>": product.id,
    }


@pytest.fixture
def ids(sample_team):
    return _framework(sample_team)


@pytest.fixture
def foreign_ids():
    return _framework(Workspace.objects.create(name="Another workspace", key="another-workspace"))


@pytest.fixture
def token_for(sample_team, guest_user):
    """A token of a user who holds ``role`` in the workspace, or no role in any when it is None."""

    def make(role: str | None, scopes: list[str] | None = None) -> str:
        if role:
            Member.objects.create(team=sample_team, user=guest_user, role=role, is_default_team=True)
        token = create_personal_access_token(guest_user)
        AccessToken.objects.create(user=guest_user, encoded_token=token, description="t", scopes=scopes)
        return token

    return make


def _call(endpoint, ids, token=None):
    method, path, body = endpoint
    body = json.dumps(body) if body is not None else ""
    for name, value in ids.items():
        path, body = path.replace(name, value), body.replace(name, value)
    headers = {"HTTP_AUTHORIZATION": f"Bearer {token}"} if token else {}
    return getattr(Client(), method)(
        f"/api/v1/controls{path}",
        **({} if method == "get" else {"data": body}),
        content_type="application/json",
        **headers,
    )


def _answers(endpoints, ids, token=None) -> dict[str, tuple[int, str]]:
    """Status and detail of every endpoint, so one failure names each endpoint that answered differently."""
    answers = {}
    for endpoint in endpoints:
        response = _call(endpoint, ids, token)
        answers[f"{endpoint[0]} {endpoint[1]}"] = (response.status_code, response.json()["detail"])
    return answers


def _stored() -> dict[str, list[dict]]:
    models = (ControlCatalog, Control, ControlStatus, ControlStatusLog, ControlMapping, ControlEvidence)
    return {model.__name__: list(model.objects.order_by("pk").values()) for model in models}


def _everywhere(endpoints, status: int, detail: str) -> dict[str, tuple[int, str]]:
    return {f"{method} {path}": (status, detail) for method, path, _ in endpoints}


def test_every_endpoint_needs_a_login(ids):
    before = _stored()

    assert _answers(ENDPOINTS, ids) == _everywhere(ENDPOINTS, 401, "Unauthorized")
    assert _stored() == before


def test_a_user_without_a_workspace_is_refused_everywhere(ids, token_for):
    before = _stored()

    answers = _answers(ENDPOINTS, ids, token_for(None))

    assert answers == _everywhere(ENDPOINTS, 403, "No current workspace")
    assert _stored() == before


def test_a_session_on_a_deleted_workspace_is_told_it_is_gone(sample_user):
    gone = Workspace.objects.create(name="Short lived")
    gone.key = number_to_random_token(gone.pk)
    gone.save()
    Member.objects.create(team=gone, user=sample_user, role="owner")
    client = Client()
    setup_authenticated_client_session(client, gone, sample_user)
    gone.delete()

    response = client.get("/api/v1/controls/catalogs/")

    assert (response.status_code, response.json()["detail"]) == (404, "Workspace not found")


def test_a_guest_reads_nothing(ids, token_for):
    """A guest is a Trust Center visitor. Internal answers and notes are not for them."""
    reads = [endpoint for endpoint in ENDPOINTS if endpoint[0] == "get"]

    assert _answers(reads, ids, token_for("guest")) == _everywhere(reads, 403, "Forbidden")


@pytest.mark.parametrize("path", READS)
def test_a_member_reads_everything(path, ids, token_for):
    assert _call(("get", path, None), ids, token_for("member")).status_code == 200


@pytest.mark.parametrize(
    ("role", "scopes", "detail"),
    [
        ("guest", None, "Only workspace owners and admins can perform this action"),
        ("member", None, "Only workspace owners and admins can perform this action"),
        ("owner", SCOPE_PRESETS["read_only"], "This API token's scope does not allow changing controls"),
    ],
    ids=["guest", "member", "owner with a read-only token"],
)
def test_a_caller_who_may_not_manage_controls_changes_nothing(role, scopes, detail, ids, token_for):
    before = _stored()

    assert _answers(WRITES, ids, token_for(role, scopes)) == _everywhere(WRITES, 403, detail)
    assert _stored() == before


@pytest.mark.parametrize("endpoint", WRITES, ids=lambda endpoint: f"{endpoint[0]} {endpoint[1]}")
def test_an_admin_may_make_every_change(endpoint, ids, token_for):
    before = _stored()

    response = _call(endpoint, ids, token_for("admin"))

    assert response.status_code in (200, 201, 204), response.content
    assert _stored() != before


@pytest.mark.parametrize(
    ("endpoint", "detail"),
    [
        (("get", "/catalogs/<catalog>/", None), "Catalog not found"),
        (("get", "/catalogs/<catalog>/controls/", None), "Catalog not found"),
        (("get", "/catalogs/<catalog>/export/csv", None), "Catalog not found"),
        (("get", "/catalogs/<catalog>/export/summary-csv", None), "Catalog not found"),
        (("patch", "/catalogs/<catalog>/", {"is_active": False}), "Catalog not found"),
        (("delete", "/catalogs/<catalog>/", None), "Catalog not found"),
        (("get", "/controls/<control>/mappings/", None), "Control not found"),
        (("get", "/controls/<control>/evidence/", None), "Control not found"),
        (("put", "/controls/<control>/status/", {"status": "compliant"}), "Control not found"),
        (("post", "/controls/<control>/evidence/", {"evidence_type": "note", "title": "x"}), "Control not found"),
        (("delete", "/evidence/<evidence>/", None), "Evidence not found"),
        (("post", "/mappings/", MAPPING), "Source control not found"),
    ],
    ids=lambda value: f"{value[0]} {value[1]}" if isinstance(value, tuple) else None,
)
def test_an_id_from_another_workspace_is_not_found(endpoint, detail, foreign_ids, token_for):
    before = _stored()

    response = _call(endpoint, foreign_ids, token_for("owner"))

    assert (response.status_code, response.json()["detail"]) == (404, detail)
    assert _stored() == before


@pytest.mark.parametrize(
    ("endpoint", "detail"),
    [
        (("get", "/catalogs/<catalog>/controls/?product_id=<product>", None), "Product not found"),
        (("get", "/catalogs/<catalog>/export/csv?product_id=<product>", None), "Product not found"),
        (
            ("put", "/controls/<control>/status/", {"status": "compliant", "product_id": "<product>"}),
            "Product not found",
        ),
        (("post", "/mappings/", MAPPING), "Target control not found"),
    ],
    ids=["list", "export", "status", "mapping"],
)
def test_the_second_id_of_a_request_has_to_be_of_the_workspace_too(endpoint, detail, ids, foreign_ids, token_for):
    """The first id is the caller's own, so only the check of the second one can refuse."""
    mixed = ids | {name: foreign_ids[name] for name in ("<product>", "<other_control>")}
    before = _stored()

    response = _call(endpoint, mixed, token_for("owner"))

    assert (response.status_code, response.json()["detail"]) == (404, detail)
    assert _stored() == before


@pytest.mark.parametrize("foreign", ["<control>", "<product>"])
def test_a_bulk_update_with_one_foreign_id_saves_nothing(foreign, ids, foreign_ids, token_for):
    own = {"control_id": ids["<control>"], "status": "compliant"}
    wrong = {"control_id": ids["<other_control>"], "status": "compliant", "product_id": ids["<product>"]}
    wrong["control_id" if foreign == "<control>" else "product_id"] = foreign_ids[foreign]
    before = _stored()

    response = _call(("post", "/status/bulk/", {"items": [own, wrong]}), {}, token_for("owner"))

    assert response.status_code == 400
    assert foreign_ids[foreign] in response.json()["detail"]
    assert _stored() == before
