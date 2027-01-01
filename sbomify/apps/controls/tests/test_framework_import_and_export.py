"""Frameworks going in as OSCAL and coming out as JSON and CSV, through the API."""

from __future__ import annotations

import csv
import io
import json

import pytest

from sbomify.apps.controls.models import Control, ControlCatalog, ControlStatus
from sbomify.apps.core.models import Product
from sbomify.apps.core.tests.shared_fixtures import get_api_headers

pytestmark = [pytest.mark.django_db, pytest.mark.usefixtures("sample_team_with_owner_member")]

Status = ControlStatus.Status
IMPORT = "/catalogs/import-oscal/"


@pytest.fixture
def call(authenticated_api_client):
    """Call a controls endpoint as the workspace's owner. A body that is not text is sent as JSON."""
    client, token = authenticated_api_client

    def send(method, path, body=""):
        data = body if isinstance(body, str) else json.dumps(body)
        return getattr(client, method)(
            f"/api/v1/controls{path}",
            **({} if method == "get" else {"data": data}),
            content_type="application/json",
            **get_api_headers(token),
        )

    return send


@pytest.fixture
def product(sample_team):
    return Product.objects.create(team=sample_team, name="Gateway", is_public=True)


def _oscal(groups, **metadata):
    return {"catalog": {"metadata": {"title": "House rules", "version": "2.1", **metadata}, "groups": groups}}


def _rows(response) -> list[list[str]]:
    return list(csv.reader(io.StringIO(response.content.decode())))


def test_an_imported_catalog_lists_its_controls_and_enhancements_in_document_order(call):
    statement = [{"name": "guidance", "prose": "Skip me"}, {"name": "statement", "prose": "Write a policy."}]
    groups = [
        {
            "id": "ac",
            "title": "Access Control",
            "controls": [
                {
                    "id": "ac-1",
                    "title": "Policy",
                    "parts": statement,
                    "controls": [{"id": "ac-1.1", "parts": statement}, {"title": "No id"}],
                },
                {"title": "No id"},
            ],
        },
        {"id": "au", "controls": [{"id": "au-1", "title": "Audit"}]},
    ]

    created = call("post", IMPORT, _oscal(groups))

    assert created.status_code == 201, created.content
    catalog = created.json()
    assert (catalog["name"], catalog["version"], catalog["source"], catalog["is_active"]) == (
        "House rules",
        "2.1",
        "custom",
        True,
    )
    listed = call("get", f"/catalogs/{catalog['id']}/controls/").json()
    # A control without an id is left out. One without a title shows its id, and so does such a group.
    assert [(c["control_id"], c["title"], c["group"], c["description"], c["status"]) for c in listed] == [
        ("ac-1", "Policy", "Access Control", "Write a policy.", "not_implemented"),
        ("ac-1.1", "ac-1.1", "Access Control", "Write a policy.", "not_implemented"),
        ("au-1", "Audit", "au", "", "not_implemented"),
    ]


def test_the_same_version_of_a_catalog_is_imported_once(call):
    groups = [{"title": "Access", "controls": [{"id": "ac-1"}]}]
    assert call("post", IMPORT, _oscal(groups)).status_code == 201

    again = call("post", IMPORT, _oscal(groups))
    newer = call("post", IMPORT, _oscal(groups, version="2.2"))

    assert again.status_code == 409
    assert "already exists" in again.json()["detail"]
    assert newer.status_code == 201
    assert set(ControlCatalog.objects.values_list("version", flat=True)) == {"2.1", "2.2"}


@pytest.mark.parametrize(
    ("body", "detail"),
    [
        ("{not json", "Invalid JSON in request body"),
        ("", "Invalid JSON in request body"),
        ([{"catalog": {}}], "Request body must be a JSON object"),
        ({"profile": {}}, "Invalid OSCAL format: missing 'catalog' root key"),
        ({"catalog": {}}, "Invalid OSCAL format: missing 'catalog' root key"),
        ({"catalog": {"uuid": "1"}}, "Invalid OSCAL format: missing 'catalog.metadata'"),
        (_oscal([], title="  "), "Invalid OSCAL format: missing 'catalog.metadata.title'"),
        (_oscal([]), "Invalid OSCAL format: 'catalog.groups' is empty or missing"),
        (_oscal([{"title": "Empty"}]), "No controls found in the OSCAL catalog"),
        (_oscal([{"controls": [{}] * 2001}]), "Catalog exceeds maximum of 2000 controls"),
        # Enhancements are stored as controls, so they count as controls.
        (_oscal([{"controls": [{"controls": [{}] * 2000}]}]), "Catalog exceeds maximum of 2000 controls"),
    ],
    ids=[
        "broken json",
        "empty body",
        "a list",
        "another oscal model",
        "empty catalog",
        "no metadata",
        "blank title",
        "no groups",
        "no controls",
        "too many controls",
        "too many enhancements",
    ],
)
def test_a_body_that_is_not_a_usable_catalog_is_refused_and_leaves_nothing(call, body, detail):
    response = call("post", IMPORT, body)

    assert (response.status_code, response.json()["detail"]) == (400, detail)
    assert not ControlCatalog.objects.exists()


def test_a_catalog_of_the_maximum_size_is_imported(call):
    """Half of its 2000 controls are enhancements, which count too."""
    controls = [{"id": f"c-{i}", "controls": [{"id": f"c-{i}.1"}]} for i in range(1000)]

    response = call("post", IMPORT, _oscal([{"title": "Large", "controls": controls}]))

    assert response.status_code == 201, response.content
    assert Control.objects.count() == 2000


def test_a_catalog_turned_off_is_listed_only_on_request(call, sample_catalog):
    assert call("patch", f"/catalogs/{sample_catalog.id}/", {"is_active": False}).json()["is_active"] is False

    assert call("get", "/catalogs/").json() == []
    assert [c["id"] for c in call("get", "/catalogs/?include_inactive=true").json()] == [sample_catalog.id]


def test_a_product_answer_shows_for_that_product_only(call, sample_catalog, sample_controls, product):
    """A product without its own answer shows the workspace's."""
    own, shared, unanswered = sample_controls
    for control, body in (
        (own, {"status": "partial", "notes": "Workspace"}),
        (own, {"status": "compliant", "notes": "Gateway", "product_id": product.id}),
        (shared, {"status": "not_applicable"}),
    ):
        response = call("put", f"/controls/{control.id}/status/", body)
        assert (response.status_code, response.json()["product_id"]) == (200, body.get("product_id"))

    url = f"/catalogs/{sample_catalog.id}/controls/"
    answers = [
        [(c["id"], c["status"], c["notes"]) for c in call("get", url + query).json()]
        for query in ("", f"?product_id={product.id}")
    ]

    rest = [(shared.id, "not_applicable", ""), (unanswered.id, "not_implemented", "")]
    assert answers == [[(own.id, "partial", "Workspace"), *rest], [(own.id, "compliant", "Gateway"), *rest]]


def test_the_csv_export_holds_the_answers_of_the_scope_asked_for(call, sample_catalog, sample_controls, product):
    first, second, third = sample_controls
    workspace = ControlStatus.objects.create(control=first, status=Status.PARTIAL, notes="Half, of it")
    own = ControlStatus.objects.create(control=first, product=product, status=Status.COMPLIANT, notes="Done")
    header = ["Control ID", "Title", "Category", "Status", "Notes", "Last Updated"]
    rest = [
        [second.control_id, second.title, "Security", "not_implemented", "", ""],
        [third.control_id, third.title, "Availability", "not_implemented", "", ""],
    ]

    for query, status in (("", workspace), (f"?product_id={product.id}", own)):
        response = call("get", f"/catalogs/{sample_catalog.id}/export/csv{query}")

        assert response.status_code == 200
        row = [first.control_id, first.title, "Security", status.status, status.notes, status.updated_at.isoformat()]
        assert _rows(response) == [header, row, *rest]


def test_the_summary_export_leaves_controls_that_do_not_apply_out_of_the_score(call, sample_catalog, sample_controls):
    first, second, third = sample_controls
    for control, status in ((first, Status.COMPLIANT), (second, Status.PARTIAL), (third, Status.NOT_APPLICABLE)):
        ControlStatus.objects.create(control=control, status=status)

    response = call("get", f"/catalogs/{sample_catalog.id}/export/summary-csv")

    assert response.status_code == 200
    assert _rows(response) == [
        ["Category", "Total", "Compliant", "Partial", "Not Met", "N/A", "Percentage"],
        ["Security", "2", "1", "1", "0", "0", "75.0"],
        ["Availability", "0", "0", "0", "0", "1", "0.0"],
    ]


@pytest.mark.parametrize(
    ("path", "filename"),
    [("csv", "iso--27001---2022-controls.csv"), ("summary-csv", "controls-summary.csv")],
)
def test_an_export_is_a_download_no_shared_cache_keeps(call, sample_catalog, path, filename):
    """The catalog's name is the workspace's own text, and only safe characters of it reach the header."""
    sample_catalog.name = 'ISO "27001"\r\n2022'
    sample_catalog.save(update_fields=["name"])

    response = call("get", f"/catalogs/{sample_catalog.id}/export/{path}")

    assert response["Content-Type"] == "text/csv"
    assert response["Content-Disposition"] == f'attachment; filename="{filename}"'
    assert response["Cache-Control"] == "private, no-store"


def test_controls_of_one_catalog_are_not_mapped_to_each_other(call, sample_controls):
    first, second, _ = sample_controls
    body = {"source_control_id": first.id, "target_control_id": second.id, "relation_type": "equivalent"}

    response = call("post", "/mappings/", body)

    assert (response.status_code, response.json()["detail"]) == (400, "Cannot map controls within the same catalog")
    assert call("get", f"/controls/{first.id}/mappings/").json() == []
