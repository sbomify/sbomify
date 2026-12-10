"""Exact control identities and explicit ownership of synced mappings."""

import json

import pytest

from sbomify.apps.controls.models import Control, ControlCatalog, ControlMapping
from sbomify.apps.controls.services.catalog_service import import_oscal_catalog
from sbomify.apps.controls.services.mapping_service import create_mapping
from sbomify.apps.core.tests.shared_fixtures import get_api_headers
from sbomify.apps.integrations.services.connections import provider_cards
from sbomify.apps.integrations.services.vanta_sync import LINK_NOTE, link_framework

pytestmark = pytest.mark.django_db


@pytest.fixture
def mapping_catalogs(connected_vanta):
    team = connected_vanta.team
    imported = import_oscal_catalog(
        team,
        {
            "catalog": {
                "metadata": {"title": "ISO controls", "version": "2022"},
                "groups": [
                    {
                        "title": "Controls",
                        "controls": [{"id": f"A.5.{n}", "title": f"Control {n}"} for n in range(1, 5)],
                    }
                ],
            }
        },
    )
    assert imported.ok and imported.value is not None
    catalog = ControlCatalog.objects.create(
        team=team, name="Vanta ISO", version="2022", source="vanta", external_id="iso"
    )
    source = Control.objects.create(
        catalog=catalog, control_id="v1", external_id="v1", title="Control", group="Security"
    )
    return catalog, source, imported.value


def _requirements(*codes: str) -> list[dict]:
    return [{"shorthand": code, "id": code, "controlIds": ["v1"]} for code in codes]


@pytest.mark.parametrize("annex_first", [False, True])
def test_exact_control_codes_win_over_prefix_aliases(connected_vanta, mapping_catalogs, annex_first: bool) -> None:
    catalog, source, target = mapping_catalogs
    bare = ["5.1", "5.2", "5.3"]
    annex = ["A.5.1", "A.5.2", "A.5.3", "A.5.4"]
    for code in bare:
        Control.objects.create(catalog=target, control_id=code, title=code, group="Clauses")
    for order, code in enumerate(annex + bare if annex_first else bare + annex):
        target.controls.filter(control_id=code).update(sort_order=order)

    for requested in (annex[:3], bare):
        assert link_framework(catalog, _requirements(*requested)) == 3
        actual = set(
            ControlMapping.objects.filter(source_control=source).values_list("target_control__control_id", flat=True)
        )
        assert actual == set(requested)


def test_a_manual_mapping_with_the_sync_note_survives_and_is_not_counted(mapping_catalogs, vanta_credentials) -> None:
    catalog, source, target = mapping_catalogs
    manual = create_mapping(source, target.controls.get(control_id="A.5.4"), "partial", LINK_NOTE)
    assert manual.ok and manual.value is not None
    assert manual.value.source == ControlMapping.Source.MANUAL
    assert provider_cards(catalog.team)[0]["catalogs"][0]["linked_to"] is None

    link_framework(catalog, _requirements("A.5.1", "A.5.2", "A.5.3"))

    assert ControlMapping.objects.filter(pk=manual.value.pk).exists()
    assert provider_cards(catalog.team)[0]["catalogs"][0]["linked_to"] == {"name": target.name, "linked": 3, "total": 4}


def test_a_pair_already_mapped_by_hand_is_not_counted_as_linked(mapping_catalogs) -> None:
    catalog, source, target = mapping_catalogs
    manual = create_mapping(source, target.controls.get(control_id="A.5.3"), "partial", "")
    assert manual.ok

    assert link_framework(catalog, _requirements("A.5.1", "A.5.2", "A.5.3")) == 2
    # An unreadable answer keeps the links and reports the same count.
    assert link_framework(catalog, None) == 2


def test_clauses_and_annex_controls_in_one_framework_are_not_aliased(mapping_catalogs) -> None:
    catalog, source, _target = mapping_catalogs
    clause_source = Control.objects.create(
        catalog=catalog, control_id="v2", external_id="v2", title="Clause control", group="Security"
    )
    clauses = [{"shorthand": code, "id": code, "controlIds": ["v2"]} for code in ("5.1", "5.2", "5.3")]

    assert link_framework(catalog, clauses + _requirements("A.5.1", "A.5.2", "A.5.3")) == 3

    annex_links = set(
        ControlMapping.objects.filter(source_control=source).values_list("target_control__control_id", flat=True)
    )
    assert annex_links == {"A.5.1", "A.5.2", "A.5.3"}
    assert not ControlMapping.objects.filter(source_control=clause_source).exists()


def test_sync_ownership_does_not_depend_on_the_display_note(mapping_catalogs) -> None:
    catalog, source, _target = mapping_catalogs
    link_framework(catalog, _requirements("A.5.1", "A.5.2", "A.5.3"))
    stale = ControlMapping.objects.get(source_control=source, target_control__control_id="A.5.3")
    assert stale.source == ControlMapping.Source.VANTA
    stale.notes = "A different display note"
    stale.save(update_fields=["notes"])

    link_framework(catalog, _requirements("A.5.1", "A.5.2", "A.5.4"))

    assert not ControlMapping.objects.filter(pk=stale.pk).exists()


def test_a_manual_pair_is_not_adopted_by_a_sync(mapping_catalogs) -> None:
    catalog, source, target = mapping_catalogs
    manual = create_mapping(source, target.controls.get(control_id="A.5.3"), "partial", LINK_NOTE)
    assert manual.ok and manual.value is not None
    link_framework(catalog, _requirements("A.5.1", "A.5.2", "A.5.3"))
    link_framework(catalog, _requirements("A.5.1", "A.5.2", "A.5.4"))

    manual.value.refresh_from_db()
    assert manual.value.source == ControlMapping.Source.MANUAL
    assert manual.value.relation_type == "partial"


@pytest.mark.parametrize("bulk", [False, True])
def test_manual_api_cannot_claim_sync_ownership(authenticated_api_client, mapping_catalogs, bulk: bool) -> None:
    _catalog, source, target = mapping_catalogs
    client, token = authenticated_api_client
    item = {
        "source_control_id": source.pk,
        "target_control_id": target.controls.get(control_id="A.5.4").pk,
        "relation_type": "partial",
        "notes": LINK_NOTE,
        "source": "vanta",
    }
    response = client.post(
        "/api/v1/controls/mappings/bulk/" if bulk else "/api/v1/controls/mappings/",
        data=json.dumps({"items": [item]} if bulk else item),
        content_type="application/json",
        **get_api_headers(token),
    )

    assert response.status_code == (200 if bulk else 201)
    assert ControlMapping.objects.get(source_control=source).source == ControlMapping.Source.MANUAL
    assert "source" not in response.json()
