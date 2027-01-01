"""The supplier, authors, licenses and dates of a component, written and read over the API."""

from __future__ import annotations

from typing import Any

import pytest

from sbomify.apps.core.models import Component
from sbomify.apps.core.tests.api_caller import ApiCaller, api_caller, member_caller
from sbomify.apps.teams.models import ContactEntity, ContactProfile, ContactProfileContact, Workspace

pytestmark = pytest.mark.django_db


@pytest.fixture
def workspace(team_with_business_plan: Workspace) -> Workspace:
    return team_with_business_plan


@pytest.fixture
def owner(sample_user) -> ApiCaller:
    return api_caller(sample_user)


@pytest.fixture
def component(workspace: Workspace) -> Component:
    return Component.objects.create(name="Library", team=workspace, visibility=Component.Visibility.PRIVATE)


@pytest.fixture
def metadata(owner: ApiCaller, component: Component):
    """Patch the metadata, then answer with what a reader gets."""

    def patch_and_read(**changes: Any) -> dict[str, Any]:
        response = owner("PATCH", f"/components/{component.id}/metadata", changes)
        assert response.status_code == 204, response.content
        response = owner("GET", f"/components/{component.id}/metadata")
        assert response.status_code == 200
        component.refresh_from_db()
        return response.json()

    return patch_and_read


def _profile(workspace: Workspace, name: str, **fields: Any) -> ContactProfile:
    return ContactProfile.objects.create(team=workspace, name=name, **fields)


FULL = {"name": "Ada", "email": "ada@example.com", "phone": "+44 1", "bom_ref": "ada-1"}


def test_a_supplier_is_read_back_as_it_was_written(metadata) -> None:
    supplier = {"name": "Acme", "address": "1 Road", "url": ["https://acme.example.com"]}

    read = metadata(supplier=supplier | {"contacts": [FULL, {"name": "Bob"}, {"name": ""}]})

    assert read["supplier"] == supplier | {"contacts": [FULL, {"name": "Bob"}]}
    assert read["manufacturer"] == {"contacts": []}
    assert read["uses_custom_contact"] is True
    assert read["contact_profile"] is None


def test_the_fields_of_a_supplier_are_replaced_together(metadata) -> None:
    metadata(supplier={"name": "Acme", "address": "1 Road", "url": "https://acme.example.com"})

    assert metadata(supplier={"name": "Acme Ltd"})["supplier"] == {"name": "Acme Ltd", "contacts": []}


def test_authors_are_replaced_as_one_list_in_order(metadata) -> None:
    assert metadata(authors=[FULL, {"name": "Bob"}, {"name": "", "email": "x@example.com"}])["authors"] == [
        FULL,
        {"name": "Bob"},
    ]
    assert metadata(authors=[{"name": "Zoe", "email": ""}, {"name": "Ada"}])["authors"] == [
        {"name": "Zoe"},
        {"name": "Ada"},
    ]
    assert metadata(authors=[])["authors"] == []


def test_every_kind_of_license_is_kept_in_order(metadata, component: Component) -> None:
    custom = {"name": "House license", "url": "https://example.com/license", "text": "Ask first."}

    read = metadata(licenses=["MIT", "Apache-2.0 OR MIT", custom, {"name": "Plain"}])["licenses"]

    assert read == ["MIT", "Apache-2.0 OR MIT", custom, {"name": "Plain", "url": None, "text": None}]
    assert list(component.licenses.values_list("license_type", flat=True)) == ["spdx", "expression", "custom", "custom"]


@pytest.mark.parametrize("none", [None, []])
def test_licenses_can_be_cleared(metadata, none) -> None:
    assert metadata(licenses=["MIT"])["licenses"] == ["MIT"]
    assert metadata(licenses=none)["licenses"] == []


def test_the_single_fields_are_set_cleared_and_left_alone(metadata) -> None:
    written = {
        "lifecycle_phase": "build",
        "release_date": "2026-01-01",
        "end_of_support": "2028-01-01",
        "end_of_life": "2029-01-01",
        "vcs_url": "https://example.com/code.git",
        "custom_metadata": {"tier": "1"},
    }
    assert {key: value for key, value in metadata(**written).items() if key in written} == written

    # A field left out keeps its value.
    read = metadata(authors=[{"name": "Ada"}])
    assert {key: read[key] for key in written} == written

    cleared = metadata(**dict.fromkeys(written))
    assert {key: cleared[key] for key in written} == dict.fromkeys(written) | {"custom_metadata": {}}


def test_a_contact_profile_gives_the_supplier_and_the_manufacturer(metadata, workspace: Workspace) -> None:
    profile = _profile(workspace, "Main")
    maker = ContactEntity.objects.create(
        profile=profile, name="Maker", email="hi@maker.example.com", is_manufacturer=True, address="2 Road"
    )
    ContactProfileContact.objects.create(entity=maker, name="Mia", email="mia@maker.example.com")
    ContactEntity.objects.create(
        profile=profile,
        name="Seller",
        email="hi@seller.example.com",
        is_supplier=True,
        website_urls=["https://seller.example.com"],
    )

    read = metadata(contact_profile_id=profile.id, supplier={"name": "Typed by hand"})

    assert read["contact_profile_id"] == read["contact_profile"]["id"] == profile.id
    assert read["supplier"] == {"name": "Seller", "url": ["https://seller.example.com"], "contacts": []}
    assert (read["manufacturer"]["name"], read["manufacturer"]["address"]) == ("Maker", "2 Road")
    assert [contact["name"] for contact in read["manufacturer"]["contacts"]] == ["Mia"]
    assert read["uses_custom_contact"] is False


@pytest.mark.parametrize("which", ["missing", "another workspace's", "another component's"])
def test_a_contact_profile_the_workspace_does_not_share_is_not_found(
    owner: ApiCaller, component: Component, workspace: Workspace, sample_team: Workspace, which: str
) -> None:
    profile_id = {
        "missing": lambda: "no-such-id",
        "another workspace's": lambda: _profile(sample_team, "Theirs").id,
        "another component's": lambda: _profile(workspace, "Private", is_component_private=True).id,
    }[which]()

    response = owner("PATCH", f"/components/{component.id}/metadata", {"contact_profile_id": profile_id})

    assert response.status_code == 404
    assert response.json()["detail"] == "Contact profile not found"
    component.refresh_from_db()
    assert component.contact_profile is None


def test_a_shared_profile_replaces_the_components_private_one(
    metadata, component: Component, workspace: Workspace
) -> None:
    private = _profile(workspace, "Private", is_component_private=True)
    shared = _profile(workspace, "Main")
    Component.objects.filter(pk=component.pk).update(contact_profile=private)

    # Choosing "custom contact" keeps the private profile, which is where that contact is stored.
    assert metadata(contact_profile_id=None)["uses_custom_contact"] is True
    assert component.contact_profile == private

    metadata(contact_profile_id=shared.id)
    assert component.contact_profile == shared
    assert not ContactProfile.objects.filter(pk=private.pk).exists()

    metadata(contact_profile_id=None)
    assert component.contact_profile is None
    assert ContactProfile.objects.filter(pk=shared.pk).exists()


@pytest.mark.parametrize("reader", ["nobody", "guest", "owner elsewhere"])
def test_the_metadata_of_a_private_component_is_internal(
    component: Component, workspace: Workspace, sample_team: Workspace, reader: str
) -> None:
    call = {
        "nobody": lambda: api_caller(),
        "guest": lambda: member_caller(workspace, "guest"),
        "owner elsewhere": lambda: member_caller(sample_team, "owner"),
    }[reader]()

    response = call("GET", f"/components/{component.id}/metadata")
    assert (response.status_code, response.json()["error_code"]) == (403, "FORBIDDEN")

    Component.objects.filter(pk=component.pk).update(visibility="public", custom_metadata={"tier": "1"})
    response = call("GET", f"/components/{component.id}/metadata")
    assert response.status_code == 200
    assert response.json()["custom_metadata"] == {}


def test_the_metadata_of_no_component_is_not_found(owner: ApiCaller) -> None:
    assert owner("GET", "/components/no-such-id/metadata").status_code == 404
