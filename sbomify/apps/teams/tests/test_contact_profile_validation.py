from __future__ import annotations

import json
from html.parser import HTMLParser
from typing import Any

import pytest
from django.test import Client
from django.urls import reverse

from sbomify.apps.access_tokens.models import AccessToken
from sbomify.apps.core.models import Component
from sbomify.apps.core.tests.shared_fixtures import get_api_headers
from sbomify.apps.teams.models import ContactEntity, ContactProfile, Member, Workspace


class DeleteFormParser(HTMLParser):
    action: str | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if tag == "form" and attributes.get("id") == "delete-contact-profile-modal-form":
            self.action = attributes.get("hx-post")


def profile_form_data() -> dict[str, str]:
    return {
        "name": "Primary Contacts",
        "entities-TOTAL_FORMS": "1",
        "entities-INITIAL_FORMS": "0",
        "entities-0-name": "Example Corp",
        "entities-0-email": "support@example.com",
        "entities-0-is_manufacturer": "on",
        "entities-0-contacts-TOTAL_FORMS": "1",
        "entities-0-contacts-INITIAL_FORMS": "0",
        "entities-0-contacts-0-name": "Alice",
        "entities-0-contacts-0-email": "alice@example.com",
    }


@pytest.mark.django_db
@pytest.mark.parametrize("extra_payload", [{}, {"entities": None}, {"entities": []}])
def test_api_rejects_empty_profile_without_changing_default(
    sample_team_with_owner_member: Member,
    authenticated_api_client: tuple[Client, AccessToken],
    extra_payload: dict[str, Any],
) -> None:
    workspace = sample_team_with_owner_member.team
    previous_default = ContactProfile.objects.create(team=workspace, name="Existing", is_default=True)
    client, token = authenticated_api_client

    response = client.post(
        f"/api/v1/workspaces/{workspace.key}/contact-profiles",
        json.dumps({"name": "Empty", "is_default": True, **extra_payload}),
        content_type="application/json",
        **get_api_headers(token),
    )

    assert response.status_code == 400
    assert "at least one entity" in response.json()["detail"]
    assert not ContactProfile.objects.filter(team=workspace, name="Empty").exists()
    previous_default.refresh_from_db()
    assert previous_default.is_default


@pytest.mark.django_db
def test_a_refused_component_contact_form_keeps_the_saved_contacts(
    authenticated_web_client: Client, team_with_business_plan: Workspace
) -> None:
    component = Component.objects.create(name="Component", team=team_with_business_plan)
    url = reverse("core:component_metadata_form", args=[component.pk])
    data = profile_form_data()
    authenticated_web_client.post(url, data)
    component.refresh_from_db()
    saved = component.contact_profile.entities.get()

    data |= {
        "entities-TOTAL_FORMS": "2",
        "entities-INITIAL_FORMS": "1",
        "entities-0-id": saved.pk,
        "entities-0-contacts-INITIAL_FORMS": "1",
        "entities-0-contacts-0-id": saved.contacts.get().pk,
        "entities-0-contacts-0-is_security_contact": "on",
        "entities-1-name": "Second Corp",
        "entities-1-email": "second@example.com",
        "entities-1-is_supplier": "on",
        "entities-1-contacts-TOTAL_FORMS": "1",
        "entities-1-contacts-INITIAL_FORMS": "0",
        "entities-1-contacts-0-name": "Bob",
        "entities-1-contacts-0-email": "bob@example.com",
        "entities-1-contacts-0-is_security_contact": "on",
    }
    response = authenticated_web_client.post(url, data)

    message = json.loads(response["HX-Trigger"])["messages"][0]["message"]
    assert message.startswith("A security contact already exists in this profile. Each profile")
    assert component.contact_profile.entities.get() == saved


@pytest.mark.django_db
@pytest.mark.parametrize("deleted_entity", [False, True])
def test_form_rejects_profile_without_entities(
    authenticated_web_client: Client, team_with_business_plan: Workspace, deleted_entity: bool
) -> None:
    workspace = team_with_business_plan
    data = profile_form_data()
    if deleted_entity:
        data["entities-0-DELETE"] = "on"
    else:
        data["entities-TOTAL_FORMS"] = "0"

    response = authenticated_web_client.post(
        reverse("workspaces:contact_profiles_form", args=[workspace.key]), data, HTTP_HX_REQUEST="true"
    )

    messages = json.loads(response["HX-Trigger"])["messages"]
    assert messages[0]["type"] == "error"
    assert "at least one entity" in messages[0]["message"]
    assert not ContactProfile.objects.filter(team=workspace, name=data["name"]).exists()


@pytest.mark.django_db
@pytest.mark.parametrize("render_source", ["list", "create", "update"])
@pytest.mark.parametrize("incomplete_entity", [False, True])
def test_delete_incomplete_profile_from_every_list_render(
    authenticated_web_client: Client,
    team_with_business_plan: Workspace,
    render_source: str,
    incomplete_entity: bool,
) -> None:
    workspace = team_with_business_plan
    empty_profile = ContactProfile.objects.create(team=workspace, name="Empty profile")
    if incomplete_entity:
        ContactEntity.objects.create(profile=empty_profile, is_author=True)

    list_url = reverse("workspaces:contact_profiles_list", args=[workspace.key])
    create_url = reverse("workspaces:contact_profiles_form", args=[workspace.key])
    client = authenticated_web_client
    if render_source == "list":
        response = client.get(list_url, HTTP_HX_REQUEST="true")
    else:
        data = profile_form_data()
        response = client.post(create_url, data, HTTP_HX_REQUEST="true")
        profile = ContactProfile.objects.get(team=workspace, name=data["name"])
        if render_source == "update":
            entity = profile.entities.get()
            contact = entity.contacts.get()
            data.update(
                {
                    "entities-INITIAL_FORMS": "1",
                    "entities-0-id": entity.pk,
                    "entities-0-contacts-INITIAL_FORMS": "1",
                    "entities-0-contacts-0-id": contact.pk,
                }
            )
            response = client.post(
                reverse("workspaces:contact_profiles_detail_form", args=[workspace.key, profile.pk]),
                data,
                HTTP_HX_REQUEST="true",
            )

    assert response.status_code == 200
    parser = DeleteFormParser()
    parser.feed(response.content.decode())
    assert parser.action is not None
    deletion = client.post(parser.action, {"_method": "DELETE", "profile_id": empty_profile.pk}, HTTP_HX_REQUEST="true")

    assert not ContactProfile.objects.filter(pk=empty_profile.pk).exists()
    assert json.loads(deletion["HX-Trigger"])["refreshProfileList"] is True
    assert parser.action == list_url


def create_profile_via_api(client: Client, token: AccessToken, workspace: Workspace, name: str, entity_name: str) -> str:
    """Create a profile with a single complete entity and return its id."""
    response = client.post(
        f"/api/v1/workspaces/{workspace.key}/contact-profiles",
        json.dumps(
            {
                "name": name,
                "entities": [
                    {
                        "name": entity_name,
                        "email": "entity@example.com",
                        "is_manufacturer": True,
                        "contacts": [{"name": "Alice", "email": "alice@example.com"}],
                    }
                ],
            }
        ),
        content_type="application/json",
        **get_api_headers(token),
    )
    assert response.status_code == 201, response.content
    return response.json()["id"]


@pytest.mark.django_db
@pytest.mark.parametrize("foreign_entity", [False, True])
def test_api_update_rejects_unknown_entity_id_without_emptying_profile(
    sample_team_with_owner_member: Member,
    authenticated_api_client: tuple[Client, AccessToken],
    foreign_entity: bool,
) -> None:
    """``_upsert_entities`` deletes every entity not named in the payload before it
    resolves the submitted IDs, so an ID belonging to another profile (or to nothing
    at all) must fail the whole update rather than commit an empty profile."""
    workspace = sample_team_with_owner_member.team
    client, token = authenticated_api_client

    profile_id = create_profile_via_api(client, token, workspace, "Target", "Target Corp")
    if foreign_entity:
        other_id = create_profile_via_api(client, token, workspace, "Other", "Other Corp")
        entity_id = ContactProfile.objects.get(pk=other_id).entities.get().pk
    else:
        entity_id = "does-not-exist"

    response = client.patch(
        f"/api/v1/workspaces/{workspace.key}/contact-profiles/{profile_id}",
        json.dumps(
            {
                "entities": [
                    {
                        "id": entity_id,
                        "name": "Hijacked",
                        "email": "hijacked@example.com",
                        "is_manufacturer": True,
                        "contacts": [{"name": "Mallory", "email": "mallory@example.com"}],
                    }
                ]
            }
        ),
        content_type="application/json",
        **get_api_headers(token),
    )

    assert response.status_code == 400, response.content
    assert "does not belong" in response.json()["detail"]
    target_entities = ContactProfile.objects.get(pk=profile_id).entities.all()
    assert [entity.name for entity in target_entities] == ["Target Corp"]
    if foreign_entity:
        assert ContactEntity.objects.filter(pk=entity_id).values_list("name", flat=True)[0] == "Other Corp"


@pytest.mark.django_db
def test_api_update_with_empty_entities_list_keeps_existing_entities(
    sample_team_with_owner_member: Member,
    authenticated_api_client: tuple[Client, AccessToken],
) -> None:
    """``entities: []`` means "don't touch the entities", so the profile must keep
    them and stay non-empty rather than be silently cleared."""
    workspace = sample_team_with_owner_member.team
    client, token = authenticated_api_client
    profile_id = create_profile_via_api(client, token, workspace, "Keep", "Keep Corp")

    response = client.patch(
        f"/api/v1/workspaces/{workspace.key}/contact-profiles/{profile_id}",
        json.dumps({"name": "Renamed", "entities": []}),
        content_type="application/json",
        **get_api_headers(token),
    )

    assert response.status_code == 200, response.content
    profile = ContactProfile.objects.get(pk=profile_id)
    assert profile.name == "Renamed"
    assert [entity.name for entity in profile.entities.all()] == ["Keep Corp"]


@pytest.mark.django_db
@pytest.mark.parametrize("render_source", ["create", "update"])
def test_the_list_a_save_returns_shows_when_each_party_changed(
    authenticated_web_client: Client, team_with_business_plan: Workspace, render_source: str
) -> None:
    """A create or update answers with the list, rendered by the same formatter as
    a plain load, so its Last updated cells are filled rather than blank."""
    workspace = team_with_business_plan
    client = authenticated_web_client
    data = profile_form_data()
    response = client.post(reverse("workspaces:contact_profiles_form", args=[workspace.key]), data, HTTP_HX_REQUEST="true")
    if render_source == "update":
        profile = ContactProfile.objects.get(team=workspace, name=data["name"])
        entity = profile.entities.get()
        contact = entity.contacts.get()
        data.update(
            {
                "entities-INITIAL_FORMS": "1",
                "entities-0-id": entity.pk,
                "entities-0-contacts-INITIAL_FORMS": "1",
                "entities-0-contacts-0-id": contact.pk,
            }
        )
        response = client.post(
            reverse("workspaces:contact_profiles_detail_form", args=[workspace.key, profile.pk]),
            data,
            HTTP_HX_REQUEST="true",
        )

    assert response.status_code == 200
    displays = [profile.get("updated_display") for profile in response.context["profiles"]]
    assert displays and all(displays), displays


@pytest.mark.django_db
def test_an_api_error_reaches_the_settings_in_their_word(
    authenticated_web_client: Client, team_with_business_plan: Workspace
) -> None:
    """The API names this resource a contact profile; the settings call it a party,
    so an API message shown as a toast there is put in the settings' word."""
    response = authenticated_web_client.get(
        reverse("workspaces:contact_profiles_detail_form", args=[team_with_business_plan.key, "missingprof1"]),
        HTTP_HX_REQUEST="true",
    )

    messages = [message["message"] for message in json.loads(response.headers["HX-Trigger"])["messages"]]
    assert messages == ["Party not found"]
