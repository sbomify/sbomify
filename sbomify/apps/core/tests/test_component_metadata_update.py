"""A metadata update replaces what it names in full, or leaves everything as it was."""

from __future__ import annotations

import json
from unittest.mock import patch

import pytest
from django.db import DatabaseError

from sbomify.apps.core.models import Component
from sbomify.apps.core.tests.shared_fixtures import get_api_headers
from sbomify.apps.teams.models import ContactProfile

LONG = "x" * 256


@pytest.fixture
def component(sample_component):
    """A component with one of everything an update replaces."""
    sample_component.supplier_name = "Acme"
    sample_component.contact_profile = ContactProfile.objects.create(
        team=sample_component.team, name="Private", is_component_private=True
    )
    sample_component.save()
    sample_component.supplier_contacts.create(name="Kept contact")
    sample_component.authors.create(name="Kept author")
    sample_component.licenses.create(license_type="spdx", license_id="MIT")
    return sample_component


@pytest.fixture
def update(authenticated_api_client, component):
    client, token = authenticated_api_client

    def _update(payload, version="v1"):
        return client.patch(
            f"/api/{version}/components/{component.id}/metadata",
            json.dumps(payload),
            content_type="application/json",
            **get_api_headers(token),
        )

    return _update


def _stored(component):
    component = Component.objects.get(pk=component.pk)
    return (
        component.supplier_name,
        component.contact_profile_id,
        [c.name for c in component.supplier_contacts.all()],
        [a.name for a in component.authors.all()],
        [lic.license_id or lic.license_name for lic in component.licenses.all()],
    )


@pytest.mark.django_db
@pytest.mark.parametrize("version", ["v1", "v2"])
@pytest.mark.parametrize(
    ("payload", "detail"),
    [
        ({"supplier": {"name": LONG}}, "supplier.name must be 255 characters or fewer"),
        ({"lifecycle_phase": "x" * 21}, "lifecycle_phase must be 20 characters or fewer"),
        (
            {"supplier": {"name": "New", "contacts": [{"name": "Ann"}, {"name": "Bo", "phone": "1" * 51}]}},
            "supplier.contacts[1].phone must be 50 characters or fewer",
        ),
        ({"authors": [{"name": LONG}]}, "authors[0].name must be 255 characters or fewer"),
        (
            {"authors": [{"name": "Ann", "email": f"{LONG}@example.com"}]},
            "authors[0].email must be 254 characters or fewer",
        ),
        ({"licenses": ["MIT", LONG]}, "licenses[1].id must be 255 characters or fewer"),
        ({"licenses": [{"name": LONG}]}, "licenses[0].name must be 255 characters or fewer"),
        (
            {"licenses": [{"name": "Own", "url": f"https://example.com/{'x' * 200}"}]},
            "licenses[0].url must be 200 characters or fewer",
        ),
        (
            {"authors": [{"name": "Ann", "email": "a@example.com"}, {"name": "Ann", "email": "a@example.com"}]},
            "authors[1] repeats the name and email of authors[0]",
        ),
    ],
)
def test_a_value_the_database_would_refuse_is_named_and_changes_nothing(component, update, payload, detail, version):
    before = _stored(component)

    answer = update({"authors": [{"name": "New"}], "licenses": ["Apache-2.0"], **payload}, version)

    assert answer.status_code == 400
    assert answer.json()["detail"] == detail
    assert _stored(component) == before


@pytest.mark.django_db
def test_an_update_that_fails_halfway_changes_nothing(component, update):
    before = _stored(component)
    profile = ContactProfile.objects.create(team=component.team, name="Workspace")

    with patch.object(Component, "save", side_effect=DatabaseError):
        answer = update(
            {
                "contact_profile_id": profile.id,
                "supplier": {"name": "New", "contacts": [{"name": "New"}]},
                "authors": [{"name": "New"}],
                "licenses": ["Apache-2.0"],
            }
        )

    assert answer.status_code == 500
    assert _stored(component) == before


@pytest.mark.django_db
def test_values_as_long_as_the_columns_and_people_without_an_email_are_stored(component, update):
    longest = "y" * 255
    answer = update(
        {
            "supplier": {"name": longest, "contacts": [{"name": longest, "phone": "1" * 50}]},
            "authors": [{"name": "Ann"}, {"name": "Ann"}],
            "licenses": [longest, {"name": longest}],
        }
    )

    assert answer.status_code == 204
    name, _, contacts, authors, licenses = _stored(component)
    assert (name, contacts, authors, licenses) == (longest, [longest], ["Ann", "Ann"], [longest, longest])


@pytest.mark.django_db
def test_null_clears_authors_and_supplier_as_it_does_licenses(component, update):
    assert update({"authors": None, "licenses": None, "supplier": None}).status_code == 204

    name, _, contacts, authors, licenses = _stored(component)
    assert (name, authors, licenses) == (None, [], [])
    # Contacts were not named, and an update leaves what it does not name.
    assert contacts == ["Kept contact"]
