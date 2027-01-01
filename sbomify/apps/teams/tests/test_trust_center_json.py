"""Tests for trust-center.json generation service and view."""

from __future__ import annotations

import json
import re

import pytest
from django.test import RequestFactory

from sbomify.apps.teams.models import ContactEntity, ContactProfile, ContactProfileContact
from sbomify.apps.teams.services.trust_center_json import generate_trust_center_json
from sbomify.apps.teams.views.trust_center_json import TrustCenterJsonView


def _create_security_contact(team, email: str = "security@example.com") -> None:
    profile = ContactProfile.objects.create(team=team, name="Default", is_default=True)
    entity = ContactEntity.objects.create(
        profile=profile, name="Test Corp", email="info@test.com", is_manufacturer=True
    )
    ContactProfileContact.objects.create(entity=entity, name="Security Team", email=email, is_security_contact=True)


@pytest.mark.django_db
class TestGenerateTrustCenterJson:
    def test_disabled_by_default(self, sample_team_with_owner_member) -> None:
        team = sample_team_with_owner_member.team
        assert team.trust_center_json_enabled is False
        assert generate_trust_center_json(team) == ""

    def test_minimal_document_when_enabled(self, sample_team_with_owner_member) -> None:
        team = sample_team_with_owner_member.team
        team.trust_center_json_enabled = True
        team.save(update_fields=["trust_center_json_enabled"])

        document = json.loads(generate_trust_center_json(team))
        assert document["trust_center_version"] == "0.1"
        assert document["organization"]["name"] == team.display_name
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", document["last_updated"])
        assert "security_contact" not in document

    def test_points_to_security_txt_when_enabled(self, sample_team_with_owner_member, settings) -> None:
        settings.TRUST_CENTER_DOMAIN = "trust.example.com"
        team = sample_team_with_owner_member.team
        team.slug = "acme"
        team.is_public = True
        team.trust_center_json_enabled = True
        team.security_txt_config = {"enabled": True}
        team.save()
        _create_security_contact(team)

        document = json.loads(generate_trust_center_json(team))
        assert document["trust_center"] == "https://acme.trust.example.com/"
        assert document["canonical"] == "https://acme.trust.example.com/.well-known/trust-center.json"
        assert document["security_contact"] == {
            "security_txt": "https://acme.trust.example.com/.well-known/security.txt"
        }

    def test_omits_security_contact_when_security_txt_disabled(self, sample_team_with_owner_member, settings) -> None:
        settings.TRUST_CENTER_DOMAIN = "trust.example.com"
        team = sample_team_with_owner_member.team
        team.slug = "acme"
        team.is_public = True
        team.trust_center_json_enabled = True
        team.security_txt_config = {"enabled": False}
        team.save()
        _create_security_contact(team)

        assert "security_contact" not in json.loads(generate_trust_center_json(team))


@pytest.mark.django_db
class TestTrustCenterJsonView:
    """Tests for the /.well-known/trust-center.json endpoint."""

    def _make_request(self, team=None, is_custom_domain: bool = True, is_trust_center_subdomain: bool = True):
        request = RequestFactory().get("/.well-known/trust-center.json")
        request.is_custom_domain = is_custom_domain
        request.is_trust_center_subdomain = is_trust_center_subdomain
        if team is not None:
            request.custom_domain_team = team
        return request

    def _enable(self, team, **fields) -> None:
        team.is_public = True
        team.trust_center_json_enabled = True
        for key, value in fields.items():
            setattr(team, key, value)
        team.save()

    def test_returns_404_outside_custom_domain_context(self, sample_team_with_owner_member) -> None:
        team = sample_team_with_owner_member.team
        self._enable(team)
        response = TrustCenterJsonView.as_view()(self._make_request(team=team, is_custom_domain=False))
        assert response.status_code == 404

    def test_returns_404_when_no_team_resolved(self) -> None:
        assert TrustCenterJsonView.as_view()(self._make_request(team=None)).status_code == 404

    def test_returns_404_when_not_opted_in(self, sample_team_with_owner_member) -> None:
        team = sample_team_with_owner_member.team
        team.is_public = True
        team.save()
        assert TrustCenterJsonView.as_view()(self._make_request(team=team)).status_code == 404

    def test_returns_404_for_unvalidated_byod_domain(self, sample_team_with_owner_member) -> None:
        team = sample_team_with_owner_member.team
        self._enable(team, custom_domain_validated=False)
        request = self._make_request(team=team, is_trust_center_subdomain=False)
        assert TrustCenterJsonView.as_view()(request).status_code == 404

    def test_returns_200_with_json_when_opted_in(self, sample_team_with_owner_member) -> None:
        team = sample_team_with_owner_member.team
        self._enable(team)
        response = TrustCenterJsonView.as_view()(self._make_request(team=team))
        assert response.status_code == 200
        assert response["Content-Type"] == "application/json"
        assert response["Access-Control-Allow-Origin"] == "*"
        assert json.loads(response.content)["organization"]["name"] == team.display_name

    def test_route_is_registered(self) -> None:
        from django.urls import reverse

        assert reverse("trust_center_json_wellknown") == "/.well-known/trust-center.json"
