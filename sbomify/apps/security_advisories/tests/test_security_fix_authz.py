"""The public advisory index: what search and a bound credential may reveal."""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

import pytest
from django.db import connection
from django.http import HttpRequest
from django.test.utils import CaptureQueriesContext
from django.utils import timezone

from sbomify.apps.core.models import Component, Product
from sbomify.apps.documents.access_models import AccessRequest
from sbomify.apps.security_advisories.models import (
    AdvisoryEvent,
    AdvisoryProduct,
    AdvisoryReference,
    AdvisoryVulnerability,
    SecurityAdvisory,
)
from sbomify.apps.security_advisories.services import trust_center
from sbomify.apps.security_advisories.services.trust_center import list_public_advisories, resolve_viewer_scope

from .conftest import publish

pytestmark = pytest.mark.django_db


class _Anonymous:
    is_authenticated = False


def _request(user: object | None = None, **attrs: object) -> HttpRequest:
    request = HttpRequest()
    request.user = user or _Anonymous()  # type: ignore[assignment]
    request.session = {}  # type: ignore[assignment]
    for name, value in attrs.items():
        setattr(request, name, value)
    return request


@pytest.fixture
def gated_product(team):
    product = Product.objects.create(name="Acme Vault", team=team, is_public=True)
    component = Component.objects.create(name="vault-core", team=team, visibility=Component.Visibility.GATED)
    product.components.add(component)
    return product


def _gated_advisory(team, product, title: str) -> SecurityAdvisory:
    advisory = SecurityAdvisory.objects.create(team=team, title=title)
    AdvisoryProduct.objects.create(advisory=advisory, product=product)
    return publish(advisory, visibility=SecurityAdvisory.Visibility.GATED)


class TestSearchDoesNotProbeRestrictedAdvisories:
    def test_hidden_count_does_not_depend_on_the_search(self, team, gated_product):
        _gated_advisory(team, gated_product, "Secret heap overflow")

        matching = list_public_advisories(_request(), team, search="heap overflow").value or {}
        missing = list_public_advisories(_request(), team, search="no such words").value or {}

        assert matching["advisories"] == missing["advisories"] == []
        assert matching["hidden_count"] == missing["hidden_count"] == 1

    def test_search_still_narrows_what_the_reader_may_read(self, team, gated_product, sample_user):
        """``sample_user`` owns ``team``: an insider reads every gated advisory."""
        wanted = _gated_advisory(team, gated_product, "Heap overflow")
        _gated_advisory(team, gated_product, "Something else")

        payload = list_public_advisories(_request(sample_user), team, search="heap").value or {}

        assert [a["pk"] for a in payload["advisories"]] == [wanted.id]
        assert payload["hidden_count"] == 0

    def test_an_advisory_gated_after_the_visibility_pass_is_not_projected(self, team, gated_product):
        """The reload for the projection is authorized again, so a change in between cannot leak a gated row."""
        advisory = SecurityAdvisory.objects.create(team=team, title="Was public")
        AdvisoryProduct.objects.create(advisory=advisory, product=gated_product)
        publish(advisory, visibility=SecurityAdvisory.Visibility.PUBLIC)
        load = trust_center._readable_queryset

        def gated_in_between(team_arg):
            SecurityAdvisory.objects.filter(pk=advisory.pk).update(visibility=SecurityAdvisory.Visibility.GATED)
            return load(team_arg)

        with patch.object(trust_center, "_readable_queryset", side_effect=gated_in_between):
            payload = list_public_advisories(_request(), team).value or {}

        assert payload["advisories"] == []
        assert payload["total"] == 0
        assert payload["hidden_count"] == 1

    def test_a_search_matching_nothing_loads_no_projection_data(self, team, gated_product, sample_user):
        """Visibility is decided on a light query; the projection graph is loaded only for shown rows."""
        _gated_advisory(team, gated_product, "Heap overflow")
        _gated_advisory(team, gated_product, "Something else")
        projection_tables = {
            model._meta.db_table for model in (AdvisoryVulnerability, AdvisoryReference, AdvisoryEvent)
        }

        with CaptureQueriesContext(connection) as queries:
            payload = list_public_advisories(_request(sample_user), team, search="no such words").value or {}

        assert payload["advisories"] == []
        assert payload["hidden_count"] == 0
        loaded = [
            q["sql"] for q in queries.captured_queries if any(f'FROM "{t}"' in q["sql"] for t in projection_tables)
        ]
        assert loaded == []


class TestBoundCredentialsReadOtherWorkspacesAsThePublic:
    def test_a_token_pinned_to_another_workspace_gets_neither_tier(self, team, other_team, sample_user):
        scope = resolve_viewer_scope(_request(sample_user, token_team=other_team), team)

        assert not scope.is_insider
        assert not scope.has_gated_grant

    def test_a_token_pinned_to_this_workspace_keeps_the_insider_tier(self, team, sample_user):
        scope = resolve_viewer_scope(_request(sample_user, token_team=team), team)

        assert scope.is_insider

    def test_a_trust_center_session_of_another_workspace_gets_neither_tier(self, team, other_team, sample_user):
        scope = resolve_viewer_scope(_request(sample_user, trust_center_scope_team=other_team), team)

        assert not scope.is_insider
        assert not scope.has_gated_grant

    def test_a_token_without_a_read_scope_gets_neither_tier(self, team, sample_user):
        token = SimpleNamespace(scopes=["artifact:publish"])
        scope = resolve_viewer_scope(_request(sample_user, access_token_record=token, token_team=team), team)

        assert not scope.is_insider
        assert not scope.has_gated_grant

    def test_an_approved_reader_with_a_pinned_token_keeps_the_gated_grant(self, team, guest_user):
        AccessRequest.objects.create(
            team=team, user=guest_user, status=AccessRequest.Status.APPROVED, decided_at=timezone.now()
        )
        token = SimpleNamespace(scopes=["component:access"])

        scope = resolve_viewer_scope(_request(guest_user, access_token_record=token, token_team=team), team)

        assert scope.has_gated_grant
        assert not scope.is_insider
