from __future__ import annotations

import json

import pytest

from sbomify.apps.controls.models import ControlCatalog, ControlStatus
from sbomify.apps.controls.services.catalog_service import activate_builtin_catalog
from sbomify.apps.core.tests.shared_fixtures import get_api_headers


@pytest.mark.django_db
class TestCatalogActivation:
    """Test catalog activation API endpoint."""

    def test_activate_catalog_returns_201(self, authenticated_api_client, sample_team_with_owner_member):
        client, access_token = authenticated_api_client
        headers = get_api_headers(access_token)

        response = client.post(
            "/api/v1/controls/catalogs/activate/",
            data=json.dumps({"catalog_name": "soc2-type2"}),
            content_type="application/json",
            **headers,
        )

        assert response.status_code == 201
        data = response.json()
        assert data["name"] == "SOC 2 Type II"
        assert data["source"] == "builtin"
        assert data["is_active"] is True

    def test_duplicate_activation_returns_existing(self, authenticated_api_client, sample_team_with_owner_member):
        client, access_token = authenticated_api_client
        headers = get_api_headers(access_token)

        r1 = client.post(
            "/api/v1/controls/catalogs/activate/",
            data=json.dumps({"catalog_name": "soc2-type2"}),
            content_type="application/json",
            **headers,
        )
        r2 = client.post(
            "/api/v1/controls/catalogs/activate/",
            data=json.dumps({"catalog_name": "soc2-type2"}),
            content_type="application/json",
            **headers,
        )

        assert r1.status_code == 201
        assert r2.status_code == 201
        assert r1.json()["id"] == r2.json()["id"]

    def test_activate_unknown_catalog_returns_404(self, authenticated_api_client, sample_team_with_owner_member):
        client, access_token = authenticated_api_client
        headers = get_api_headers(access_token)

        response = client.post(
            "/api/v1/controls/catalogs/activate/",
            data=json.dumps({"catalog_name": "nonexistent"}),
            content_type="application/json",
            **headers,
        )

        assert response.status_code == 404

    def test_read_only_scoped_token_cannot_activate(self, authenticated_api_client, sample_team_with_owner_member):
        """A read-only token must not perform an admin write, even for an owner.

        The catalog writes authorize through can("controls:manage"), so the token
        action-scope gate runs: a bare role check let a read-only token through.
        """
        from sbomify.apps.core.authz import SCOPE_PRESETS

        client, access_token = authenticated_api_client
        access_token.scopes = SCOPE_PRESETS["read_only"]
        access_token.save(update_fields=["scopes"])
        headers = get_api_headers(access_token)

        response = client.post(
            "/api/v1/controls/catalogs/activate/",
            data=json.dumps({"catalog_name": "soc2-type2"}),
            content_type="application/json",
            **headers,
        )

        assert response.status_code == 403
        # The holder is an owner, so the refusal names the token, not the role.
        assert response.json()["detail"] == "This API token's scope does not allow changing controls"
        assert not ControlCatalog.objects.filter(team=sample_team_with_owner_member.team).exists()


@pytest.mark.django_db
class TestListCatalogs:
    """Test catalog listing API endpoint."""

    def test_list_catalogs(self, authenticated_api_client, sample_team_with_owner_member):
        client, access_token = authenticated_api_client
        headers = get_api_headers(access_token)
        team = sample_team_with_owner_member.team

        activate_builtin_catalog(team, "soc2-type2")

        response = client.get("/api/v1/controls/catalogs/", **headers)

        assert response.status_code == 200
        data = response.json()
        assert len(data) == 1
        assert data[0]["name"] == "SOC 2 Type II"

    def test_list_catalogs_empty(self, authenticated_api_client, sample_team_with_owner_member):
        client, access_token = authenticated_api_client
        headers = get_api_headers(access_token)

        response = client.get("/api/v1/controls/catalogs/", **headers)

        assert response.status_code == 200
        data = response.json()
        assert len(data) == 0


@pytest.mark.django_db
class TestCatalogDetail:
    """Test catalog detail API endpoint."""

    def test_get_catalog_detail(self, authenticated_api_client, sample_team_with_owner_member):
        client, access_token = authenticated_api_client
        headers = get_api_headers(access_token)
        team = sample_team_with_owner_member.team

        result = activate_builtin_catalog(team, "soc2-type2")
        assert result.ok
        catalog = result.value

        response = client.get(f"/api/v1/controls/catalogs/{catalog.id}/", **headers)

        assert response.status_code == 200
        data = response.json()
        assert data["name"] == "SOC 2 Type II"
        assert data["controls_count"] > 0

    def test_get_nonexistent_catalog(self, authenticated_api_client, sample_team_with_owner_member):
        client, access_token = authenticated_api_client
        headers = get_api_headers(access_token)

        response = client.get("/api/v1/controls/catalogs/nonexistent123/", **headers)

        assert response.status_code == 404


@pytest.mark.django_db
class TestCatalogUpdate:
    """Test catalog PATCH (toggle is_active) endpoint."""

    def test_toggle_catalog_active(self, authenticated_api_client, sample_team_with_owner_member):
        client, access_token = authenticated_api_client
        headers = get_api_headers(access_token)
        team = sample_team_with_owner_member.team

        result = activate_builtin_catalog(team, "soc2-type2")
        assert result.ok
        catalog = result.value

        response = client.patch(
            f"/api/v1/controls/catalogs/{catalog.id}/",
            data=json.dumps({"is_active": False}),
            content_type="application/json",
            **headers,
        )

        assert response.status_code == 200
        data = response.json()
        assert data["is_active"] is False


@pytest.mark.django_db
class TestCatalogDelete:
    """Test catalog deletion endpoint."""

    def test_delete_catalog(self, authenticated_api_client, sample_team_with_owner_member):
        client, access_token = authenticated_api_client
        headers = get_api_headers(access_token)
        team = sample_team_with_owner_member.team

        result = activate_builtin_catalog(team, "soc2-type2")
        assert result.ok
        catalog = result.value

        response = client.delete(f"/api/v1/controls/catalogs/{catalog.id}/", **headers)

        assert response.status_code == 204
        assert not ControlCatalog.objects.filter(id=catalog.id).exists()


@pytest.mark.django_db
class TestStatusUpsert:
    """Test control status upsert endpoint."""

    def test_upsert_status(self, authenticated_api_client, sample_team_with_owner_member, sample_controls):
        client, access_token = authenticated_api_client
        headers = get_api_headers(access_token)
        control = sample_controls[0]

        response = client.put(
            f"/api/v1/controls/controls/{control.id}/status/",
            data=json.dumps({"status": "compliant", "notes": "All good"}),
            content_type="application/json",
            **headers,
        )

        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "compliant"
        assert data["notes"] == "All good"

    def test_upsert_status_invalid(self, authenticated_api_client, sample_team_with_owner_member, sample_controls):
        client, access_token = authenticated_api_client
        headers = get_api_headers(access_token)
        control = sample_controls[0]

        response = client.put(
            f"/api/v1/controls/controls/{control.id}/status/",
            data=json.dumps({"status": "invalid_status"}),
            content_type="application/json",
            **headers,
        )

        assert response.status_code == 400

    def test_upsert_status_updates_existing(
        self, authenticated_api_client, sample_team_with_owner_member, sample_controls
    ):
        client, access_token = authenticated_api_client
        headers = get_api_headers(access_token)
        control = sample_controls[0]

        # First upsert
        client.put(
            f"/api/v1/controls/controls/{control.id}/status/",
            data=json.dumps({"status": "partial"}),
            content_type="application/json",
            **headers,
        )

        # Second upsert to update
        response = client.put(
            f"/api/v1/controls/controls/{control.id}/status/",
            data=json.dumps({"status": "compliant", "notes": "Now fully compliant"}),
            content_type="application/json",
            **headers,
        )

        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "compliant"
        assert data["notes"] == "Now fully compliant"

        # Only one status record should exist
        assert ControlStatus.objects.filter(control=control, product__isnull=True).count() == 1


@pytest.mark.django_db
class TestBulkUpdate:
    """Test bulk status update endpoint."""

    def test_bulk_update(self, authenticated_api_client, sample_team_with_owner_member, sample_controls):
        client, access_token = authenticated_api_client
        headers = get_api_headers(access_token)

        items = [
            {"control_id": sample_controls[0].id, "status": "compliant"},
            {"control_id": sample_controls[1].id, "status": "partial", "notes": "In progress"},
        ]

        response = client.post(
            "/api/v1/controls/status/bulk/",
            data=json.dumps({"items": items}),
            content_type="application/json",
            **headers,
        )

        assert response.status_code == 200
        data = response.json()
        assert data["updated"] == 2

    def test_bulk_update_invalid_status(self, authenticated_api_client, sample_team_with_owner_member, sample_controls):
        client, access_token = authenticated_api_client
        headers = get_api_headers(access_token)

        items = [
            {"control_id": sample_controls[0].id, "status": "invalid_status"},
        ]

        response = client.post(
            "/api/v1/controls/status/bulk/",
            data=json.dumps({"items": items}),
            content_type="application/json",
            **headers,
        )

        assert response.status_code == 400


@pytest.mark.django_db
class TestListControls:
    """Test controls listing endpoint."""

    def test_list_controls_with_statuses(
        self, authenticated_api_client, sample_team_with_owner_member, sample_catalog, sample_controls
    ):
        client, access_token = authenticated_api_client
        headers = get_api_headers(access_token)

        response = client.get(f"/api/v1/controls/catalogs/{sample_catalog.id}/controls/", **headers)

        assert response.status_code == 200
        data = response.json()
        assert len(data) == 3
        assert data[0]["control_id"] == "CC6.1"


@pytest.mark.django_db
class TestTokenReadScope:
    """A controls read endpoint now routes through can(), so a narrow-scoped
    token (no read scope) is denied — it previously bypassed the token-scope gate
    and could enumerate private workspace controls data.
    """

    def test_list_catalogs_enforces_token_read_scope(self, sample_team_with_owner_member):
        from django.test import Client

        from sbomify.apps.access_tokens.models import AccessToken
        from sbomify.apps.access_tokens.utils import create_personal_access_token
        from sbomify.apps.core.authz import SCOPE_PRESETS

        team = sample_team_with_owner_member.team
        user = sample_team_with_owner_member.user
        url = "/api/v1/controls/catalogs/"

        def tok(scopes):
            s = create_personal_access_token(user)
            AccessToken.objects.create(user=user, encoded_token=s, description="t", team=team, scopes=scopes)
            return s

        client = Client()
        # publish-only token: no read scope -> 403 (was 200 before the fix)
        pub = tok(["artifact:publish"])
        assert client.get(url, HTTP_AUTHORIZATION=f"Bearer {pub}").status_code == 403
        # read-only preset (includes workspace:read) -> 200
        ro = tok(SCOPE_PRESETS["read_only"])
        assert client.get(url, HTTP_AUTHORIZATION=f"Bearer {ro}").status_code == 200
        # unscoped (full) token -> 200, unchanged
        full = tok(None)
        assert client.get(url, HTTP_AUTHORIZATION=f"Bearer {full}").status_code == 200


@pytest.mark.django_db
class TestPublicSummary:
    """Test public controls summary endpoint (no auth required)."""

    def test_public_summary(self, sample_team_with_owner_member):
        from django.test import Client

        team = sample_team_with_owner_member.team
        result = activate_builtin_catalog(team, "soc2-type2")
        # Activating tracks the framework; the public endpoint needs the
        # separate decision to publish it.
        result.value.is_published = True
        result.value.save(update_fields=["is_published"])

        from sbomify.apps.controls.models import ControlStatus

        control = result.value.controls.first()
        ControlStatus.objects.create(control=control, product=None, status=ControlStatus.Status.COMPLIANT)

        client = Client()
        response = client.get(f"/api/v1/controls/public/{team.key}/")

        assert response.status_code == 200
        data = response.json()
        assert data["catalog_name"] == "SOC 2 Type II"
        assert data["passing_count"] == 1
        assert len(data["categories"]) == 1
        assert not {"total", "addressed", "percentage", "by_status"} & data.keys()
        assert data["categories"][0]["controls"] == [{"control_id": control.control_id, "title": control.title}]
        # A minute rather than an hour: taking a framework down promises the
        # score goes with it, and the cache window is how long that can be a lie.
        assert response["Cache-Control"] == "public, max-age=60"

    def test_public_summary_no_catalog(self, sample_team_with_owner_member):
        from django.test import Client

        team = sample_team_with_owner_member.team

        client = Client()
        response = client.get(f"/api/v1/controls/public/{team.key}/")

        assert response.status_code == 404

    def test_public_summary_invalid_workspace(self):
        from django.test import Client

        client = Client()
        response = client.get("/api/v1/controls/public/invalid_key/")

        assert response.status_code == 404


def _oscal_catalog(padding: int = 0) -> bytes:
    catalog = {
        "catalog": {
            "uuid": "11111111-2222-4333-8444-555555555555",
            "metadata": {"title": "Imported", "version": "1.0", "oscal-version": "1.1.0", "remarks": "x" * padding},
            "groups": [{"id": "ac", "title": "Access Control", "controls": [{"id": "ac-1", "title": "Policy"}]}],
        }
    }
    return json.dumps(catalog).encode()


@pytest.mark.django_db
class TestOscalImportBody:
    """A catalog is larger than a JSON call may be, so the import reads its body with its own limit."""

    URL = "/api/v1/controls/catalogs/import-oscal/"

    def test_a_catalog_over_the_json_body_ceiling_is_imported(
        self, authenticated_api_client, sample_team_with_owner_member, settings
    ):
        client, access_token = authenticated_api_client

        body = _oscal_catalog(padding=settings.DATA_UPLOAD_MAX_MEMORY_SIZE)
        response = client.post(self.URL, data=body, content_type="application/json", **get_api_headers(access_token))

        assert response.status_code == 201, response.content[:300]

    def test_a_catalog_over_its_own_limit_is_refused(
        self, authenticated_api_client, sample_team_with_owner_member, monkeypatch
    ):
        from sbomify.apps.controls import apis

        monkeypatch.setattr(apis, "_MAX_OSCAL_SIZE", 64)
        client, access_token = authenticated_api_client

        response = client.post(
            self.URL, data=_oscal_catalog(), content_type="application/json", **get_api_headers(access_token)
        )

        assert response.status_code == 400
        assert response.json()["detail"] == "Request body too large. Maximum upload size is 20 MB."

    def test_a_body_the_csrf_check_already_read_is_a_400(
        self, authenticated_api_client, sample_team_with_owner_member, mocker
    ):
        """A multipart body sent with a session is read as a form by the CSRF check, and cannot be read again."""
        from django.http import RawPostDataException

        from sbomify.apps.controls import apis

        mocker.patch.object(apis, "read_body", side_effect=RawPostDataException)
        client, access_token = authenticated_api_client

        response = client.post(
            self.URL, data=_oscal_catalog(), content_type="application/json", **get_api_headers(access_token)
        )

        assert response.status_code == 400
        assert "raw request body" in response.json()["detail"]
