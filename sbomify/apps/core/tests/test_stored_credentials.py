"""The credentials of connected services, as they are kept in the database."""

from __future__ import annotations

import base64
from datetime import timedelta
from importlib import import_module
from io import StringIO

import pytest
from allauth.socialaccount.models import SocialAccount, SocialToken
from django.apps import apps
from django.core.exceptions import FieldError, ImproperlyConfigured
from django.core.management import CommandError, call_command
from django.db import connection
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from sbomify.apps.core import credentials
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.integrations.exceptions import ProviderUnavailable
from sbomify.apps.integrations.models import Integration
from sbomify.apps.integrations.providers.slack import SLACK
from sbomify.apps.integrations.providers.vanta import VANTA
from sbomify.apps.integrations.services import connections
from sbomify.apps.integrations.services.sync import run_sync
from sbomify.apps.teams.fixtures import sample_team_with_owner_member  # noqa: F401
from sbomify.apps.vulnerability_scanning.clients import DependencyTrackAPIError, DependencyTrackClient
from sbomify.apps.vulnerability_scanning.models import DependencyTrackServer
from sbomify.apps.vulnerability_scanning.services import VulnerabilityScanningService

pytestmark = pytest.mark.django_db

KEY_A = base64.b64encode(b"a" * 32).decode()
# As `openssl rand -base64 32` may print it: the standard alphabet, not the URL-safe one.
KEY_B = base64.b64encode(b"\xfb\xff" * 16).decode()

SECRETS = {"client_secret": "vcs_secret", "access_token": "vat_secret", "refresh_token": "vrt_secret"}


@pytest.fixture(autouse=True)
def keys(settings):
    settings.CREDENTIAL_ENCRYPTION_KEY = KEY_A
    settings.CREDENTIAL_ENCRYPTION_KEY_FALLBACK = ""
    return settings


@pytest.fixture
def integration(keys, sample_team_with_owner_member) -> Integration:  # noqa: F811
    return Integration.objects.create(
        team=sample_team_with_owner_member.team,
        provider="vanta",
        client_id="vci_workspace",
        token_expires_at=timezone.now() + timedelta(hours=1),
        **SECRETS,
    )


@pytest.fixture
def server(keys) -> DependencyTrackServer:
    return DependencyTrackServer.objects.create(name="dt", url="https://dt.example.com", api_key="odt_secret")


def _columns(row) -> dict[str, str]:
    """What the database itself holds for a row."""
    names = ["api_key"] if isinstance(row, DependencyTrackServer) else list(SECRETS)
    with connection.cursor() as cursor:
        cursor.execute(f"SELECT {', '.join(names)} FROM {row._meta.db_table} WHERE id = %s", [row.pk])
        return dict(zip(names, cursor.fetchone(), strict=True))


def _secrets(integration: Integration) -> dict[str, str]:
    integration = Integration.objects.get(pk=integration.pk)
    return {name: getattr(integration, name) for name in SECRETS}


def test_a_credential_is_plain_in_python_and_unreadable_in_the_database(integration, server) -> None:
    assert _secrets(integration) == SECRETS
    assert DependencyTrackServer.objects.get().api_key == "odt_secret"

    for stored in [*_columns(integration).values(), *_columns(server).values()]:
        assert stored.startswith("fernet:")
        assert "secret" not in stored
        assert b"secret" not in base64.urlsafe_b64decode(stored.removeprefix("fernet:"))


def test_update_encrypts_too_and_empty_stays_empty(integration) -> None:
    Integration.objects.filter(pk=integration.pk).update(access_token="vat_next", refresh_token="")

    assert _columns(integration)["access_token"].startswith("fernet:")
    assert _columns(integration)["refresh_token"] == ""
    assert _secrets(integration) == {**SECRETS, "access_token": "vat_next", "refresh_token": ""}


def test_a_key_longer_than_the_old_column_fits(server) -> None:
    server.api_key = "k" * 255
    server.save()

    assert DependencyTrackServer.objects.get().api_key == "k" * 255


def test_the_key_can_be_replaced(integration, server, keys) -> None:
    keys.CREDENTIAL_ENCRYPTION_KEY, keys.CREDENTIAL_ENCRYPTION_KEY_FALLBACK = KEY_B, KEY_A
    assert _secrets(integration) == SECRETS, "the old key still reads"

    call_command("encrypt_credentials", stdout=StringIO())
    keys.CREDENTIAL_ENCRYPTION_KEY_FALLBACK = ""

    assert _secrets(integration) == SECRETS, "the new key alone reads everything"
    assert DependencyTrackServer.objects.get().api_key == "odt_secret"


def test_rows_from_before_the_key_are_readable_and_get_encrypted(integration, server, keys) -> None:
    keys.CREDENTIAL_ENCRYPTION_KEY = ""
    Integration.objects.filter(pk=integration.pk).update(**SECRETS)
    DependencyTrackServer.objects.update(api_key="odt_secret")
    assert _columns(integration) == SECRETS, "without a key nothing changes for an existing install"
    assert _columns(server) == {"api_key": "odt_secret"}
    updated_at = Integration.objects.get(pk=integration.pk).updated_at

    keys.CREDENTIAL_ENCRYPTION_KEY = KEY_A
    assert _secrets(integration) == SECRETS
    call_command("encrypt_credentials", stdout=StringIO())

    assert all(stored.startswith("fernet:") for stored in [*_columns(integration).values(), *_columns(server).values()])
    assert _secrets(integration) == SECRETS
    assert Integration.objects.get(pk=integration.pk).updated_at == updated_at, "a running sync reads this as its own"


def test_decrypting_prepares_a_rollback(integration, keys) -> None:
    with pytest.raises(CommandError, match="Move CREDENTIAL_ENCRYPTION_KEY"):
        call_command("encrypt_credentials", decrypt=True, stdout=StringIO())

    keys.CREDENTIAL_ENCRYPTION_KEY, keys.CREDENTIAL_ENCRYPTION_KEY_FALLBACK = "", KEY_A
    with pytest.raises(CommandError, match="is not set"):
        call_command("encrypt_credentials", stdout=StringIO())
    call_command("encrypt_credentials", decrypt=True, stdout=StringIO())

    assert _columns(integration) == SECRETS


@pytest.mark.parametrize("key", [KEY_B, ""], ids=["another-key", "no-key"])
class TestWrongKey:
    def test_a_connection_reports_it_and_stays_connected(
        self, integration, keys, key, sample_team_with_owner_member  # noqa: F811
    ) -> None:
        keys.VANTA_OAUTH_TOKEN_URL = "https://api.vanta.example/oauth/token"
        keys.VANTA_API_BASE_URL = "https://api.vanta.example"
        keys.CREDENTIAL_ENCRYPTION_KEY = key
        before = _columns(integration)
        integration = Integration.objects.get(pk=integration.pk)

        with pytest.raises(ProviderUnavailable, match="cannot decrypt"):
            connections.access_token(integration, VANTA)
        with pytest.raises(ProviderUnavailable, match="cannot decrypt"):
            connections.access_token(integration, SLACK)
        assert "cannot decrypt" in (run_sync(integration).error or "")

        integration.refresh_from_db()
        assert integration.status == Integration.Status.CONNECTED
        client = Client()
        setup_authenticated_client_session(
            client, sample_team_with_owner_member.team, sample_team_with_owner_member.user
        )
        team_key = sample_team_with_owner_member.team.key
        panel = client.get(reverse("integrations:panel", kwargs={"workspace_key": team_key}), HTTP_HX_REQUEST="true")
        assert panel.status_code == 200
        assert b"cannot decrypt" in panel.content
        assert b"fernet:" not in panel.content

        integration.save()
        assert _columns(integration) == before, "saving the row keeps the encrypted value"

    def test_a_connection_can_be_removed(self, integration, keys, key) -> None:
        keys.CREDENTIAL_ENCRYPTION_KEY = key
        Integration.objects.filter(pk=integration.pk).update(provider="slack")

        result = connections.disconnect(integration.team, "slack")

        assert result.value is True, "the provider may still accept it, because it could not be asked"
        assert not Integration.objects.exists()

    def test_dependency_track_reports_it(self, server, keys, key, admin_user) -> None:
        keys.CREDENTIAL_ENCRYPTION_KEY = key
        server = DependencyTrackServer.objects.get()

        with pytest.raises(DependencyTrackAPIError, match="cannot be decrypted"):
            DependencyTrackClient(server.url, server.api_key)
        health = VulnerabilityScanningService().check_dependency_track_server_health(server)
        assert health["status"] == "unhealthy"
        assert "cannot be decrypted" in health["error"]

        client = Client()
        client.force_login(admin_user)
        for page in (
            reverse("admin:vulnerability_scanning_dependencytrackserver_changelist"),
            reverse("admin:vulnerability_scanning_dependencytrackserver_change", args=[server.pk]),
        ):
            response = client.get(page)
            assert response.status_code == 200
            assert b"fernet:" not in response.content

        before = _columns(server)
        _rename_in_the_admin_site(client, server)
        assert _columns(server) == before, "the right key can still read it later"

    def test_the_command_leaves_it_and_says_so(self, server, keys, key) -> None:
        keys.CREDENTIAL_ENCRYPTION_KEY = key
        before = _columns(server)

        with pytest.raises(CommandError, match="1 rows hold a credential that none of the configured keys can read"):
            call_command("encrypt_credentials", decrypt=not key, stdout=StringIO())

        assert _columns(server) == before


def _rename_in_the_admin_site(client: Client, server: DependencyTrackServer) -> None:
    """Save the server's form with the API key field left blank, as it is shown."""
    response = client.post(
        reverse("admin:vulnerability_scanning_dependencytrackserver_change", args=[server.pk]),
        {"name": "renamed", "url": server.url, "api_key": "", "priority": 1, "max_concurrent_scans": 1},
    )
    assert response.status_code == 302
    assert DependencyTrackServer.objects.get(pk=server.pk).name == "renamed"


def test_a_blank_api_key_in_the_admin_site_keeps_the_stored_one(server, admin_user) -> None:
    client = Client()
    client.force_login(admin_user)

    _rename_in_the_admin_site(client, server)

    assert DependencyTrackServer.objects.get().api_key == "odt_secret"


def test_a_filter_on_an_encrypted_column_is_an_error(integration) -> None:
    with pytest.raises(FieldError):
        Integration.objects.filter(access_token="vat_secret").exists()
    assert Integration.objects.filter(access_token__isnull=False).exists()


def test_a_shared_slack_token_is_not_revoked(integration, sample_team_with_owner_member, monkeypatch) -> None:  # noqa: F811
    """Two rows with one token hold different texts, so the comparison has to decrypt."""
    from sbomify.apps.teams.models import Workspace

    def fail(*args):
        raise AssertionError("another workspace still uses this token")

    monkeypatch.setattr(connections, "_revoke", fail)
    other = Workspace.objects.create(name="Other")
    for team in (sample_team_with_owner_member.team, other):
        Integration.objects.create(team=team, provider="slack", access_token="xoxb-shared")

    assert connections.disconnect(other, "slack").value is False


def test_a_slack_token_is_not_revoked_while_another_one_is_unreadable(
    integration, keys, sample_team_with_owner_member, monkeypatch  # noqa: F811
) -> None:
    """The unreadable one may be the same token, and the other workspace needs it when the key is back."""
    from sbomify.apps.teams.models import Workspace

    def fail(*args):
        raise AssertionError("another workspace may still use this token")

    monkeypatch.setattr(connections, "_revoke", fail)
    Integration.objects.create(team=sample_team_with_owner_member.team, provider="slack", access_token="xoxb-shared")
    keys.CREDENTIAL_ENCRYPTION_KEY = KEY_B
    other = Workspace.objects.create(name="Other")
    Integration.objects.create(team=other, provider="slack", access_token="xoxb-shared")

    assert connections.disconnect(other, "slack").value is True, "the provider may still accept it"


@pytest.mark.parametrize("bad", ["too-short", "change-me-in-production", "é" * 44])
@pytest.mark.parametrize("name", ["CREDENTIAL_ENCRYPTION_KEY", "CREDENTIAL_ENCRYPTION_KEY_FALLBACK"])
def test_a_malformed_key_is_refused_without_showing_it(keys, name, bad) -> None:
    setattr(keys, name, bad)

    with pytest.raises(ImproperlyConfigured, match="openssl rand -base64 32") as refused:
        credentials.cipher()

    assert bad not in str(refused.value)


def test_a_system_check_warns_until_there_is_a_key(keys) -> None:
    assert credentials.check_encryption_key() == []

    keys.CREDENTIAL_ENCRYPTION_KEY = ""

    assert [warning.id for warning in credentials.check_encryption_key()] == ["sbomify.W001"]


def test_sign_in_tokens_are_deleted_without_a_key_too(sample_team_with_owner_member, keys) -> None:  # noqa: F811
    keys.CREDENTIAL_ENCRYPTION_KEY = ""
    account = SocialAccount.objects.create(user=sample_team_with_owner_member.user, provider="keycloak", uid="1")
    SocialToken.objects.create(account=account, token="access", token_secret="refresh")

    with pytest.raises(CommandError, match="is not set"):
        call_command("encrypt_credentials", stdout=StringIO())

    assert not SocialToken.objects.exists()


def test_stored_sign_in_tokens_are_deleted(sample_team_with_owner_member) -> None:  # noqa: F811
    account = SocialAccount.objects.create(user=sample_team_with_owner_member.user, provider="keycloak", uid="1")
    migration = import_module("sbomify.apps.access_tokens.migrations.0013_delete_sign_in_tokens")
    for delete in (lambda: migration.delete_sign_in_tokens(apps, None), lambda: call_command("encrypt_credentials", stdout=StringIO())):
        SocialToken.objects.create(account=account, token="access", token_secret="refresh")
        delete()
        assert not SocialToken.objects.exists()
    assert SocialAccount.objects.filter(pk=account.pk).exists()
