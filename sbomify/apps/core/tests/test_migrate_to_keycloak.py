"""The one-off command that copies sbomify users into Keycloak."""

from __future__ import annotations

from collections.abc import Iterator
from io import StringIO
from unittest.mock import MagicMock, patch

import pytest
from django.core.management import call_command
from django.core.management.base import CommandError
from django.utils import timezone

from sbomify.apps.core.models import User

pytestmark = pytest.mark.django_db


@pytest.fixture
def admin() -> Iterator[MagicMock]:
    """The Keycloak Admin API, with nobody in the realm yet."""
    with (
        patch("sbomify.apps.core.keycloak_utils.KeycloakAdmin") as admin_class,
        patch("sbomify.apps.core.keycloak_utils.KeycloakOpenID"),
    ):
        client = admin_class.return_value
        client.get_users.return_value = []
        client.create_user.return_value = "new-id"
        yield client


def _run(*args: str) -> str:
    out = StringIO()
    call_command("migrate_to_keycloak", *args, stdout=out)
    return out.getvalue()


def test_a_new_user_gets_a_temporary_password(admin: MagicMock) -> None:
    User.objects.create_user(username="ada", email="ada@example.com")

    out = _run("--skip-realm-setup")

    admin.create_user.assert_called_once()
    user_id, _password, temporary = admin.set_user_password.call_args.args
    assert (user_id, temporary) == ("new-id", True)
    assert "1 users migrated successfully, 0 already in Keycloak, 0 failed" in out


def test_a_user_already_in_keycloak_keeps_their_password(admin: MagicMock) -> None:
    User.objects.create_user(username="ada", email="ada@example.com")
    admin.get_users.return_value = [{"id": "existing-id", "email": "ada@example.com"}]

    out = _run("--skip-realm-setup", "--send-reset-emails")

    admin.create_user.assert_not_called()
    admin.set_user_password.assert_not_called()
    admin.send_update_account.assert_not_called()
    assert "0 users migrated successfully, 1 already in Keycloak, 0 failed" in out


def test_the_email_lookup_is_exact(admin: MagicMock) -> None:
    """Keycloak matches part of an address unless told otherwise."""
    User.objects.create_user(username="ada", email="ada@example.com")

    _run("--skip-realm-setup")

    assert admin.get_users.call_args.args[0] == {"email": "ada@example.com", "exact": True}


def test_only_people_with_a_live_account_are_migrated(admin: MagicMock) -> None:
    User.objects.create_user(username="ada", email="ada@example.com")
    User.objects.create_user(username="gone", email="gone@example.com", is_active=False, deleted_at=timezone.now())
    User.objects.create_user(username="oidc-bot-abc", email="oidc-bot-abc@sbomify.local")

    _run("--skip-realm-setup")

    assert [call.args[0]["email"] for call in admin.create_user.call_args_list] == ["ada@example.com"]


def test_a_deleted_account_cannot_be_migrated_by_address(admin: MagicMock) -> None:
    User.objects.create_user(username="gone", email="gone@example.com", is_active=False, deleted_at=timezone.now())

    with pytest.raises(CommandError, match="not found"):
        _run("--skip-realm-setup", "--user-email", "gone@example.com")


@pytest.mark.parametrize("env_file", ["missing", "present", "unwritable"])
def test_the_client_secret_is_never_printed(admin: MagicMock, settings, tmp_path, env_file: str) -> None:
    settings.BASE_DIR = tmp_path
    settings.KEYCLOAK_ADMIN_USERNAME = settings.KEYCLOAK_ADMIN_PASSWORD = "administrator"
    if env_file != "missing":
        (tmp_path / ".env").write_text("DEBUG=True\n")
    admin.get_realms.return_value = [{"realm": settings.KEYCLOAK_REALM}]
    admin.get_clients.return_value = []
    admin.get_client_secrets.return_value = {"value": "generated-client-secret"}
    write = patch(
        "sbomify.apps.core.management.commands.migrate_to_keycloak.Command.update_env_file",
        side_effect=OSError("read-only file system"),
    )

    if env_file == "unwritable":
        with write:
            out = _run()
    else:
        out = _run()

    assert "KEYCLOAK_CLIENT_SECRET" in out
    assert "generated-client-secret" not in out
    if env_file == "present":
        assert "KEYCLOAK_CLIENT_SECRET=generated-client-secret" in (tmp_path / ".env").read_text()
