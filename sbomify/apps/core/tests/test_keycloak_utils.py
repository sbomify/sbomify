"""Tests for Keycloak utility functions."""

import pytest

from keycloak import KeycloakError


@pytest.fixture
def manager(mocker):
    mocker.patch("sbomify.apps.core.keycloak_utils.KeycloakAdmin")
    from sbomify.apps.core.keycloak_utils import KeycloakManager

    return KeycloakManager()


@pytest.mark.parametrize(("change", "call"), [("disable_user", "update_user"), ("delete_user", "delete_user")])
class TestEndingAccess:
    def test_it_calls_the_admin_api(self, manager, change, call):
        getattr(manager, change)("user-123")

        expected = ("user-123", {"enabled": False}) if change == "disable_user" else ("user-123",)
        getattr(manager.admin_client, call).assert_called_once_with(*expected)

    def test_a_user_who_is_already_gone_counts_as_done(self, manager, change, call):
        getattr(manager.admin_client, call).side_effect = KeycloakError(
            response_code=404, response_body=b'{"error":"User not found"}'
        )

        getattr(manager, change)("user-123")

    @pytest.mark.parametrize(
        "body", [b'{"error":"Realm does not exist"}', b'{"error":"Realm not found."}', b"<html>404</html>", None]
    )
    def test_a_404_that_is_not_about_the_user_reaches_the_caller(self, manager, change, call, body):
        """From the token request, for a realm that is not there, or from a proxy in front of the Admin API."""
        getattr(manager.admin_client, call).side_effect = KeycloakError(response_code=404, response_body=body)

        with pytest.raises(KeycloakError):
            getattr(manager, change)("user-123")

    @pytest.mark.parametrize("code", [None, 401, 403, 500])
    def test_any_other_failure_reaches_the_caller(self, manager, change, call, code):
        getattr(manager.admin_client, call).side_effect = KeycloakError("no", response_code=code)

        with pytest.raises(KeycloakError):
            getattr(manager, change)("user-123")


class TestKeycloakManagerConstruction:
    def test_builds_against_the_installed_python_keycloak(self, settings):
        """No mocks: a KeycloakAdmin attribute the pinned library lacks must fail here.

        Constructing the clients makes no request; the token is fetched on first use.
        """
        from sbomify.apps.core.keycloak_utils import KeycloakManager

        settings.KEYCLOAK_SERVER_URL = "https://keycloak.example.com/"
        settings.KEYCLOAK_REALM = "sbomify"
        settings.KEYCLOAK_ADMIN_USERNAME = "admin"
        settings.KEYCLOAK_ADMIN_PASSWORD = "secret"
        settings.KEYCLOAK_CLIENT_ID = "sbomify"
        settings.KEYCLOAK_CLIENT_SECRET = "client-secret"

        manager = KeycloakManager()

        connection = manager.admin_client.connection
        assert connection.server_url == "https://keycloak.example.com/"
        assert connection.realm_name == "sbomify"
        assert connection.user_realm_name == "master"
        assert connection.username == "admin"
        assert manager.master_admin.connection.realm_name == "master"

    def test_without_an_administrator_the_client_signs_in_as_itself(self, settings):
        from sbomify.apps.core.keycloak_utils import KeycloakManager

        settings.KEYCLOAK_ADMIN_USERNAME = ""
        settings.KEYCLOAK_ADMIN_PASSWORD = ""
        settings.KEYCLOAK_CLIENT_ID = "sbomify"
        settings.KEYCLOAK_CLIENT_SECRET = "client-secret"
        settings.KEYCLOAK_REALM = "sbomify"

        connection = KeycloakManager().admin_client.connection

        assert connection.grant_type == "client_credentials"
        assert (connection.client_id, connection.client_secret_key) == ("sbomify", "client-secret")
        assert connection.realm_name == "sbomify"
        assert connection.user_realm_name in (None, "sbomify")


class TestKeycloakEventPolling:
    def test_poll_calls_the_installed_get_events(self, settings, mocker):
        """Only the HTTP call is faked, so a keyword the pinned get_events lacks fails here."""
        from requests import Response

        from keycloak.openid_connection import KeycloakOpenIDConnection
        from sbomify.apps.core.keycloak_events import KeycloakEventPoller

        settings.KEYCLOAK_SERVER_URL = "https://keycloak.example.com/"
        settings.KEYCLOAK_REALM = "sbomify"
        settings.KEYCLOAK_ADMIN_USERNAME = "admin"
        settings.KEYCLOAK_ADMIN_PASSWORD = "secret"
        settings.KEYCLOAK_CLIENT_ID = "sbomify"
        settings.KEYCLOAK_CLIENT_SECRET = "client-secret"

        response = Response()
        response.status_code = 200
        response._content = b'[{"type": "UPDATE_PROFILE", "userId": "u1"}]'
        raw_get = mocker.patch.object(KeycloakOpenIDConnection, "raw_get", return_value=response)

        events = KeycloakEventPoller().poll_events()

        assert events == [{"type": "UPDATE_PROFILE", "userId": "u1"}]
        query = raw_get.call_args.kwargs
        assert "dateFrom" in query
        assert "UPDATE_PROFILE" in query["type"]
