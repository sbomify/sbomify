import os
from urllib.parse import urlencode

import pytest
from django.contrib.auth import SESSION_KEY
from django.contrib.auth.base_user import AbstractBaseUser
from django.contrib.messages import get_messages
from django.core.mail import EmailMessage
from django.http import HttpResponse
from django.test import Client, override_settings
from django.urls import reverse
from pytest_mock import MockerFixture

from sbomify.apps.access_tokens.models import AccessToken


def _clear_current_team(client: Client) -> None:
    """Clear current_team from session to prevent redirect to team tokens page."""
    session = client.session
    if "current_workspace" in session:
        del session["current_workspace"]
    session.save()


@pytest.mark.django_db
def test_homepage():
    client = Client()
    response: HttpResponse = client.get(reverse("core:home"))
    assert response.status_code == 302


@pytest.mark.django_db
def test_dashboard_is_only_accessible_when_logged_in(sample_user: AbstractBaseUser):  # noqa: F811
    client = Client()
    response: HttpResponse = client.get(reverse("core:dashboard"))
    assert response.status_code == 302

    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])

    # New users are redirected to onboarding wizard - set has_completed_wizard=True to skip
    session = client.session
    if "current_workspace" in session:
        session["current_workspace"]["has_completed_wizard"] = True
        session.save()

    # Mark plan as selected so the plan selection redirect is skipped
    from sbomify.apps.teams.models import Member

    member = Member.objects.filter(user=sample_user, is_default_team=True).first()
    if member:
        member.team.has_selected_billing_plan = True
        member.team.save(update_fields=["has_selected_billing_plan"])

    response: HttpResponse = client.get(reverse("core:dashboard"))
    assert response.status_code == 200


@pytest.mark.django_db
def test_access_token_creation_blocked_without_workspace(sample_user: AbstractBaseUser):  # noqa: F811
    """Token creation via legacy settings POST is blocked without a workspace context."""
    client = Client()
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])

    _clear_current_team(client)

    uri = reverse("core:settings")
    form_data = urlencode({"description": "Test Token"})
    response = client.post(uri, form_data, content_type="application/x-www-form-urlencoded")
    assert response.status_code == 200
    msgs = list(get_messages(response.wsgi_request))
    assert any("Tokens can only be created from a workspace" in m.message for m in msgs)
    access_tokens = AccessToken.objects.filter(user=sample_user).all()
    assert len(access_tokens) == 0


@pytest.mark.django_db
def test_logout_redirect(sample_user: AbstractBaseUser):
    client = Client()
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])

    with override_settings(
        KEYCLOAK_SERVER_URL="https://test-domain.com",
        KEYCLOAK_REALM="sbomify",
        APP_BASE_URL="http://test-return.url",
        KEYCLOAK_CLIENT_ID="sbomify",
        KEYCLOAK_PUBLIC_URL="https://test-domain.com/",
    ):
        response: HttpResponse = client.get(reverse("core:logout"))
        assert response.status_code == 302
        assert response.url.startswith("https://test-domain.com/realms/sbomify/protocol/openid-connect/logout?")
        assert "client_id=sbomify" in response.url
        expected_redirect = "post_logout_redirect_uri=http%3A%2F%2Ftest-return.url"
        assert expected_redirect in response.url


@pytest.mark.django_db
def test_logout_view(client: Client, sample_user: AbstractBaseUser):
    """Test that logout view works correctly."""
    client.force_login(sample_user)
    with override_settings(
        KEYCLOAK_SERVER_URL="https://test-domain.com",
        KEYCLOAK_REALM="sbomify",
        APP_BASE_URL="http://test-return.url",
        KEYCLOAK_CLIENT_ID="sbomify",
        KEYCLOAK_PUBLIC_URL="https://test-domain.com/",
    ):
        response = client.get(reverse("core:logout"))
        assert response.status_code == 302
        assert response.url.startswith("https://test-domain.com/realms/sbomify/protocol/openid-connect/logout?")
        assert "client_id=sbomify" in response.url
        expected_redirect = "post_logout_redirect_uri=http%3A%2F%2Ftest-return.url"
        assert expected_redirect in response.url


@pytest.mark.django_db
def test_logout_redirects_browser_to_public_keycloak_url(client: Client, sample_user: AbstractBaseUser):
    """Logout sends the browser to KEYCLOAK_PUBLIC_URL, not the internal server URL."""
    client.force_login(sample_user)
    with override_settings(
        KEYCLOAK_SERVER_URL="http://keycloak.internal:8080/",
        KEYCLOAK_PUBLIC_URL="https://sso.example.com/",
        KEYCLOAK_REALM="sbomify",
        APP_BASE_URL="http://test-return.url",
        KEYCLOAK_CLIENT_ID="sbomify",
    ):
        response = client.get(reverse("core:logout"))
        assert response.status_code == 302
        assert response.url.startswith("https://sso.example.com/realms/sbomify/protocol/openid-connect/logout?")
        assert "keycloak.internal" not in response.url


@pytest.mark.django_db
def test_logout_uses_oidc_logout_url_override(client: Client, sample_user: AbstractBaseUser):
    """OIDC_LOGOUT_URL replaces the Keycloak realm endpoint, e.g. for Auth0."""
    client.force_login(sample_user)
    with override_settings(
        KEYCLOAK_PUBLIC_URL="https://keycloak.example.com/",
        KEYCLOAK_REALM="sbomify",
        KEYCLOAK_CLIENT_ID="auth0-client",
        APP_BASE_URL="http://test-return.url",
        OIDC_LOGOUT_URL="https://tenant.auth0.com/oidc/logout",
    ):
        response = client.get(reverse("core:logout"))
        assert response.status_code == 302
        assert response.url.startswith("https://tenant.auth0.com/oidc/logout?")
        assert "keycloak.example.com" not in response.url
        assert "client_id=auth0-client" in response.url
        assert "post_logout_redirect_uri=http%3A%2F%2Ftest-return.url" in response.url


@pytest.mark.django_db
def test_logout_keeps_query_on_oidc_logout_url(client: Client, sample_user: AbstractBaseUser):
    """A query string already on OIDC_LOGOUT_URL is merged, not doubled up with a second '?'."""
    client.force_login(sample_user)
    with override_settings(
        KEYCLOAK_CLIENT_ID="sbomify",
        APP_BASE_URL="http://test-return.url",
        OIDC_LOGOUT_URL="https://idp.example.com/logout?federated=1",
    ):
        response = client.get(reverse("core:logout"))
        assert response.status_code == 302
        assert response.url.startswith("https://idp.example.com/logout?")
        assert response.url.count("?") == 1
        assert "federated=1" in response.url
        assert "client_id=sbomify" in response.url


@pytest.mark.django_db
def test_logout_sends_id_token_hint(client: Client, sample_user: AbstractBaseUser):
    """The ID token kept at sign-in goes back as id_token_hint, which Okta requires."""
    client.force_login(sample_user)
    session = client.session
    session["oidc_id_token"] = "header.payload.signature"
    session.save()
    with override_settings(OIDC_LOGOUT_URL="https://example.okta.com/oauth2/v1/logout", APP_BASE_URL="http://t"):
        response = client.get(reverse("core:logout"))
    assert "id_token_hint=header.payload.signature" in response.url
    assert "oidc_id_token" not in client.session


@pytest.mark.django_db
def test_logout_without_id_token_omits_hint(client: Client, sample_user: AbstractBaseUser):
    client.force_login(sample_user)
    with override_settings(OIDC_LOGOUT_URL="https://idp.example.com/logout", APP_BASE_URL="http://t"):
        response = client.get(reverse("core:logout"))
    assert "id_token_hint" not in response.url


@pytest.mark.django_db
def test_logout_uses_discovered_end_session_endpoint(client: Client, sample_user: AbstractBaseUser, mocker):
    """With OIDC_DISCOVERY_URL set and no OIDC_LOGOUT_URL, logout follows the discovery document."""
    mocker.patch(
        "allauth.socialaccount.providers.openid_connect.views.OpenIDConnectOAuth2Adapter.openid_config",
        new_callable=mocker.PropertyMock,
        return_value={"end_session_endpoint": "https://login.example.com/tenant/oauth2/v2.0/logout"},
    )
    client.force_login(sample_user)
    with override_settings(
        OIDC_DISCOVERY_URL="https://login.example.com/tenant/v2.0/.well-known/openid-configuration",
        OIDC_LOGOUT_URL="",
        KEYCLOAK_PUBLIC_URL="https://keycloak.example.com/",
        APP_BASE_URL="http://t",
    ):
        response = client.get(reverse("core:logout"))
    assert response.url.startswith("https://login.example.com/tenant/oauth2/v2.0/logout?")


@pytest.mark.django_db
def test_logout_is_local_when_provider_has_no_end_session(client: Client, sample_user: AbstractBaseUser, mocker):
    """A provider without RP-initiated logout (Google, Auth0 with it off) signs out of sbomify only."""
    mocker.patch(
        "allauth.socialaccount.providers.openid_connect.views.OpenIDConnectOAuth2Adapter.openid_config",
        new_callable=mocker.PropertyMock,
        return_value={"authorization_endpoint": "https://accounts.example.com/auth"},
    )
    client.force_login(sample_user)
    with override_settings(
        OIDC_DISCOVERY_URL="https://accounts.example.com/.well-known/openid-configuration",
        OIDC_LOGOUT_URL="",
        KEYCLOAK_PUBLIC_URL="https://keycloak.example.com/",
    ):
        response = client.get(reverse("core:logout"))
    assert response.url == reverse("core:signed_out")
    assert "_auth_user_id" not in client.session


@pytest.mark.django_db
def test_delete_nonexistent_access_token(sample_user: AbstractBaseUser):
    client = Client()
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])

    response = client.post(reverse("core:delete_access_token", kwargs={"token_id": 999}))
    assert response.status_code == 404
    # No message is actually added in the view for this case, just the 404 response


@pytest.mark.django_db
def test_delete_another_users_token(guest_user: AbstractBaseUser, sample_user: AbstractBaseUser):
    # Create token directly for guest user
    from sbomify.apps.access_tokens.utils import create_personal_access_token

    token_str = create_personal_access_token(guest_user)
    guest_token = AccessToken.objects.create(user=guest_user, encoded_token=token_str, description="Guest Token")

    # Log in as sample user and try to delete guest's token
    client = Client()
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])

    response = client.post(reverse("core:delete_access_token", kwargs={"token_id": guest_token.id}))
    assert response.status_code == 403
    assert AccessToken.objects.filter(id=guest_token.id).exists()


@pytest.mark.django_db
def test_delete_access_token_with_an_id_that_is_no_number_is_not_found(client: Client, sample_user: AbstractBaseUser):
    client.force_login(sample_user)
    assert client.post("/access_tokens/abc/delete").status_code == 404


@pytest.mark.django_db
def test_delete_access_token_with_delete_method(sample_user: AbstractBaseUser):
    """Test that DELETE method works for deleting access tokens."""
    from sbomify.apps.access_tokens.utils import create_personal_access_token

    client = Client()
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])

    # Create a token directly
    token_str = create_personal_access_token(sample_user)
    token = AccessToken.objects.create(user=sample_user, encoded_token=token_str, description="Test Token")

    # Delete using DELETE method
    response = client.delete(reverse("core:delete_access_token", kwargs={"token_id": token.id}))
    assert response.status_code == 200
    assert not AccessToken.objects.filter(id=token.id).exists()


@pytest.mark.django_db
def test_delete_access_token_json_request(sample_user: AbstractBaseUser):
    """Test that JSON request returns JSON response."""
    from sbomify.apps.access_tokens.utils import create_personal_access_token

    client = Client()
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])

    # Create a token directly
    token_str = create_personal_access_token(sample_user)
    token = AccessToken.objects.create(user=sample_user, encoded_token=token_str, description="Test Token JSON")

    # Delete using DELETE method with JSON content type
    response = client.delete(
        reverse("core:delete_access_token", kwargs={"token_id": token.id}), content_type="application/json"
    )
    assert response.status_code == 200
    assert not AccessToken.objects.filter(id=token.id).exists()


@pytest.mark.django_db
def test_delete_access_token_htmx_request(sample_user: AbstractBaseUser):
    """Test that HTMX request returns proper response."""
    from sbomify.apps.access_tokens.utils import create_personal_access_token

    client = Client()
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])

    # Create a token directly
    token_str = create_personal_access_token(sample_user)
    token = AccessToken.objects.create(user=sample_user, encoded_token=token_str, description="Test Token HTMX")

    # Delete using POST method with HTMX header
    response = client.post(reverse("core:delete_access_token", kwargs={"token_id": token.id}), HTTP_HX_REQUEST="true")
    assert response.status_code == 200
    assert not AccessToken.objects.filter(id=token.id).exists()


@pytest.mark.django_db
def test_delete_access_token_json_error_responses(sample_user: AbstractBaseUser, guest_user: AbstractBaseUser):
    """Test that JSON requests return JSON error responses."""
    from sbomify.apps.access_tokens.utils import create_personal_access_token

    # Create token directly for guest user
    token_str = create_personal_access_token(guest_user)
    guest_token = AccessToken.objects.create(user=guest_user, encoded_token=token_str, description="Guest Token")

    # Log in as sample user and try to delete guest's token
    client = Client()
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])

    # Test 403 error with JSON request
    response = client.delete(
        reverse("core:delete_access_token", kwargs={"token_id": guest_token.id}),
        content_type="application/json",
        HTTP_ACCEPT="application/json",
    )
    assert response.status_code == 403
    assert response["Content-Type"] == "application/json"
    data = response.json()
    assert "detail" in data
    assert "Not allowed" in data["detail"]

    # Test 404 error with JSON request
    response = client.delete(
        reverse("core:delete_access_token", kwargs={"token_id": 99999}),
        content_type="application/json",
        HTTP_ACCEPT="application/json",
    )
    assert response.status_code == 404
    assert response["Content-Type"] == "application/json"
    data = response.json()
    assert "detail" in data


@pytest.mark.django_db
def test_settings_post_redirects_with_workspace(sample_user: AbstractBaseUser):
    """POST to legacy settings with a workspace redirects to team tokens."""
    client = Client()
    assert client.login(username=os.environ["DJANGO_TEST_USER"], password=os.environ["DJANGO_TEST_PASSWORD"])

    initial_count = AccessToken.objects.count()

    # Submit form - user has a workspace from login, so POST redirects
    response = client.post(
        reverse("core:settings"),
        {"description": "Test Token"},
        content_type="application/x-www-form-urlencoded",
    )

    assert response.status_code == 302
    workspace_key = client.session["current_workspace"]["key"]
    assert response.url == reverse("workspaces:team_settings_tab", kwargs={"workspace_key": workspace_key, "tab": "tokens"})
    assert AccessToken.objects.count() == initial_count


@pytest.mark.django_db
def test_keycloak_login_page_redirects_or_renders(client: Client) -> None:
    """/login should now redirect straight into the Allauth Keycloak flow."""
    client.logout()
    response = client.get(reverse("core:keycloak_login"), follow=False)
    assert response.status_code in (301, 302)
    assert response["Location"].endswith("/accounts/oidc/keycloak/login/")


@pytest.mark.django_db
def test_login_page_renders_account_login(client: Client) -> None:
    """/login should redirect to the Keycloak provider login entrypoint."""
    client.logout()
    response = client.get("/login/", follow=False)
    assert response.status_code in (301, 302)
    assert response["Location"].endswith("/accounts/oidc/keycloak/login/")


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("started_on", "signed_out"),
    [("same-origin", True), ("none", True), (None, True), ("same-site", False), ("cross-site", False)],
)
def test_only_a_request_from_here_signs_the_reader_out(
    client: Client, sample_user: AbstractBaseUser, started_on: str | None, signed_out: bool
) -> None:
    client.force_login(sample_user)

    response = client.get(reverse("core:logout"), headers={"Sec-Fetch-Site": started_on} if started_on else {})

    assert response.status_code == 302
    assert (SESSION_KEY not in client.session) is signed_out
    if not signed_out:
        assert response["Location"] == "/"


@pytest.mark.django_db
def test_sign_in_error_page_shows_no_text_from_the_address(client: Client) -> None:
    page = client.get("/login_error", {"error": "invalid_grant", "error_description": "Call this number"})
    assert "The authorization code has expired" in page.text
    assert "Call this number" not in page.text

    page = client.get("/login_error", {"error": "Your account is locked"})
    assert "Unknown error occurred during authentication" in page.text
    assert "Your account is locked" not in page.text


@pytest.mark.django_db
def test_logout_unauthenticated_user_redirects_to_login(client: Client) -> None:
    """Unauthenticated user accessing logout should redirect to login page.

    This tests the behavior added to handle unauthenticated users gracefully.
    """
    client.logout()  # Ensure no session
    response = client.get(reverse("core:logout"), follow=False)
    assert response.status_code == 302
    # Should redirect to keycloak_login
    assert "/login" in response["Location"] or "keycloak" in response["Location"].lower()


@pytest.mark.django_db
def test_login_required_redirect_lands_on_the_login_route_directly(client: Client) -> None:
    """LOGIN_URL carries the trailing slash, so APPEND_SLASH adds no extra hop."""
    response = client.get(reverse("core:support_contact"), follow=False)
    assert response.status_code == 302
    assert response["Location"].startswith(f"{reverse('core:keycloak_login')}?next=")


@pytest.mark.django_db
@pytest.mark.parametrize("confirmed", [True, False])
def test_support_confirmation_goes_to_the_account_and_quotes_only_to_a_confirmed_address(
    client: Client, sample_user: AbstractBaseUser, mailoutbox: list[EmailMessage], mocker: MockerFixture, confirmed: bool
) -> None:
    mocker.patch("sbomify.apps.core.forms.post_form").return_value.json.return_value = {"success": True}
    sample_user.email_verified = confirmed
    sample_user.save(update_fields=["email_verified"])
    client.force_login(sample_user)

    response = client.post(
        reverse("core:support_contact"),
        {
            "first_name": "Annabel",
            "last_name": "B",
            "email": "somebody.else@example.com",
            "support_type": "bug",
            "subject": "Upload stops",
            "message": "A message that is long enough",
            "cf_turnstile_response": "token",
        },
    )

    assert response["Location"] == reverse("core:support_contact_success")
    request, confirmation = mailoutbox
    assert request.reply_to == ["somebody.else@example.com"]
    assert confirmation.to == [sample_user.email]
    for text in ("Annabel", "Upload stops", "A message that is long enough"):
        assert text in request.body
        assert (text in confirmation.body) is confirmed


@pytest.mark.django_db
def test_keycloak_login_rejects_malicious_next_parameter(client: Client) -> None:
    """Malicious 'next' parameters with external hosts should be rejected.

    The open redirect validation should strip out any next parameter that
    points to an external domain to prevent open redirect attacks.
    """
    client.logout()

    # Test with external URL - should NOT include the next parameter
    malicious_urls = [
        "https://evil.com/phishing",
        "//evil.com/path",
        "http://attacker.net/steal",
        "https://evil.com",
    ]

    for malicious_url in malicious_urls:
        response = client.get(reverse("core:keycloak_login") + f"?next={malicious_url}", follow=False)
        assert response.status_code in (301, 302)
        # The redirect URL should NOT contain the malicious next parameter
        location = response["Location"]
        assert malicious_url not in location, f"Malicious URL {malicious_url} should be rejected"
        # Should just redirect to the base login URL without the next param
        assert "/accounts/oidc/keycloak/login/" in location


@pytest.mark.django_db
def test_keycloak_login_preserves_valid_next_parameter(client: Client) -> None:
    """Valid internal 'next' parameters should be preserved.

    The open redirect validation should allow next parameters that point
    to the same host.
    """
    client.logout()

    # Test with valid internal path - should include the next parameter
    valid_next = "/dashboard/"
    response = client.get(
        reverse("core:keycloak_login") + f"?next={valid_next}",
        follow=False,
        HTTP_HOST="testserver",
    )
    assert response.status_code in (301, 302)
    location = response["Location"]
    # The redirect URL should contain the next parameter
    assert "/accounts/oidc/keycloak/login/" in location
    assert "next=" in location or "next%3D" in location.lower()
