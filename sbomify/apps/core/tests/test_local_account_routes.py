"""Accounts come from the identity provider, so allauth's own account pages are not served."""

from __future__ import annotations

from collections.abc import Iterator

import pytest
from django.core import mail
from django.test import Client
from django.urls import URLResolver, get_resolver, reverse

from sbomify.apps.core.models import User
from sbomify.apps.teams.models import Workspace


def _account_routes(resolver: URLResolver, prefix: str = "") -> Iterator[str]:
    for pattern in resolver.url_patterns:
        path = prefix + str(pattern.pattern)
        if isinstance(pattern, URLResolver):
            yield from _account_routes(pattern, path)
        elif path.startswith("accounts/"):
            yield path


def test_only_the_identity_provider_routes_are_mounted() -> None:
    assert set(_account_routes(get_resolver())) == {
        # /accounts/login/ goes to /login/, and allauth sends people to the other two.
        "accounts/login/",
        "accounts/logout/",
        "accounts/inactive/",
        # The sign-in itself.
        r"accounts/oidc/^(?P<provider_id>[^/]+)/login/",
        r"accounts/oidc/^(?P<provider_id>[^/]+)/login/callback/",
        # Where a sign-in ends when it is canceled, fails, or brings no email address.
        "accounts/3rdparty/",
        "accounts/3rdparty/signup/",
        "accounts/3rdparty/login/cancelled/",
        "accounts/3rdparty/login/error/",
        "accounts/social/connections/",
        "accounts/social/signup/",
        "accounts/social/login/cancelled/",
        "accounts/social/login/error/",
    }


@pytest.mark.django_db
def test_posting_an_address_creates_nothing(client: Client, ensure_billing_plans: None) -> None:
    response = client.post("/accounts/signup/", {"email": "stranger@example.com"})

    assert response.status_code == 404
    assert not User.objects.filter(email="stranger@example.com").exists()
    assert not Workspace.objects.exists()
    assert mail.outbox == []


@pytest.mark.django_db
@pytest.mark.parametrize(
    "path",
    [
        "signup/",
        "email/",
        "confirm-email/",
        "confirm-email/MQ:1uAbCd:signature/",
        "password/change/",
        "password/set/",
        "password/reset/",
        "password/reset/done/",
        "password/reset/key/1-abc/",
        "reauthenticate/",
        "login/code/confirm/",
    ],
)
@pytest.mark.parametrize("signed_in", [True, False])
def test_the_local_account_pages_are_gone(client: Client, sample_user: User, path: str, signed_in: bool) -> None:
    if signed_in:
        client.force_login(sample_user)

    assert client.get(f"/accounts/{path}").status_code == 404
    assert client.post(f"/accounts/{path}", {"email": sample_user.email}).status_code == 404
    assert mail.outbox == []


@pytest.mark.django_db
def test_the_social_signup_page_needs_a_sign_in_to_finish(client: Client) -> None:
    """It stays for a provider that sends no email address, and only with that sign-in in the session."""
    response = client.post(reverse("socialaccount_signup"), {"email": "stranger@example.com"})

    assert response.status_code == 302
    assert response["Location"] == "/accounts/login/"
    assert not User.objects.filter(email="stranger@example.com").exists()


@pytest.mark.django_db
def test_the_old_login_address_still_leads_to_the_provider(client: Client) -> None:
    response = client.get("/accounts/login/", follow=True)

    assert ("/login/", 301) in response.redirect_chain
    assert any("/accounts/oidc/keycloak/login/" in url for url, _ in response.redirect_chain)
