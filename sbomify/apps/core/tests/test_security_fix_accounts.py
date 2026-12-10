"""X-3d4a6703e9: an email match must not bind a second Keycloak subject to an account."""

from __future__ import annotations

import pytest
from allauth.account.models import EmailAddress
from allauth.core.exceptions import ImmediateHttpResponse
from allauth.socialaccount.models import SocialAccount
from django.contrib.auth import get_user_model
from django.contrib.auth.models import AnonymousUser
from django.test import RequestFactory

from sbomify.apps.core.adapters import CustomSocialAccountAdapter

pytestmark = pytest.mark.django_db

User = get_user_model()


class _SocialLogin:
    def __init__(self, email: str, uid: str, provider: str = "keycloak"):
        self.account = type("Account", (), {"provider": provider, "extra_data": {}, "uid": uid})()
        self.user = User(email=email)
        self.email_addresses = [EmailAddress(email=email, verified=True)]
        self.connected_to = None

    def connect(self, request, user):
        self.connected_to = user
        self.user = user


def _request():
    request = RequestFactory().get("/")
    request.user = AnonymousUser()
    return request


def _holder():
    user = User.objects.create_user(username="holder", email="holder@example.com")
    User.objects.filter(pk=user.pk).update(email_verified=True)
    user.refresh_from_db()
    return user


def test_account_bound_to_another_subject_is_not_linked():
    holder = _holder()
    SocialAccount.objects.create(user=holder, provider="keycloak", uid="K1")
    sociallogin = _SocialLogin("holder@example.com", uid="K2")

    with pytest.raises(ImmediateHttpResponse) as refused:
        CustomSocialAccountAdapter().pre_social_login(_request(), sociallogin)

    assert refused.value.response.status_code == 409
    assert sociallogin.connected_to is None
    assert list(SocialAccount.objects.filter(user=holder).values_list("uid", flat=True)) == ["K1"]


def test_account_without_a_subject_is_still_linked():
    holder = _holder()
    sociallogin = _SocialLogin("holder@example.com", uid="K1")

    CustomSocialAccountAdapter().pre_social_login(_request(), sociallogin)

    assert sociallogin.connected_to == holder


def test_account_bound_at_another_provider_is_still_linked():
    holder = _holder()
    SocialAccount.objects.create(user=holder, provider="github", uid="G1")
    sociallogin = _SocialLogin("holder@example.com", uid="K1")

    CustomSocialAccountAdapter().pre_social_login(_request(), sociallogin)

    assert sociallogin.connected_to == holder
