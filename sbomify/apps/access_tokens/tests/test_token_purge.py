"""Tokens of trusted publishing are removed once they are long expired."""

from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest
from django.utils import timezone
from pytest_mock import MockerFixture

from sbomify.apps.access_tokens.models import AccessToken
from sbomify.apps.access_tokens.tasks import purge_expired_oidc_tokens
from sbomify.apps.access_tokens.utils import TOKEN_TYPE_OIDC, TOKEN_TYPE_PAT


@pytest.mark.django_db
def test_only_long_expired_publishing_tokens_go(sample_user: Any, mocker: MockerFixture) -> None:
    mocker.patch("sbomify.apps.access_tokens.tasks.OIDC_TOKEN_PURGE_BATCH_SIZE", 2)

    def token(name: str, token_type: str, expires_in_days: int | None) -> None:
        AccessToken.objects.create(
            user=sample_user,
            description=name,
            encoded_token=name,
            token_type=token_type,
            expires_at=None if expires_in_days is None else timezone.now() + timedelta(days=expires_in_days),
        )

    for number in range(5):
        token(f"old-{number}", TOKEN_TYPE_OIDC, -8)
    token("a run may still look it up", TOKEN_TYPE_OIDC, -6)
    token("in use", TOKEN_TYPE_OIDC, 1)
    token("expired personal token", TOKEN_TYPE_PAT, -400)
    token("personal token", TOKEN_TYPE_PAT, None)

    purge_expired_oidc_tokens()

    assert set(AccessToken.objects.values_list("description", flat=True)) == {
        "a run may still look it up",
        "in use",
        "expired personal token",
        "personal token",
    }
