"""Call the REST API as one person, with that person's access token."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from django.contrib.auth import get_user_model
from django.test import Client

from sbomify.apps.access_tokens.models import AccessToken
from sbomify.apps.access_tokens.utils import create_personal_access_token
from sbomify.apps.teams.models import Member, Workspace

ApiCaller = Callable[..., Any]


def api_caller(user: Any = None, **token_fields: Any) -> ApiCaller:
    """``call(method, path, body)`` for ``user``, or for somebody who is not signed in."""
    client, headers = Client(), {}
    if user is not None:
        token = AccessToken.objects.create(
            user=user,
            encoded_token=create_personal_access_token(user),
            description="Test API Token",
            **token_fields,
        )
        headers["Authorization"] = f"Bearer {token.encoded_token}"

    def call(method: str, path: str, body: Any = None) -> Any:
        data = "" if body is None else json.dumps(body)
        return client.generic(method, f"/api/v1{path}", data, content_type="application/json", headers=headers)

    return call


def member_caller(workspace: Workspace, role: str) -> ApiCaller:
    """A new person who has only ``role`` in ``workspace``."""
    user = get_user_model().objects.create_user(username=f"{role}-{workspace.pk}", email=f"{role}@example.com")
    Member.objects.create(team=workspace, user=user, role=role)
    return api_caller(user)
