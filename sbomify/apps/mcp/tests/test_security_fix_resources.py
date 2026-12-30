"""Regression test: one user cannot hold every per-process MCP slot."""

from __future__ import annotations

import asyncio

import pytest
from asgiref.sync import sync_to_async

from sbomify.apps.access_tokens.models import AccessToken
from sbomify.apps.access_tokens.utils import create_personal_access_token
from sbomify.apps.core.authz import SCOPE_PRESETS
from sbomify.apps.mcp.tests.test_door import _body, _drive, _Reader, _router, _scope
from sbomify.apps.teams.models import Member


def _other_users_token(django_user_model, workspace) -> AccessToken:
    user = django_user_model.objects.create_user(username="mcpother", email="other@example.com", password="pw")
    Member.objects.create(user=user, team=workspace, role="owner", is_default_team=True)
    return AccessToken.objects.create(
        user=user,
        encoded_token=create_personal_access_token(user),
        team=workspace,
        scopes=SCOPE_PRESETS["agent"],
        description="other",
    )


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_one_user_cannot_hold_every_slot(make_token, mcp_owner, django_user_model, settings):
    settings.MCP_MAX_CONCURRENT_REQUESTS = 8
    router = _router(_Reader())
    per_user = router.per_principal
    assert per_user < settings.MCP_MAX_CONCURRENT_REQUESTS

    # Every request from one user on its own token, so a per-token cap would not stop it.
    tokens = [await sync_to_async(make_token)(SCOPE_PRESETS["agent"]) for _ in range(per_user + 1)]

    started = asyncio.Event()
    stalled_count = 0

    async def stall_forever():
        nonlocal stalled_count
        stalled_count += 1
        if stalled_count >= per_user:
            started.set()
        await asyncio.Event().wait()

    holders = [
        asyncio.create_task(_drive(router, _scope(t.encoded_token, length=64), stall_forever))
        for t in tokens[:per_user]
    ]
    try:
        await asyncio.wait_for(started.wait(), timeout=10)

        refused = await _drive(router, _scope(tokens[per_user].encoded_token, length=200), _body(200))
        assert refused[0]["status"] == 429

        other = await sync_to_async(_other_users_token)(django_user_model, mcp_owner[1])
        admitted = await _drive(router, _scope(other.encoded_token, length=200), _body(200))
        assert admitted[0]["status"] == 200
    finally:
        for task in holders:
            task.cancel()
        await asyncio.gather(*holders, return_exceptions=True)

    assert router.in_flight == {}
    after = await _drive(router, _scope(tokens[0].encoded_token, length=200), _body(200))
    assert after[0]["status"] == 200
