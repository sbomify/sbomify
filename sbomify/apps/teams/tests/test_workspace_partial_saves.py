"""Changing one workspace setting writes that setting and nothing else.

Billing webhooks and the domain check update the same row, and one of them can
land between the read and the save of a request.
"""

from __future__ import annotations

from typing import Any

import pytest
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client
from django.urls import reverse
from pytest_mock import MockerFixture

from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.teams.models import Member, Workspace

PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32

API = "/api/v1/workspaces/{key}"


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("method", "url", "data", "field"),
    [
        ("put", API, {"name": "Renamed"}, "name"),
        ("put", API, {"name": "Renamed", "is_public": False}, "is_public"),
        ("patch", API, {"is_public": False}, "is_public"),
        ("patch", f"{API}/branding/prefer_logo_over_icon", {"value": True}, "branding_info"),
        ("upload", f"{API}/branding/upload/logo", {}, "branding_info"),
        ("form", "", {"visibility_action": "update", "is_public": "false"}, "is_public"),
        ("form", "", {"tea_action": "update", "tea_enabled": "true"}, "tea_enabled"),
        (
            "form",
            "",
            {"vulnerability_posture_action": "update", "publish_vulnerability_posture": "true"},
            "publish_vulnerability_posture",
        ),
    ],
)
def test_a_billing_update_during_the_request_survives(
    sample_team_with_owner_member: Member,
    mocker: MockerFixture,
    method: str,
    url: str,
    data: dict[str, Any],
    field: str,
) -> None:
    team = sample_team_with_owner_member.team
    Workspace.objects.filter(pk=team.pk).update(billing_plan="business", billing_plan_limits={"max_products": 1})
    before = getattr(team, field)
    client = Client()
    setup_authenticated_client_session(client, team, sample_team_with_owner_member.user)
    mocker.patch("sbomify.apps.core.object_store.StorageClient.upload_media")
    save = Workspace.save

    def save_after_the_webhook(self: Workspace, *args: Any, **kwargs: Any) -> None:
        Workspace.objects.filter(pk=self.pk).update(
            billing_plan_limits={"max_products": 99}, custom_domain_validated=True
        )
        save(self, *args, **kwargs)

    mocker.patch.object(Workspace, "save", save_after_the_webhook)

    if method == "form":
        client.post(reverse("workspaces:team_settings", kwargs={"workspace_key": team.key}), data)
    elif method == "upload":
        client.post(url.format(key=team.key), {"file": SimpleUploadedFile("logo.png", PNG, content_type="image/png")})
    else:
        getattr(client, method)(url.format(key=team.key), data, content_type="application/json")

    team.refresh_from_db()
    assert getattr(team, field) != before
    assert team.billing_plan_limits == {"max_products": 99}
    assert team.custom_domain_validated is True
