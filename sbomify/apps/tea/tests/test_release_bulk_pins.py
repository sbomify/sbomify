"""Remote artifacts can be added to a release in the same request as the workspace's own."""

from __future__ import annotations

import pytest
from django.test import Client
from django.urls import reverse

from sbomify.apps.core.models import Product, Release
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.tea.models import TeaRemoteArtifact, TeaRemoteRelease
from sbomify.apps.teams.fixtures import sample_team_with_owner_member  # noqa: F401
from sbomify.apps.teams.models import Workspace

pytestmark = pytest.mark.django_db


def _remote(subscription, uuid: str, version: int = 1) -> TeaRemoteArtifact:
    release, _ = TeaRemoteRelease.objects.get_or_create(subscription=subscription, uuid="r-1", version="1.0")
    return TeaRemoteArtifact.objects.create(
        release=release, uuid=uuid, version=version, name=uuid, snapshot={}, snapshot_fingerprint=f"{uuid}{version}"
    )


def test_remote_artifacts_are_pinned_or_refused_like_the_others(sample_team_with_owner_member, make_subscription):  # noqa: F811
    member = sample_team_with_owner_member
    client = Client()
    setup_authenticated_client_session(client, member.team, member.user)
    release = Release.objects.create(product=Product.objects.create(team=member.team, name="p"), name="1")
    subscription = make_subscription(member.team)
    pinned, other_revision = _remote(subscription, "a"), _remote(subscription, "a", version=2)
    second = _remote(subscription, "b")
    foreign = _remote(make_subscription(Workspace.objects.create(name="Elsewhere")), "c")

    response = client.post(
        reverse("api-1:add_many_artifacts_to_release", args=[release.id]),
        {"remote_artifact_ids": [pinned.id, other_revision.id, second.id, foreign.id]},
        content_type="application/json",
    )

    assert response.status_code == 200
    body = response.json()
    assert body["added"] == [pinned.id, second.id]
    assert [(error["id"], error["detail"]) for error in body["errors"]] == [
        (other_revision.id, "This release already pins another revision of that artifact."),
        (foreign.id, "Remote artifact not found"),
    ]
    assert set(release.artifacts.values_list("remote_artifact_id", flat=True)) == {pinned.id, second.id}
