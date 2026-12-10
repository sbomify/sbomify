"""The pages a subscription shows on: its own component page, the release page, and the release list."""

from __future__ import annotations

import pytest
from django.test import Client
from django.urls import reverse

from sbomify.apps.core.models import Product, Release
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.tea import pins, sync
from sbomify.apps.tea.models import TeaRemoteArtifact, TeaSubscription
from sbomify.apps.tea.tests.fakes import FakeServer, artifact
from sbomify.apps.teams.fixtures import sample_team_with_owner_member  # noqa: F401

pytestmark = pytest.mark.django_db


@pytest.fixture
def setup(sample_team_with_owner_member, ensure_billing_plans, make_subscription):  # noqa: F811
    """An owner's workspace with a checked subscription attached to a product."""
    team = sample_team_with_owner_member.team
    client = Client()
    setup_authenticated_client_session(client, team, sample_team_with_owner_member.user)
    subscription = make_subscription(team, name="acme-core")
    server = FakeServer(subscription.remote_component_uuid)
    server.publish("r1", "1.0", days_ago=10, artifacts=[artifact("a")])
    sync.check(subscription.pk, force=True, client_for=lambda _: server)
    product = Product.objects.create(team=team, name="product")
    product.components.add(subscription.component)
    return client, subscription, server, product


def test_the_component_page_shows_upstream_releases_and_history(setup):
    client, subscription, server, _ = setup
    server.publish("r2", "2.0", days_ago=1, artifacts=[artifact("b")])
    server.publish("r0", "0.9", days_ago=100, artifacts=[artifact("z")])
    sync.check(subscription.pk, force=True, client_for=lambda _: server)

    body = client.get(reverse("core:component_details", args=[subscription.component_id])).content.decode()

    assert "Upstream" in body and "https://tea.example.com/tea/v1.0.0" in body
    assert "a.cdx.json" in body and "b.cdx.json" in body
    assert "New upstream release" in body and "Release 2.0" in body
    assert "Upload document" not in body
    assert "Upstream releases" in body
    assert "0.9" in body and "Not read" in body and "z.cdx.json" not in body


def test_a_link_the_server_publishes_is_shown_only_when_it_is_http(setup):
    """A remote server writes these URLs, so a javascript: one must not become a link on our page."""
    client, subscription, server, _ = setup
    script = artifact("x")
    script["formats"][0]["url"] = "javascript:alert(document.cookie)"
    server.publish("r3", "3.0", days_ago=0, artifacts=[script])
    sync.check(subscription.pk, force=True, client_for=lambda _: server)

    body = client.get(reverse("core:component_details", args=[subscription.component_id])).content.decode()

    assert "x.cdx.json" in body
    assert "javascript:alert" not in body


def test_a_changed_artifact_list_is_said_in_plain_words(setup):
    client, subscription, server, _ = setup
    server.publish("r1", "1.0", days_ago=10, artifacts=[artifact("a"), artifact("c")])
    sync.check(subscription.pk, force=True, client_for=lambda _: server)

    body = client.get(reverse("core:component_details", args=[subscription.component_id])).content.decode()

    assert "Artifacts updated" in body
    assert "Collection" not in body


def test_check_now_queues_a_forced_check(setup, mocker):
    client, subscription, _, _ = setup
    send = mocker.patch("sbomify.apps.tea.views.check_tea_subscription.send")

    response = client.post(reverse("core:tea_subscription_check", args=[subscription.component_id]))

    assert response.status_code == 200
    send.assert_called_once_with(subscription.pk, force=True)


def test_the_release_list_marks_a_release_whose_upstream_changed(setup):
    client, subscription, server, product = setup
    cut = Release.objects.create(product=product, name="1.0")
    pins.pin(cut, TeaRemoteArtifact.objects.get(uuid="a"))
    server.publish("r1", "1.0", days_ago=10, artifacts=[artifact("a", sha="b")])
    sync.check(subscription.pk, force=True, client_for=lambda _: server)

    body = client.get(reverse("core:releases_dashboard")).content.decode()

    assert TeaSubscription.objects.get(pk=subscription.pk).status == TeaSubscription.Status.OK
    assert "Upstream changed" in body



def test_the_release_page_counts_the_remote_artifacts_it_lists(setup):
    """The page lists remote pins beside its SBOMs and documents, so its artifact count includes them."""
    client, _, _, product = setup
    cut = Release.objects.create(product=product, name="1.0")
    pins.pin(cut, TeaRemoteArtifact.objects.get(uuid="a"))

    response = client.get(reverse("core:release_details", args=[product.id, cut.id]))

    assert response.status_code == 200
    assert response.context["release"]["artifacts_count"] == 1
