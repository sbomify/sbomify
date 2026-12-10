"""Security regression tests for the TEA app: bounded discovery reads and bounded stored rows."""

from __future__ import annotations

import socket
from unittest.mock import MagicMock

import pytest
from django.db import transaction
from libtea.exceptions import TeaDiscoveryError

from sbomify.apps.core.domain.exceptions import NotFoundError, ValidationError
from sbomify.apps.core.models import Product, Release, ReleaseArtifact
from sbomify.apps.tea import pins, sync
from sbomify.apps.tea.models import TeaRemoteArtifact, TeaRemoteRelease, TeaSubscription, TeaSubscriptionEvent
from sbomify.apps.tea.services import remote
from sbomify.apps.tea.tests.fakes import FakeServer, artifact

PUBLIC = "93.184.216.34"


@pytest.fixture
def dns(mocker):
    answers = {"default": [PUBLIC]}

    def getaddrinfo(host, port, *args, **kwargs):
        addresses = answers.get(host, answers["default"])
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port)) for address in addresses]

    mocker.patch("socket.getaddrinfo", side_effect=getaddrinfo)
    return answers


def _response(status=200, headers=None, chunks=()):
    response = MagicMock()
    response.status_code = status
    response.headers = headers or {}
    response.iter_content.return_value = iter(chunks)
    response.__enter__.return_value = response
    return response


class TestWellKnownIsBounded:
    def test_an_endless_body_is_cut_off_at_the_cap(self, dns, mocker):
        read = 0

        def endless(chunk_size):
            nonlocal read
            while True:
                read += chunk_size
                yield b" " * chunk_size

        response = _response()
        response.iter_content.side_effect = endless
        mocker.patch("requests.get", return_value=response)

        with pytest.raises(TeaDiscoveryError):
            remote.fetch_well_known("tea.example.com", timeout=1)
        assert read <= remote.MAX_WELL_KNOWN_BYTES + 64 * 1024

    def test_a_stated_oversized_body_is_refused_unread(self, dns, mocker):
        response = _response(headers={"Content-Length": str(10 * 1024 * 1024 * 1024)})
        mocker.patch("requests.get", return_value=response)

        with pytest.raises(TeaDiscoveryError):
            remote.fetch_well_known("tea.example.com", timeout=1)
        response.iter_content.assert_not_called()

    def test_a_redirect_to_a_private_address_is_refused(self, dns, mocker):
        dns["internal.example.com"] = ["10.0.0.5"]
        redirect = _response(status=302, headers={"Location": "https://internal.example.com/.well-known/tea"})
        get = mocker.patch("requests.get", return_value=redirect)

        with pytest.raises(ValidationError):
            remote.fetch_well_known("tea.example.com", timeout=1)
        assert get.call_count == 1

    def test_a_small_document_parses(self, dns, mocker):
        body = b'{"schemaVersion": 1, "endpoints": [{"url": "https://api.example.com/tea", "versions": ["1.0.0"]}]}'
        mocker.patch("requests.get", return_value=_response(chunks=[body]))

        well_known = remote.fetch_well_known("tea.example.com", timeout=1)
        assert list(well_known.endpoints[0].versions) == ["1.0.0"]


@pytest.mark.django_db
class TestStoredRowsAreBounded:
    @pytest.fixture
    def subscription(self, sample_team, make_subscription) -> TeaSubscription:
        return make_subscription(sample_team)

    @pytest.fixture
    def server(self, subscription) -> FakeServer:
        server = FakeServer(subscription.remote_component_uuid)
        server.publish("r1", "1.0", days_ago=30, artifacts=[artifact("a")])
        return server

    def run(self, subscription, server):
        return sync.check(subscription.pk, force=True, client_for=lambda _: server)

    def test_unpinned_revisions_rewritten_in_place_do_not_pile_up(self, subscription, server):
        self.run(subscription, server)
        for sha in "bcdef":
            server.publish("r1", "1.0", days_ago=30, artifacts=[artifact("a", sha=sha)])
            self.run(subscription, server)

        assert TeaRemoteArtifact.objects.filter(release__subscription=subscription).count() == 1

    def test_events_are_kept_to_the_newest(self, subscription, server, monkeypatch):
        monkeypatch.setattr(sync, "MAX_EVENTS", 3)
        self.run(subscription, server)
        for n in range(6):
            server.publish(f"n{n}", f"2.{n}", days_ago=1, artifacts=[])
            self.run(subscription, server)

        assert TeaSubscriptionEvent.objects.filter(subscription=subscription).count() == 3

    def test_a_server_cycling_release_ids_is_refused_at_the_total_cap(self, subscription, server, monkeypatch):
        monkeypatch.setattr(sync, "MAX_STORED_RELEASES", 3)
        self.run(subscription, server)
        for n in range(4):
            server.releases.clear()
            server.publish(f"cycle{n}", f"3.{n}", days_ago=1, artifacts=[])
            checked = self.run(subscription, server)

        assert checked.status == TeaSubscription.Status.ERROR
        assert TeaRemoteRelease.objects.filter(subscription=subscription).count() <= 3


@pytest.mark.django_db
class TestPruningKeepsPins:
    @pytest.fixture
    def revisions(self, sample_team, make_subscription):
        subscription = make_subscription(sample_team)
        remote_release = TeaRemoteRelease.objects.create(subscription=subscription, uuid="r-1", version="1.0")

        def revision(version: int, state: str) -> TeaRemoteArtifact:
            return TeaRemoteArtifact.objects.create(
                release=remote_release,
                uuid="a-1",
                version=version,
                name="lib.cdx.json",
                state=state,
                snapshot={},
                snapshot_fingerprint=f"fp{version}",
            )

        product = Product.objects.create(name="p", team=sample_team)
        product.components.add(subscription.component)
        release = Release.objects.create(product=product, name="2.0")
        return subscription, revision, release

    def test_a_pin_made_after_the_candidates_are_locked_keeps_its_revision(self, revisions, monkeypatch):
        subscription, revision, release = revisions
        superseded = revision(1, TeaRemoteArtifact.State.CHANGED)
        revision(2, TeaRemoteArtifact.State.CURRENT)
        lock = sync._lock_unpinned_revisions

        def pinned_meanwhile(sub):
            candidates = lock(sub)
            # A pin that commits between the select and the delete.
            ReleaseArtifact.objects.create(release=release, remote_artifact=superseded)
            return candidates

        monkeypatch.setattr(sync, "_lock_unpinned_revisions", pinned_meanwhile)
        with transaction.atomic():
            sync._prune_unpinned_revisions(subscription)

        assert TeaRemoteArtifact.objects.filter(pk=superseded.pk).exists()
        assert ReleaseArtifact.objects.filter(release=release, remote_artifact=superseded).exists()

    def test_unpinned_superseded_revisions_are_still_pruned(self, revisions):
        subscription, revision, release = revisions
        superseded = revision(1, TeaRemoteArtifact.State.CHANGED)
        current = revision(2, TeaRemoteArtifact.State.CURRENT)

        with transaction.atomic():
            sync._prune_unpinned_revisions(subscription)

        assert not TeaRemoteArtifact.objects.filter(pk=superseded.pk).exists()
        assert TeaRemoteArtifact.objects.filter(pk=current.pk).exists()

    def test_pinning_a_pruned_revision_is_refused(self, revisions):
        subscription, revision, release = revisions
        superseded = revision(1, TeaRemoteArtifact.State.CHANGED)
        TeaRemoteArtifact.objects.filter(pk=superseded.pk).delete()

        with pytest.raises(NotFoundError):
            pins.pin(release, superseded)
        assert not ReleaseArtifact.objects.filter(release=release).exists()
