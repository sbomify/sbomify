"""Security regression tests for the TEA app: bounded discovery reads and bounded stored rows."""

from __future__ import annotations

import socket
from contextlib import contextmanager
from unittest.mock import MagicMock

import pytest
import urllib3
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
    response.status = status
    response.headers = headers or {}
    response.stream.return_value = iter(chunks)
    return response


def _serve(mocker, *responses):
    """Answer each discovery hop with the next response, recording the address each one connected to."""
    answers = iter(responses)
    opened = MagicMock()

    @contextmanager
    def fake_open(url, address, *, timeout):
        opened(url, address)
        yield next(answers)

    mocker.patch.object(remote, "_open", side_effect=fake_open)
    return opened


class TestWellKnownIsBounded:
    def test_an_endless_body_is_cut_off_at_the_cap(self, dns, mocker):
        read = 0

        def endless(chunk_size):
            nonlocal read
            while True:
                read += chunk_size
                yield b" " * chunk_size

        response = _response()
        response.stream.side_effect = endless
        _serve(mocker, response)

        with pytest.raises(TeaDiscoveryError):
            remote.fetch_well_known("tea.example.com", timeout=1)
        assert read <= remote.MAX_WELL_KNOWN_BYTES + 64 * 1024

    def test_a_stated_oversized_body_is_refused_unread(self, dns, mocker):
        response = _response(headers={"Content-Length": str(10 * 1024 * 1024 * 1024)})
        _serve(mocker, response)

        with pytest.raises(TeaDiscoveryError):
            remote.fetch_well_known("tea.example.com", timeout=1)
        response.stream.assert_not_called()

    def test_a_redirect_to_a_private_address_is_refused(self, dns, mocker):
        dns["internal.example.com"] = ["10.0.0.5"]
        redirect = _response(status=302, headers={"Location": "https://internal.example.com/.well-known/tea"})
        opened = _serve(mocker, redirect)

        with pytest.raises(ValidationError):
            remote.fetch_well_known("tea.example.com", timeout=1)
        assert opened.call_count == 1

    def test_a_small_document_parses(self, dns, mocker):
        body = b'{"schemaVersion": 1, "endpoints": [{"url": "https://api.example.com/tea", "versions": ["1.0.0"]}]}'
        _serve(mocker, _response(chunks=[body]))

        well_known = remote.fetch_well_known("tea.example.com", timeout=1)
        assert list(well_known.endpoints[0].versions) == ["1.0.0"]


class TestWellKnownConnectsToTheCheckedAddress:
    def test_each_hop_connects_to_the_address_that_was_checked(self, dns, mocker):
        dns["cdn.example.com"] = ["93.184.216.35"]
        redirect = _response(status=302, headers={"Location": "https://cdn.example.com/.well-known/tea"})
        body = b'{"schemaVersion": 1, "endpoints": [{"url": "https://api.example.com/tea", "versions": ["1.0.0"]}]}'
        opened = _serve(mocker, redirect, _response(chunks=[body]))

        remote.fetch_well_known("tea.example.com", timeout=1)

        assert [call.args for call in opened.call_args_list] == [
            ("https://tea.example.com/.well-known/tea", PUBLIC),
            ("https://cdn.example.com/.well-known/tea", "93.184.216.35"),
        ]

    def test_a_second_resolution_cannot_move_the_connection(self, mocker):
        """A name that answers the check with a public address and then a private one is never re-resolved."""
        answers = iter([PUBLIC, "10.0.0.5"])
        resolve = mocker.patch(
            "socket.getaddrinfo",
            side_effect=lambda host, port, *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (next(answers), port))],
        )
        pool = mocker.patch("urllib3.HTTPSConnectionPool")
        pool.return_value.__enter__.return_value = pool.return_value
        pool.return_value.urlopen.return_value = _response(status=404)
        pool.return_value.urlopen.return_value.__enter__.return_value = pool.return_value.urlopen.return_value

        with pytest.raises(TeaDiscoveryError):
            remote.fetch_well_known("tea.example.com", timeout=1)

        assert resolve.call_count == 1
        args, kwargs = pool.call_args
        assert args == (PUBLIC, 443)
        assert kwargs["server_hostname"] == "tea.example.com"
        assert kwargs["cert_reqs"] == "CERT_REQUIRED"
        assert pool.return_value.urlopen.call_args.kwargs["headers"]["Host"] == "tea.example.com"

    def test_an_unreachable_first_address_falls_back_to_the_next(self, dns, mocker):
        """A dual-stack name whose first answer has no route still discovers over the second."""
        dns["tea.example.com"] = ["2606:2800:220:1:248:1893:25c8:1946", PUBLIC]
        body = b'{"schemaVersion": 1, "endpoints": [{"url": "https://api.example.com/tea", "versions": ["1.0.0"]}]}'
        tried = []

        @contextmanager
        def fake_open(url, address, *, timeout):
            tried.append(address)
            if ":" in address:
                raise urllib3.exceptions.NewConnectionError(None, "Network is unreachable")
            yield _response(chunks=[body])

        mocker.patch.object(remote, "_open", side_effect=fake_open)

        well_known = remote.fetch_well_known("tea.example.com", timeout=1)

        assert tried == ["2606:2800:220:1:248:1893:25c8:1946", PUBLIC]
        assert list(well_known.endpoints[0].versions) == ["1.0.0"]

    def test_every_address_unreachable_is_a_discovery_error(self, dns, mocker):
        dns["tea.example.com"] = [PUBLIC, "93.184.216.35"]

        @contextmanager
        def fake_open(url, address, *, timeout):
            raise urllib3.exceptions.ConnectTimeoutError(None, "timed out")
            yield

        opened = mocker.patch.object(remote, "_open", side_effect=fake_open)

        with pytest.raises(TeaDiscoveryError):
            remote.fetch_well_known("tea.example.com", timeout=1)
        assert opened.call_count == 2

    def test_a_server_that_answered_is_not_asked_again_elsewhere(self, dns, mocker):
        """Only a failed connection moves on; a refusal over TLS or HTTP is the server's answer."""
        dns["tea.example.com"] = [PUBLIC, "93.184.216.35"]

        @contextmanager
        def fake_open(url, address, *, timeout):
            raise urllib3.exceptions.SSLError("certificate verify failed")
            yield

        opened = mocker.patch.object(remote, "_open", side_effect=fake_open)

        with pytest.raises(TeaDiscoveryError):
            remote.fetch_well_known("tea.example.com", timeout=1)
        assert opened.call_count == 1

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

    def test_a_rewritten_revision_the_latest_release_pinned_does_not_count_against_the_cap(
        self, subscription, server, sample_team, monkeypatch
    ):
        product = Product.objects.create(name="p", team=sample_team)
        product.components.add(subscription.component)
        latest = Release.objects.filter(product=product, is_latest=True).first() or Release.objects.create(
            product=product, name="latest", is_latest=True
        )
        self.run(subscription, server)
        assert ReleaseArtifact.objects.filter(release=latest, auto_pinned=True).count() == 1

        monkeypatch.setattr(sync, "MAX_STORED_ARTIFACTS", 1)
        server.publish("r1", "1.0", days_ago=30, artifacts=[artifact("a", sha="b")])
        checked = self.run(subscription, server)

        assert checked.status == TeaSubscription.Status.OK
        assert TeaRemoteArtifact.objects.filter(release__subscription=subscription).count() == 1
        pinned = ReleaseArtifact.objects.get(release=latest, auto_pinned=True)
        assert pinned.remote_artifact.state == TeaRemoteArtifact.State.CURRENT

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
