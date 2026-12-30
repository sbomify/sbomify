"""Checking a subscription against a TEA server, with the server faked.

Each test arranges what the remote server publishes, runs a check, and reads
back what sbomify recorded: releases, artifact snapshots and states, events,
the schedule, and the pins of the product releases.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from django.utils import timezone
from libtea.exceptions import TeaConnectionError

from sbomify.apps.core.models import Product, ReleaseArtifact
from sbomify.apps.core.models import Release as ProductRelease
from sbomify.apps.tea import pins, sync
from sbomify.apps.tea.models import TeaRemoteArtifact, TeaRemoteRelease, TeaSubscription, TeaSubscriptionEvent
from sbomify.apps.tea.tests.fakes import FakeServer, artifact, too_many_requests

pytestmark = pytest.mark.django_db

Event = TeaSubscriptionEvent.Kind
State = TeaRemoteArtifact.State


@pytest.fixture
def subscription(sample_team, make_subscription) -> TeaSubscription:
    return make_subscription(sample_team)


@pytest.fixture
def server(subscription) -> FakeServer:
    server = FakeServer(subscription.remote_component_uuid)
    server.publish("r1", "1.0", days_ago=30, artifacts=[artifact("a")])
    return server


def run(subscription: TeaSubscription, server: FakeServer, *, force: bool = True) -> TeaSubscription | None:
    return sync.check(subscription.pk, force=force, client_for=lambda _: server)


def events(subscription: TeaSubscription) -> list[str]:
    return list(subscription.events.order_by("id").values_list("kind", flat=True))


def test_the_first_check_records_everything_and_logs_nothing(subscription, server):
    checked = run(subscription, server)

    assert checked.status == TeaSubscription.Status.OK
    assert checked.latest_release.uuid == "r1"
    assert checked.remote_name == "remote lib"
    (artifact,) = TeaRemoteArtifact.objects.filter(release__subscription=subscription)
    assert (artifact.uuid, artifact.version, artifact.state) == ("a", 1, State.CURRENT)
    assert artifact.snapshot["formats"][0]["url"] == "https://cdn.example.com/a/1"
    assert events(subscription) == []
    assert checked.lease_until is None
    assert timedelta(minutes=45) < checked.next_check_at - timezone.now() <= timedelta(minutes=50)


def test_a_snapshot_reads_back_as_the_server_sent_it(subscription, server):
    from libtea.models import Artifact

    bare = {**artifact("n"), "formats": [{"mediaType": "application/spdx+json", "description": "SPDX SBOM"}]}
    server.publish("r1", "1.0", days_ago=30, artifacts=[bare])

    run(subscription, server)

    snapshot = TeaRemoteArtifact.objects.get(uuid="n").snapshot
    assert snapshot["formats"] == bare["formats"]
    Artifact.model_validate(snapshot)


def test_a_check_that_is_not_due_does_nothing(subscription, server):
    run(subscription, server)

    assert run(subscription, server, force=False) is None


def test_a_held_lease_stops_a_second_check(subscription, server):
    TeaSubscription.objects.filter(pk=subscription.pk).update(lease_until=timezone.now() + timedelta(minutes=5))

    assert run(subscription, server) is None
    assert not TeaRemoteRelease.objects.filter(subscription=subscription).exists()


def test_a_check_that_lost_its_lease_writes_nothing(subscription, server):
    now = timezone.now()
    lease = sync.claim(subscription.pk, now, force=True)
    fetched = sync.fetch(subscription, server, now)
    TeaSubscription.objects.filter(pk=subscription.pk).update(lease_until=now + timedelta(hours=1))

    sync.apply(subscription.pk, lease, fetched, now)

    assert not TeaRemoteRelease.objects.filter(subscription=subscription).exists()


class TestChanges:
    @pytest.fixture
    def product(self, subscription, server):
        run(subscription, server)
        product = Product.objects.create(team=subscription.component.team, name="product")
        product.components.add(subscription.component)
        return product

    def latest_pins(self, product) -> list[tuple[str, int]]:
        latest = ProductRelease.objects.get(product=product, is_latest=True)
        return sorted(
            latest.artifacts.filter(remote_artifact__isnull=False).values_list(
                "remote_artifact__uuid", "remote_artifact__version"
            )
        )

    def test_attaching_to_a_product_pins_the_newest_release(self, product):
        assert self.latest_pins(product) == [("a", 1)]

    def test_a_new_release_moves_the_latest_release_and_leaves_manual_pins(self, subscription, server, product):
        old = TeaRemoteArtifact.objects.get(uuid="a")
        cut = ProductRelease.objects.create(product=product, name="1.0")
        ReleaseArtifact.objects.create(release=cut, remote_artifact=old)
        server.publish("r2", "2.0", days_ago=1, artifacts=[artifact("b")])

        checked = run(subscription, server)

        assert checked.latest_release.uuid == "r2"
        assert events(subscription) == [Event.RELEASE_ADDED, Event.ARTIFACT_ADDED]
        assert self.latest_pins(product) == [("b", 1)]
        assert list(cut.artifacts.values_list("remote_artifact_id", flat=True)) == [old.pk]
        (pin,) = pins.pins_of(cut)
        assert pins.findings(pin.remote_artifact) == [pins.NEWER_RELEASE]

    def test_a_removed_release_is_marked_gone(self, subscription, server, product):
        server.publish("r2", "2.0", days_ago=1, artifacts=[artifact("b")])
        run(subscription, server)
        del server.releases["r1"]

        run(subscription, server)

        assert TeaRemoteRelease.objects.get(uuid="r1").gone_at is not None
        assert Event.RELEASE_REMOVED in events(subscription)

    def test_a_revision_rewritten_in_place_keeps_the_pinned_snapshot(self, subscription, server, product):
        pinned = TeaRemoteArtifact.objects.get(uuid="a")
        cut = ProductRelease.objects.create(product=product, name="1.0")
        ReleaseArtifact.objects.create(release=cut, remote_artifact=pinned)
        server.publish("r1", "1.0", days_ago=30, artifacts=[artifact("a", sha="b")])

        run(subscription, server)

        pinned.refresh_from_db()
        assert pinned.state == State.CHANGED
        assert pinned.snapshot["formats"][0]["checksums"][0]["algValue"] == "a" * 64
        assert TeaRemoteArtifact.objects.filter(uuid="a", state=State.CURRENT).count() == 1
        assert events(subscription) == [Event.COLLECTION_UPDATED, Event.ARTIFACT_CHANGED]
        assert pins.findings(pinned) == [pins.CHANGED]
        assert self.latest_pins(product) == [("a", 1)]
        assert ProductRelease.objects.filter(pk=cut.pk).annotate(marked=pins.upstream_changed()).get().marked

    def test_a_newer_revision_replaces_the_old_one(self, subscription, server, product):
        server.publish("r1", "1.0", days_ago=30, artifacts=[artifact("a", version=2)])

        run(subscription, server)

        assert TeaRemoteArtifact.objects.get(uuid="a", version=1).state == State.REPLACED
        assert self.latest_pins(product) == [("a", 2)]
        assert Event.ARTIFACT_REPLACED in events(subscription)

    def test_a_pinned_revision_the_server_no_longer_has_is_gone(self, subscription, server, product):
        pinned = TeaRemoteArtifact.objects.get(uuid="a")
        cut = ProductRelease.objects.create(product=product, name="1.0")
        ReleaseArtifact.objects.create(release=cut, remote_artifact=pinned)
        server.gone.add(("a", 1))
        server.publish("r1", "1.0", days_ago=30, artifacts=[])

        run(subscription, server)

        pinned.refresh_from_db()
        assert pinned.state == State.GONE
        assert pins.findings(pinned)[0] == pins.GONE_UPSTREAM

    @pytest.mark.parametrize(
        "event,expected",
        [
            ({"type": "endOfLife"}, TeaRemoteRelease.Lifecycle.END_OF_LIFE),
            ({"type": "endOfSupport", "supportId": "std"}, TeaRemoteRelease.Lifecycle.END_OF_SUPPORT),
            ({"type": "endOfDistribution"}, TeaRemoteRelease.Lifecycle.NO_LONGER_DISTRIBUTED),
        ],
    )
    def test_lifecycle_comes_from_the_release_cle(self, subscription, server, product, event, expected):
        server.cles["r1"] = [
            {"id": 1, "effective": "2025-01-01T00:00:00Z", "published": "2025-01-01T00:00:00Z", **event}
        ]

        run(subscription, server)

        assert TeaRemoteRelease.objects.get(uuid="r1").lifecycle == expected
        assert Event.LIFECYCLE_CHANGED in events(subscription)

    def test_a_withdrawn_lifecycle_event_does_not_count(self, subscription, server, product):
        when = {"effective": "2025-01-01T00:00:00Z", "published": "2025-01-01T00:00:00Z"}
        server.cles["r1"] = [{"id": 1, "type": "endOfLife", **when}, {"id": 2, "type": "withdrawn", "eventId": 1, **when}]

        run(subscription, server)

        assert TeaRemoteRelease.objects.get(uuid="r1").lifecycle == TeaRemoteRelease.Lifecycle.ACTIVE


class TestFailures:
    def test_failures_back_off_and_recovery_is_logged(self, subscription, server):
        run(subscription, server)
        server.failure = TeaConnectionError("down")

        first = run(subscription, server)
        second = run(subscription, server)

        assert (first.status, first.consecutive_failures) == (TeaSubscription.Status.UNREACHABLE, 1)
        assert second.consecutive_failures == 2
        assert timedelta(hours=3) < second.next_check_at - timezone.now() <= timedelta(hours=4)
        assert events(subscription) == [Event.CHECK_FAILED]

        server.failure = None
        recovered = run(subscription, server)

        assert (recovered.status, recovered.consecutive_failures) == (TeaSubscription.Status.OK, 0)
        assert events(subscription) == [Event.CHECK_FAILED, Event.CHECK_RECOVERED]

    def test_a_component_the_server_no_longer_lists_is_not_found(self, subscription, server):
        server.component_uuid = "someone-else"

        checked = run(subscription, server)

        assert checked.status == TeaSubscription.Status.NOT_FOUND

    def test_a_server_that_limits_requests_is_checked_again_later(self, subscription, server):
        server.failure = too_many_requests()

        checked = run(subscription, server)

        assert checked.status == TeaSubscription.Status.UNREACHABLE
        assert checked.last_error == "The server is busy. sbomify will check again later."
        assert checked.next_check_at > timezone.now()

    def test_an_unexpected_error_backs_off_too(self, subscription, server):
        server.failure = RuntimeError("bug")

        checked = run(subscription, server)

        assert (checked.status, checked.consecutive_failures) == (TeaSubscription.Status.ERROR, 1)
        assert checked.lease_until is None

    def test_a_failed_write_is_a_failed_check_that_names_no_detail(self, subscription, server, mocker):
        """A check that read the server but could not record it backs off like any other failure."""
        mocker.patch.object(sync, "repoint_latest_pins", side_effect=RuntimeError("internal detail"))

        checked = run(subscription, server)

        assert (checked.status, checked.consecutive_failures) == (TeaSubscription.Status.ERROR, 1)
        assert checked.last_error == "The check failed unexpectedly."
        assert checked.lease_until is None
        assert checked.next_check_at > timezone.now()
        assert not checked.releases.exists()
        assert events(subscription) == [Event.CHECK_FAILED]

    def test_a_check_stopped_by_the_worker_time_limit_is_a_failed_check(self, subscription, server):
        from dramatiq.middleware import TimeLimitExceeded

        server.failure = TimeLimitExceeded()

        checked = run(subscription, server)

        assert (checked.status, checked.lease_until) == (TeaSubscription.Status.ERROR, None)

    def test_long_names_and_versions_are_cut_to_fit(self, subscription, server):
        server.name = "n" * 300
        long_named = {**artifact("a"), "name": "a" * 300}
        server.publish("r1", "v" * 300, days_ago=1, artifacts=[long_named])

        checked = run(subscription, server)

        assert checked.status == TeaSubscription.Status.OK
        assert len(checked.remote_name) == 255
        assert len(TeaRemoteRelease.objects.get(subscription=subscription).version) == 255
        assert len(TeaRemoteArtifact.objects.get(release__subscription=subscription).name) == 255

    def test_backoff_doubles_to_a_day(self):
        assert [sync.backoff(n).total_seconds() / 3600 for n in (1, 2, 3, 4, 5, 9)] == [2, 4, 8, 16, 24, 24]


def test_pins_only_in_archived_or_withdrawn_releases_are_read_once_a_day(subscription):
    now = timezone.now()
    product = Product.objects.create(team=subscription.component.team, name="product")
    active = ProductRelease.objects.create(product=product, name="active")
    archived = ProductRelease.objects.create(product=product, name="archived", archived_at=now)
    withdrawn = ProductRelease.objects.create(product=product, name="withdrawn", withdrawn_at=now)

    def pin(uuid, read_ago, into):
        remote_release = TeaRemoteRelease.objects.create(
            subscription=subscription, uuid=f"release-{uuid}", version=uuid, checked_at=now - read_ago
        )
        remote = TeaRemoteArtifact.objects.create(
            release=remote_release, uuid=uuid, version=1, snapshot={}, snapshot_fingerprint=uuid
        )
        ReleaseArtifact.objects.create(release=into, remote_artifact=remote)

    pin("in-active-release", timedelta(hours=1), active)
    pin("archived-read-an-hour-ago", timedelta(hours=1), archived)
    pin("withdrawn-read-a-day-ago", timedelta(hours=25), withdrawn)

    due = sorted(row["uuid"] for row in sync._pinned_rows(subscription, now))

    assert due == ["in-active-release", "withdrawn-read-a-day-ago"]


class TestScheduling:
    def test_the_cron_queues_only_due_and_free_subscriptions(self, sample_team, make_subscription, mocker):
        from sbomify.apps.tea import tasks

        due = make_subscription(sample_team, name="due")
        make_subscription(sample_team, name="later", next_check_at=timezone.now() + timedelta(hours=1))
        make_subscription(sample_team, name="held", lease_until=timezone.now() + timedelta(minutes=5))
        sent = mocker.patch.object(tasks.check_tea_subscription, "send")

        tasks.queue_due_tea_checks.fn()

        sent.assert_called_once_with(due.pk)

    def test_a_check_that_ran_queues_its_next_run(self, subscription, server, mocker):
        from sbomify.apps.tea import tasks

        mocker.patch.object(tasks, "check", lambda pk, force: run(subscription, server, force=force))
        later = mocker.patch.object(tasks.check_tea_subscription, "send_with_options")

        tasks.check_tea_subscription.fn(subscription.pk, force=True)

        (call,) = later.call_args_list
        assert call.kwargs["args"] == (subscription.pk,)
        assert 55 * 60_000 < call.kwargs["delay"] <= 60 * 60_000

    def test_a_check_that_failed_to_write_still_queues_its_next_run(self, subscription, server, mocker):
        from sbomify.apps.tea import tasks

        mocker.patch.object(sync, "repoint_latest_pins", side_effect=RuntimeError("bug"))
        mocker.patch.object(tasks, "check", lambda pk, force: run(subscription, server, force=force))
        later = mocker.patch.object(tasks.check_tea_subscription, "send_with_options")

        tasks.check_tea_subscription.fn(subscription.pk, force=True)

        (call,) = later.call_args_list
        assert 115 * 60_000 < call.kwargs["delay"] <= 120 * 60_000

    def test_a_check_that_raises_still_queues_the_next_one(self, subscription, mocker):
        from sbomify.apps.tea import tasks

        mocker.patch.object(tasks, "check", side_effect=RuntimeError("database gone"))
        later = mocker.patch.object(tasks.check_tea_subscription, "send_with_options")

        with pytest.raises(RuntimeError):
            tasks.check_tea_subscription.fn(subscription.pk)

        later.assert_called_once_with(args=(subscription.pk,), delay=60 * 60_000)

    def test_a_check_that_did_not_run_queues_nothing(self, subscription, mocker):
        from sbomify.apps.tea import tasks

        mocker.patch.object(tasks, "check", return_value=None)
        later = mocker.patch.object(tasks.check_tea_subscription, "send_with_options")

        tasks.check_tea_subscription.fn(subscription.pk)

        later.assert_not_called()


class TestWhatTheServerSends:
    """A server decides every value a check stores, so each one has to fit its column."""

    @pytest.mark.parametrize(
        "oversized",
        [
            lambda server: server.publish("r" * 65, "2.0", days_ago=1, artifacts=[]),
            lambda server: server.publish("r1", "1.0", days_ago=30, artifacts=[artifact("a" * 65)]),
            lambda server: server.publish("r1", "1.0", days_ago=30, artifacts=[artifact("a", version=2**31)]),
            lambda server: server.collection_versions.update(r1=2**31),
        ],
        ids=["release uuid", "artifact uuid", "artifact version", "collection version"],
    )
    def test_ids_and_counters_too_big_to_store_are_refused(self, subscription, server, oversized):
        oversized(server)

        checked = run(subscription, server)

        assert (checked.status, checked.last_error) == (
            TeaSubscription.Status.ERROR,
            "The server's answer is not valid TEA 1.0.",
        )

    @pytest.mark.parametrize(
        ("limit", "more"),
        [
            ("MAX_RELEASES", lambda server: server.publish("r2", "2.0", days_ago=1, artifacts=[])),
            ("MAX_ARTIFACTS", lambda server: server.publish("r1", "1.0", 30, [artifact("a"), artifact("b")])),
        ],
    )
    def test_a_component_too_large_to_follow_is_refused(self, subscription, server, monkeypatch, limit, more):
        monkeypatch.setattr(sync, limit, 1)
        more(server)

        checked = run(subscription, server)

        assert checked.status == TeaSubscription.Status.ERROR
        assert checked.last_error.startswith("The server lists more")
        assert not checked.releases.exists()


WHEN = {"effective": "2025-01-01T00:00:00Z", "published": "2025-01-01T00:00:00Z"}


def _changed(server):
    server.publish("r1", "1.0", days_ago=30, artifacts=[artifact("a", sha="b")])


def _replaced(server):
    server.publish("r1", "1.0", days_ago=30, artifacts=[artifact("a", version=2)])


def _removed(server):
    server.gone.add(("a", 1))
    server.publish("r1", "1.0", days_ago=30, artifacts=[])


def _release_removed(server):
    del server.releases["r1"]


def _lifecycle(event):
    def apply(server):
        server.cles["r1"] = [{"id": 1, **WHEN, **event}]

    return apply


def _newer_release(server):
    server.publish("r2", "2.0", days_ago=1, artifacts=[artifact("b")])


@pytest.mark.parametrize(
    "upstream,finding",
    [
        (_changed, pins.CHANGED),
        (_replaced, pins.NEWER_REVISION),
        (_removed, pins.GONE_UPSTREAM),
        (_release_removed, pins.RELEASE_REMOVED),
        (_lifecycle({"type": "endOfSupport", "supportId": "std"}), pins.OUT_OF_SUPPORT),
        (_lifecycle({"type": "endOfLife"}), pins.END_OF_LIFE),
        (_lifecycle({"type": "endOfDistribution"}), pins.NO_LONGER_DISTRIBUTED),
        (_newer_release, pins.NEWER_RELEASE),
    ],
    ids=["changed", "replaced", "removed", "release-removed", "eos", "eol", "eod", "newer-release"],
)
def test_each_upstream_change_shows_on_the_pin_and_leaves_it_as_pinned(subscription, server, upstream, finding):
    run(subscription, server)
    product = Product.objects.create(team=subscription.component.team, name="product")
    cut = ProductRelease.objects.create(product=product, name="1.0")
    pinned = TeaRemoteArtifact.objects.get(uuid="a", version=1)
    pins.pin(cut, pinned)
    snapshot = dict(pinned.snapshot)

    upstream(server)
    run(subscription, server)

    pin = cut.artifacts.get()
    assert pin.remote_artifact_id == pinned.pk
    pin.remote_artifact.refresh_from_db()
    assert pin.remote_artifact.snapshot == snapshot
    assert pins.findings(pin.remote_artifact)[0] == finding


@pytest.mark.parametrize("upstream", [_changed, _newer_release, None], ids=["changed", "newer-release", "unchanged"])
def test_a_check_that_finds_a_change_repaints_the_releases_pinning_it(
    subscription, server, upstream, mocker, django_capture_on_commit_callbacks
):
    run(subscription, server)
    product = Product.objects.create(team=subscription.component.team, name="product")
    cut = ProductRelease.objects.create(product=product, name="1.0")
    pins.pin(cut, TeaRemoteArtifact.objects.get(uuid="a", version=1))
    broadcast = mocker.patch("sbomify.apps.core.services.release_lifecycle.broadcast_to_workspace")

    if upstream is not None:
        upstream(server)
    with django_capture_on_commit_callbacks(execute=True):
        run(subscription, server)

    told = [call.kwargs["data"]["release_id"] for call in broadcast.call_args_list]
    assert told == ([] if upstream is None else [cut.id])


def test_a_replaced_revision_stays_replaced_once_its_release_is_unlisted(subscription, server):
    run(subscription, server)
    product = Product.objects.create(team=subscription.component.team, name="product")
    cut = ProductRelease.objects.create(product=product, name="1.0")
    pinned = TeaRemoteArtifact.objects.get(uuid="a", version=1)
    pins.pin(cut, pinned)
    _replaced(server)
    run(subscription, server)

    # Unlisted, the release's collection is not read: only the pinned revision is, and it still answers as it was.
    _release_removed(server)
    run(subscription, server)

    pinned.refresh_from_db()
    assert pinned.state == State.REPLACED
    assert pins.findings(pinned)[:2] == [pins.RELEASE_REMOVED, pins.NEWER_REVISION]


def test_a_revision_rewritten_then_removed_is_logged_gone_once(subscription, server):
    run(subscription, server)
    _changed(server)
    run(subscription, server)

    _removed(server)
    run(subscription, server)

    assert events(subscription).count(Event.ARTIFACT_GONE) == 1
