"""The provider-agnostic sync runner and the scheduled task."""

from __future__ import annotations

from datetime import timedelta

import pytest
from django.utils import timezone
from dramatiq.middleware import TimeLimitExceeded

from sbomify.apps.core.domain.exceptions import ExternalServiceError
from sbomify.apps.core.services.results import ServiceResult
from sbomify.apps.integrations.exceptions import ProviderAuthError
from sbomify.apps.integrations.models import Integration
from sbomify.apps.integrations.services import sync as sync_module
from sbomify.apps.integrations.services.sync import run_sync
from sbomify.apps.teams.fixtures import sample_team_with_owner_member  # noqa: F401

pytestmark = pytest.mark.django_db


def _install(monkeypatch, fn) -> None:
    monkeypatch.setattr(sync_module, "import_string", lambda path: fn)


class TestRunSync:
    def test_a_good_run_records_when_and_what(self, connected_vanta, monkeypatch) -> None:
        _install(monkeypatch, lambda integration: ServiceResult.success({"frameworks": 2, "controls": 40}))

        result = run_sync(connected_vanta)

        assert result.ok
        connected_vanta.refresh_from_db()
        assert connected_vanta.last_sync_status == Integration.SyncStatus.OK
        assert connected_vanta.last_sync_at is not None
        assert connected_vanta.last_sync_summary == {"frameworks": 2, "controls": 40}
        assert connected_vanta.last_sync_error == ""

    def test_a_previous_error_is_cleared_by_a_good_run(self, connected_vanta, monkeypatch) -> None:
        connected_vanta.last_sync_status = Integration.SyncStatus.FAILED
        connected_vanta.last_sync_error = "Vanta returned 500"
        connected_vanta.save()
        _install(monkeypatch, lambda integration: ServiceResult.success({}))

        run_sync(connected_vanta)

        connected_vanta.refresh_from_db()
        assert connected_vanta.last_sync_error == ""

    def test_a_dead_credential_is_recorded_rather_than_raised(self, connected_vanta, monkeypatch) -> None:
        def refuse(integration):
            # What ``connections.access_token`` does with a refused credential.
            integration.status = Integration.Status.REVOKED
            raise ProviderAuthError("Vanta needs reconnecting.", service="vanta")

        _install(monkeypatch, refuse)

        result = run_sync(connected_vanta)

        assert not result.ok
        connected_vanta.refresh_from_db()
        assert connected_vanta.last_sync_status == Integration.SyncStatus.FAILED
        assert "reconnecting" in connected_vanta.last_sync_error

    def test_a_refusal_from_the_api_asks_for_a_reconnect(self, connected_vanta, monkeypatch) -> None:
        """A 401 or 403 mid-sync, outside the token refresh that marks a refused
        credential. On a consent-screen connection, left connected, the scheduler
        would retry a dead credential every six hours and the tab would offer no
        reconnect."""
        from sbomify.apps.integrations.tests._providers import ROTATING

        monkeypatch.setattr(sync_module, "get_provider", lambda key: ROTATING)

        def refuse(integration):
            raise ProviderAuthError("Vanta rejected the connection. Reconnect the workspace.", service="vanta")

        _install(monkeypatch, refuse)

        run_sync(connected_vanta)

        assert Integration.objects.get(pk=connected_vanta.pk).status == Integration.Status.REVOKED

    def test_a_replaced_vanta_token_is_dropped_rather_than_revoked(self, connected_vanta, monkeypatch) -> None:
        """Vanta keeps one live token per application and refuses the old one
        the moment anything else mints a new one. The workspace's client ID and
        secret still work, so asking a human to paste them again would be wrong:
        the next run mints a fresh token instead."""

        def refuse(integration):
            raise ProviderAuthError("Vanta rejected the connection. Reconnect the workspace.", service="vanta")

        _install(monkeypatch, refuse)

        result = run_sync(connected_vanta)

        assert not result.ok
        stored = Integration.objects.get(pk=connected_vanta.pk)
        assert stored.status == Integration.Status.CONNECTED
        assert stored.last_sync_status == Integration.SyncStatus.FAILED
        assert stored.token_is_stale

    def test_vanta_credentials_refused_at_minting_stay_revoked(self, connected_vanta, monkeypatch) -> None:
        def mint_refused(integration):
            Integration.objects.filter(pk=integration.pk).update(status=Integration.Status.REVOKED)
            integration.status = Integration.Status.REVOKED
            raise ProviderAuthError("Vanta needs a client ID and secret.", service="vanta")

        _install(monkeypatch, mint_refused)

        run_sync(connected_vanta)

        assert Integration.objects.get(pk=connected_vanta.pk).status == Integration.Status.REVOKED

    def test_a_refusal_of_a_replaced_credential_leaves_the_new_one_connected(
        self, connected_vanta, monkeypatch
    ) -> None:
        def reconnect_then_refuse(integration):
            Integration.objects.filter(pk=integration.pk).update(connected_at=timezone.now())
            raise ProviderAuthError("Vanta rejected the connection. Reconnect the workspace.", service="vanta")

        _install(monkeypatch, reconnect_then_refuse)

        run_sync(connected_vanta)

        assert Integration.objects.get(pk=connected_vanta.pk).status == Integration.Status.CONNECTED

    def test_an_unreachable_provider_is_recorded(self, connected_vanta, monkeypatch) -> None:
        def unavailable(integration):
            raise ExternalServiceError("Vanta returned 503", service="vanta")

        _install(monkeypatch, unavailable)

        assert not run_sync(connected_vanta).ok
        connected_vanta.refresh_from_db()
        assert connected_vanta.last_sync_status == Integration.SyncStatus.FAILED

    def test_an_unexpected_crash_does_not_escape(self, connected_vanta, monkeypatch) -> None:
        """A broken sync must not poison the task queue."""

        def boom(integration):
            raise ZeroDivisionError("oops")

        _install(monkeypatch, boom)

        result = run_sync(connected_vanta)

        assert not result.ok
        connected_vanta.refresh_from_db()
        assert connected_vanta.last_sync_status == Integration.SyncStatus.FAILED

    def test_a_run_the_worker_stops_is_recorded(self, connected_vanta, monkeypatch) -> None:
        """The time limit raises outside Exception, and the card would call the run started until it goes stale."""

        def runs_out(integration):
            raise TimeLimitExceeded

        _install(monkeypatch, runs_out)

        assert not run_sync(connected_vanta).ok
        connected_vanta.refresh_from_db()
        assert connected_vanta.last_sync_status == Integration.SyncStatus.FAILED
        assert "stopped before it finished" in connected_vanta.last_sync_error

    def test_a_failed_result_is_recorded_too(self, connected_vanta, monkeypatch) -> None:
        _install(monkeypatch, lambda integration: ServiceResult.failure("no frameworks", status_code=400))

        assert not run_sync(connected_vanta).ok
        connected_vanta.refresh_from_db()
        assert connected_vanta.last_sync_error == "no frameworks"

    def test_a_provider_that_is_no_longer_registered_fails_cleanly(self, connected_vanta) -> None:
        connected_vanta.provider = "gone"
        connected_vanta.save()

        result = run_sync(connected_vanta)

        assert not result.ok
        assert result.status_code == 400


class TestScheduling:
    def test_queues_only_the_stale_connections(self, connected_vanta, monkeypatch) -> None:
        from sbomify.apps.integrations import tasks

        queued: list[str] = []
        monkeypatch.setattr(tasks.sync_integration, "send", lambda integration_id: queued.append(integration_id))

        connected_vanta.last_sync_at = timezone.now()
        connected_vanta.save()
        tasks.sync_due_integrations()
        assert queued == []

        connected_vanta.last_sync_at = timezone.now() - tasks.SYNC_INTERVAL - timedelta(minutes=1)
        connected_vanta.save()
        tasks.sync_due_integrations()
        assert queued == [connected_vanta.id]

    def test_a_run_that_finished_just_after_the_last_tick_is_due_at_the_next(
        self, connected_vanta, monkeypatch
    ) -> None:
        """last_sync_at is written when a run ends, so at the next tick it is a little under six hours old.

        Skipping it there would put successful syncs twelve hours apart.
        """
        from sbomify.apps.integrations import tasks

        queued: list[str] = []
        monkeypatch.setattr(tasks.sync_integration, "send", lambda integration_id: queued.append(integration_id))

        connected_vanta.last_sync_at = timezone.now() - tasks.SYNC_INTERVAL + timedelta(minutes=25)
        connected_vanta.save()
        tasks.sync_due_integrations()

        assert queued == [connected_vanta.id]

    def test_a_never_synced_connection_is_due(self, connected_vanta, monkeypatch) -> None:
        from sbomify.apps.integrations import tasks

        queued: list[str] = []
        monkeypatch.setattr(tasks.sync_integration, "send", lambda integration_id: queued.append(integration_id))

        tasks.sync_due_integrations()

        assert queued == [connected_vanta.id]

    def test_a_connection_needing_a_reconnect_is_skipped(self, connected_vanta, monkeypatch) -> None:
        """There is no credential to try, so queueing it only refills the error log."""
        from sbomify.apps.integrations import tasks

        queued: list[str] = []
        monkeypatch.setattr(tasks.sync_integration, "send", lambda integration_id: queued.append(integration_id))

        connected_vanta.status = Integration.Status.REVOKED
        connected_vanta.save()
        tasks.sync_due_integrations()

        assert queued == []

    def test_syncing_a_deleted_connection_is_a_no_op(self, monkeypatch) -> None:
        from sbomify.apps.integrations import tasks

        monkeypatch.setattr(tasks, "run_sync", lambda integration: pytest.fail("should not have run"))

        tasks.sync_integration("nonexistent1")


def _records_into(runs: list[str]):
    """A ``run_sync`` that only says which connection reached it."""

    def _run(integration) -> ServiceResult[dict]:
        runs.append(integration.id)
        return ServiceResult.success({})

    return _run


class TestClaimingAConnection:
    """One run per connection at a time, and none at all once it is gone."""

    def test_a_run_already_under_way_is_not_joined(self, connected_vanta, monkeypatch) -> None:
        """Sync now, the OAuth callback and the scheduler can all queue the same row.

        Two runs against one account duplicate every per-control request and
        let the slower one write its older answers last.
        """
        from sbomify.apps.integrations import tasks

        runs: list[str] = []
        monkeypatch.setattr(tasks, "run_sync", _records_into(runs))

        connected_vanta.last_sync_status = Integration.SyncStatus.RUNNING
        connected_vanta.save()

        tasks.sync_integration(connected_vanta.id)

        assert runs == []

    def test_a_claim_from_a_worker_that_died_expires(self, connected_vanta, monkeypatch) -> None:
        """Otherwise a killed worker ends syncing for that workspace for good."""
        from sbomify.apps.integrations import tasks

        runs: list[str] = []
        monkeypatch.setattr(tasks, "run_sync", _records_into(runs))

        Integration.objects.filter(pk=connected_vanta.pk).update(
            last_sync_status=Integration.SyncStatus.RUNNING,
            updated_at=timezone.now() - tasks.SYNC_LEASE - timedelta(minutes=1),
        )

        tasks.sync_integration(connected_vanta.id)

        assert runs == [connected_vanta.id]

    def test_a_disconnect_cancels_work_already_queued(self, connected_vanta, monkeypatch) -> None:
        """The check has to be here, not at queueing time.

        A queued task that loaded the row before the disconnect still holds the
        credential, and would go on updating catalogs for an account nobody is
        connected to.
        """
        from sbomify.apps.integrations import tasks

        monkeypatch.setattr(tasks, "run_sync", lambda integration: pytest.fail("should not have run"))

        integration_id = connected_vanta.id
        connected_vanta.delete()

        tasks.sync_integration(integration_id)

    def test_a_connection_needing_a_reconnect_is_not_claimed(self, connected_vanta, monkeypatch) -> None:
        from sbomify.apps.integrations import tasks

        monkeypatch.setattr(tasks, "run_sync", lambda integration: pytest.fail("should not have run"))

        connected_vanta.status = Integration.Status.REVOKED
        connected_vanta.save()

        tasks.sync_integration(connected_vanta.id)

    def test_claiming_marks_the_connection_as_syncing(self, connected_vanta, monkeypatch) -> None:
        from sbomify.apps.integrations import tasks

        seen: list[str] = []

        def record(integration):
            seen.append(Integration.objects.get(pk=integration.pk).last_sync_status)
            return ServiceResult.success({})

        monkeypatch.setattr(tasks, "run_sync", record)

        tasks.sync_integration(connected_vanta.id)

        assert seen == [Integration.SyncStatus.RUNNING]

    @pytest.mark.parametrize("reconnect_at", ["before_the_read", "after_the_read"])
    def test_a_reconnect_inside_a_claim_leaves_one_run_on_the_new_credential(
        self, connected_vanta, monkeypatch, reconnect_at
    ) -> None:
        """The callback queues a run for the new credential, so a claim the reconnect
        lands inside must not come out holding that credential as well."""
        from django.db.models.query import QuerySet

        from sbomify.apps.integrations import tasks
        from sbomify.apps.integrations.oauth import TokenSet
        from sbomify.apps.integrations.providers.vanta import VANTA
        from sbomify.apps.integrations.services.connections import save_connection

        def reconnect() -> None:
            token_set = TokenSet("vat_new", "vrt_new", timezone.now() + timedelta(hours=1), ())
            save_connection(connected_vanta.team, VANTA, token_set, connected_vanta.connected_by)

        real_first = QuerySet.first
        fired: list[bool] = []

        def first_around_a_reconnect(queryset):
            if fired:
                return real_first(queryset)
            fired.append(True)
            if reconnect_at == "before_the_read":
                reconnect()
                return real_first(queryset)
            row = real_first(queryset)
            reconnect()
            return row

        monkeypatch.setattr(QuerySet, "first", first_around_a_reconnect)
        claims = [tasks._claim(connected_vanta.id)]
        monkeypatch.setattr(QuerySet, "first", real_first)
        claims.append(tasks._claim(connected_vanta.id))

        assert fired
        current = Integration.objects.get(pk=connected_vanta.pk).connected_at
        assert [claim is not None and claim.connected_at == current for claim in claims].count(True) == 1


class TestASupersededRunDoesNotReportItsResult:
    """A reconnect moves ``connected_at``, and the run that missed it loses."""

    def test_a_result_from_the_replaced_credential_is_dropped(self, connected_vanta, monkeypatch) -> None:
        def reconnect_then_succeed(integration):
            Integration.objects.filter(pk=integration.pk).update(
                connected_at=timezone.now(), last_sync_status=Integration.SyncStatus.OK
            )
            return ServiceResult.success({"frameworks": 1})

        _install(monkeypatch, reconnect_then_succeed)

        run_sync(connected_vanta)

        stored = Integration.objects.get(pk=connected_vanta.pk)
        assert stored.last_sync_summary == {}
        assert stored.last_sync_at is None

    def test_a_failure_from_the_replaced_credential_is_dropped_too(self, connected_vanta, monkeypatch) -> None:
        """A superseded run must not put the new connection into a failed state."""

        def reconnect_then_fail(integration):
            Integration.objects.filter(pk=integration.pk).update(
                connected_at=timezone.now(), last_sync_status=Integration.SyncStatus.OK
            )
            raise ExternalServiceError("Vanta is not answering.")

        _install(monkeypatch, reconnect_then_fail)

        run_sync(connected_vanta)

        assert Integration.objects.get(pk=connected_vanta.pk).last_sync_status == Integration.SyncStatus.OK

    def test_a_superseded_run_does_not_re_claim_the_connection(self, connected_vanta, monkeypatch) -> None:
        """The opening RUNNING write is a write like any other.

        Unconditional, it was a way to undo a reconnect: `save_connection`
        clears the claim so the queued replacement can take it, and a stale
        worker writing RUNNING through its old instance blocks that replacement
        for the lease.
        """
        Integration.objects.filter(pk=connected_vanta.pk).update(
            connected_at=timezone.now(), last_sync_status=Integration.SyncStatus.NEVER
        )
        _install(monkeypatch, lambda integration: ServiceResult.success({}))

        run_sync(connected_vanta)

        assert Integration.objects.get(pk=connected_vanta.pk).last_sync_status == Integration.SyncStatus.NEVER

    def test_an_ordinary_run_still_records_its_result(self, connected_vanta, monkeypatch) -> None:
        _install(monkeypatch, lambda integration: ServiceResult.success({"frameworks": 2}))

        run_sync(connected_vanta)

        stored = Integration.objects.get(pk=connected_vanta.pk)
        assert stored.last_sync_status == Integration.SyncStatus.OK
        assert stored.last_sync_summary == {"frameworks": 2}
        assert stored.last_sync_at is not None


class TestTheQueuedMark:
    """What lets the settings page say "Syncing" before a worker takes the run."""

    def test_claiming_the_run_clears_it(self, connected_vanta, monkeypatch) -> None:
        from sbomify.apps.integrations import tasks

        monkeypatch.setattr(tasks, "run_sync", _records_into([]))
        Integration.objects.filter(pk=connected_vanta.pk).update(sync_queued_at=timezone.now())

        tasks.sync_integration(connected_vanta.id)

        connected_vanta.refresh_from_db()
        assert connected_vanta.sync_queued_at is None

    def test_a_declined_run_clears_it(self, connected_vanta, monkeypatch) -> None:
        """Otherwise a duplicate message keeps the page saying "Syncing" for the whole lease."""
        from sbomify.apps.integrations import tasks

        monkeypatch.setattr(tasks, "run_sync", lambda integration: pytest.fail("should not have run"))
        Integration.objects.filter(pk=connected_vanta.pk).update(
            last_sync_status=Integration.SyncStatus.RUNNING, sync_queued_at=timezone.now()
        )

        tasks.sync_integration(connected_vanta.id)

        connected_vanta.refresh_from_db()
        assert connected_vanta.sync_queued_at is None

    def test_the_scheduler_sets_it(self, connected_vanta, monkeypatch) -> None:
        from sbomify.apps.integrations import tasks

        monkeypatch.setattr(tasks.sync_integration, "send", lambda integration_id: None)

        tasks.sync_due_integrations()

        connected_vanta.refresh_from_db()
        assert connected_vanta.sync_queued_at is not None

    def test_a_declined_run_leaves_a_replacement_runs_mark_alone(self, connected_vanta, monkeypatch) -> None:
        """A reconnect between this message's read and its claim queues a replacement with its own mark.

        Clearing by id alone would wipe that mark, and the card would say nothing
        is happening while the replacement is still waiting for a worker.
        """
        from sbomify.apps.integrations import tasks

        Integration.objects.filter(pk=connected_vanta.pk).update(
            sync_queued_at=timezone.now() - timedelta(minutes=5)
        )
        replacement_mark = timezone.now()

        def reconnect_then_decline(integration_id):
            Integration.objects.filter(pk=integration_id).update(
                connected_at=timezone.now(), sync_queued_at=replacement_mark
            )
            return None

        monkeypatch.setattr(tasks, "_claim", reconnect_then_decline)
        monkeypatch.setattr(tasks, "run_sync", lambda integration: pytest.fail("should not have run"))

        tasks.sync_integration(connected_vanta.id)

        connected_vanta.refresh_from_db()
        assert connected_vanta.sync_queued_at == replacement_mark


class TestHeartbeat:
    """A live run says so, so a dead one can be told apart within minutes."""

    def test_it_moves_updated_at_on_a_running_claim(self, connected_vanta) -> None:
        from sbomify.apps.integrations.services.sync import heartbeat

        old = timezone.now() - timedelta(minutes=5)
        Integration.objects.filter(pk=connected_vanta.pk).update(
            last_sync_status=Integration.SyncStatus.RUNNING, updated_at=old
        )

        heartbeat(connected_vanta)

        assert Integration.objects.get(pk=connected_vanta.pk).updated_at > old

    def test_it_writes_at_most_once_a_minute(self, connected_vanta, django_assert_num_queries) -> None:
        from sbomify.apps.integrations.services.sync import heartbeat

        Integration.objects.filter(pk=connected_vanta.pk).update(last_sync_status=Integration.SyncStatus.RUNNING)
        heartbeat(connected_vanta)

        with django_assert_num_queries(0):
            heartbeat(connected_vanta)

    def test_a_superseded_run_cannot_keep_the_replacement_looking_busy(self, connected_vanta) -> None:
        from sbomify.apps.integrations.services.sync import heartbeat

        old = timezone.now() - timedelta(minutes=5)
        Integration.objects.filter(pk=connected_vanta.pk).update(
            last_sync_status=Integration.SyncStatus.RUNNING, updated_at=old, connected_at=timezone.now()
        )

        heartbeat(connected_vanta)

        assert Integration.objects.get(pk=connected_vanta.pk).updated_at == old

    def test_a_claim_that_went_quiet_can_be_taken_over_without_waiting_out_the_lease(
        self, connected_vanta, monkeypatch
    ) -> None:
        """Otherwise Sync now is declined for half an hour after a deploy kills a run."""
        from sbomify.apps.integrations import tasks
        from sbomify.apps.integrations.services.sync import SYNC_STALE

        runs: list[str] = []
        monkeypatch.setattr(tasks, "run_sync", _records_into(runs))
        Integration.objects.filter(pk=connected_vanta.pk).update(
            last_sync_status=Integration.SyncStatus.RUNNING,
            updated_at=timezone.now() - SYNC_STALE - timedelta(minutes=1),
        )

        tasks.sync_integration(connected_vanta.id)

        assert runs == [connected_vanta.id]

    def test_a_vanta_sync_beats_while_it_works(self, connected_vanta, monkeypatch, vanta_credentials) -> None:
        from sbomify.apps.integrations.services import vanta_sync

        class _Client:
            dropped_items = 0

            def frameworks(self):
                return iter([{"id": "fw", "displayName": "SOC 2 Type II", "shorthandName": "SOC 2"}])

            def framework_controls(self, framework_id):
                return iter([{"id": "c1", "externalId": "CC1.1", "name": "One", "domains": ["Security"]}])

            def control(self, control_id):
                return {"status": "COMPLETED"}

            def framework_requirements(self, framework_id):
                return None

        beats: list[str] = []
        monkeypatch.setattr(vanta_sync, "VantaClient", lambda token, base_url: _Client())
        monkeypatch.setattr(vanta_sync, "access_token", lambda integration, provider: "vat_token")
        monkeypatch.setattr(vanta_sync, "heartbeat", lambda integration: beats.append(integration.id))

        assert vanta_sync.sync(connected_vanta).ok
        assert len(beats) >= 2

    def test_paging_through_a_long_controls_list_keeps_beating(
        self, connected_vanta, monkeypatch, vanta_credentials, vanta_sleeps
    ) -> None:
        """One framework's controls can be many pages and rate-limit waits inside a single list() call.

        Each request attempt beats, including a page with nothing usable on it
        and a retry after a 429, so a slow but healthy run never looks stopped.
        """
        from sbomify.apps.integrations.providers import vanta as vanta_module
        from sbomify.apps.integrations.services import vanta_sync

        class _Raw:
            def __init__(self, status: int, payload: object) -> None:
                self.status_code = status
                self._payload = payload

            def json(self) -> object:
                return self._payload

        def page(items: list[object], cursor: str | None) -> dict:
            info = {"hasNextPage": True, "endCursor": cursor} if cursor else {"hasNextPage": False}
            return {"results": {"data": items, "pageInfo": info}}

        control_pages = {
            None: page([{"id": "c1", "externalId": "CC1.1", "name": "One", "domains": ["Security"]}], "p2"),
            "p2": page([], "p3"),
            "p3": page([{"id": "c2", "externalId": "CC1.2", "name": "Two", "domains": ["Security"]}], None),
        }
        throttled = {"p3": True}
        beats: list[str] = []
        requests_seen: list[str] = []

        def fake_request(method, url, params=None, **kwargs):
            path = url.split("api.vanta.example", 1)[1]
            requests_seen.append(path)
            if path == "/v1/frameworks":
                return _Raw(200, page([{"id": "fw", "displayName": "SOC 2 Type II", "shorthandName": "SOC 2"}], None))
            if path == "/v1/frameworks/fw/controls":
                cursor = (params or {}).get("pageCursor")
                if throttled.pop(cursor, False):
                    return _Raw(429, {})
                return _Raw(200, control_pages[cursor])
            if path.startswith("/v1/controls/"):
                return _Raw(200, {"status": "COMPLETED"})
            return _Raw(200, {})

        monkeypatch.setattr(vanta_module, "request_with_retry", fake_request)
        monkeypatch.setattr(vanta_sync, "access_token", lambda integration, provider: "vat_token")
        monkeypatch.setattr(vanta_sync, "heartbeat", lambda integration: beats.append(integration.id))

        assert vanta_sync.sync(connected_vanta).ok

        controls_requests = [p for p in requests_seen if p == "/v1/frameworks/fw/controls"]
        # Three pages plus the 429 retry, each preceded by a beat.
        assert len(controls_requests) == 4
        assert len(beats) >= len(requests_seen)
        from sbomify.apps.controls.models import Control

        assert Control.objects.filter(catalog__team=connected_vanta.team).count() == 2

