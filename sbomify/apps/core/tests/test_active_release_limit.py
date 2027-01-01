"""A plan's limit on active releases: what counts, what is archived to stay inside it, and what never is.

The limit never refuses a write. A release that pushes a workspace over it
archives the oldest active release a newer release replaces; when every active
release is the newest of its line, the write goes through over the limit.
"""

from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta
from datetime import timezone as dt_timezone
from threading import Barrier
from typing import Any

import pytest
from django.db import close_old_connections
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from sbomify.apps.access_tokens.models import AccessToken
from sbomify.apps.billing.models import BillingPlan
from sbomify.apps.core.models import Release, ReleaseSupersession
from sbomify.apps.core.services import release_limit
from sbomify.apps.core.services.cle import create_cle_event, create_release_cle_event
from sbomify.apps.core.services.release_lifecycle import set_release_state, untracked_notice
from sbomify.apps.core.tests.shared_fixtures import (
    get_api_headers,
    release_manager,
    setup_authenticated_client_session,
)
from sbomify.apps.sboms.models import Product, ReleaseCLEEvent
from sbomify.apps.teams.models import Member, Workspace

EVERY_VERSION = [{"range": "vers:generic/*"}]


def _release(product: Product, name: str, year: int) -> Release:
    day = datetime(year, 1, 1, tzinfo=dt_timezone.utc)
    return Release.objects.create(product=product, name=name, version=name, created_at=day, released_at=day)


def _new_line(old: Release, new: Release) -> None:
    """``new`` starts a line after ``old``: both stay active, and ``old`` is no longer the newest of its line."""
    result = create_release_cle_event(
        old,
        "supersededBy",
        new.released_at,
        superseded_by_version=new.version,
        drop_in=False,
        actor_id=release_manager(),
    )
    assert result.ok, result.error


def _limit(product: Product, limit: int | None) -> None:
    BillingPlan.objects.filter(key=product.team.billing_plan).update(max_active_releases=limit)


def _create(api: tuple[Client, AccessToken], product: Product, name: str, prefix: str = "v1", **body: Any) -> Any:
    client, token = api
    return client.post(
        f"/api/{prefix}/releases",
        data={"product_id": product.pk, "name": name, "version": name, **body},
        content_type="application/json",
        **get_api_headers(token),
    )


def _archived(product_team_id: Any) -> set[str]:
    return set(
        Release.objects.filter(
            product__team_id=product_team_id, archived_reason=Release.ArchivedReason.PLAN_LIMIT
        ).values_list("name", flat=True)
    )


@pytest.fixture(autouse=True)
def quiet_email(mocker: Any) -> Any:
    return mocker.patch("sbomify.apps.core.services.release_limit.notify_releases_archived")


@pytest.mark.django_db
class TestCreate:
    @pytest.mark.parametrize("prefix", ["v1", "v2"])
    def test_a_create_over_the_limit_archives_the_oldest_replaced_release(
        self, authenticated_api_client: tuple[Client, AccessToken], sample_product: Product, prefix: str
    ) -> None:
        old, newer, head = (_release(sample_product, n, y) for n, y in (("1.0", 2020), ("1.1", 2021), ("2.0", 2022)))
        _new_line(old, head)
        _new_line(newer, head)
        _limit(sample_product, 3)

        response = _create(authenticated_api_client, sample_product, "3.0", prefix)

        assert response.status_code == 201, response.content
        old.refresh_from_db()
        assert old.archived_at is not None
        assert old.archived_reason == Release.ArchivedReason.PLAN_LIMIT
        assert release_limit.active_release_count(sample_product.team_id) == 3
        assert _archived(sample_product.team_id) == {"1.0"}

    def test_the_oldest_is_read_from_the_release_date_not_the_record(
        self, authenticated_api_client: tuple[Client, AccessToken], sample_product: Product
    ) -> None:
        late_record = _release(sample_product, "1.0", 2020)
        early_record = _release(sample_product, "1.1", 2021)
        Release.objects.filter(pk=early_record.pk).update(created_at=datetime(2019, 1, 1, tzinfo=dt_timezone.utc))
        head = _release(sample_product, "2.0", 2022)
        _new_line(late_record, head)
        _new_line(early_record, head)
        _limit(sample_product, 3)

        assert _create(authenticated_api_client, sample_product, "3.0").status_code == 201
        assert _archived(sample_product.team_id) == {"1.0"}

    def test_heads_are_never_archived_so_the_create_goes_over_the_limit(
        self, authenticated_api_client: tuple[Client, AccessToken], sample_product: Product
    ) -> None:
        for name, year in (("1.0", 2020), ("1.1", 2021)):
            _release(sample_product, name, year)
        _limit(sample_product, 2)

        response = _create(authenticated_api_client, sample_product, "2.0")

        assert response.status_code == 201, response.content
        assert _archived(sample_product.team_id) == set()
        assert release_limit.active_release_count(sample_product.team_id) == 3

    def test_a_withdrawn_successor_hands_the_line_back_so_its_predecessor_is_a_head(
        self, authenticated_api_client: tuple[Client, AccessToken], sample_product: Product
    ) -> None:
        old, yanked = _release(sample_product, "1.0", 2020), _release(sample_product, "1.1", 2021)
        _new_line(old, yanked)
        assert set_release_state(yanked, "withdraw", reason="defective").ok
        _limit(sample_product, 1)

        assert _create(authenticated_api_client, sample_product, "2.0").status_code == 201
        assert _archived(sample_product.team_id) == set()

    def test_latest_never_counts_and_is_never_archived(
        self, authenticated_api_client: tuple[Client, AccessToken], sample_product: Product
    ) -> None:
        latest = Release.get_or_create_latest_release(sample_product)
        old = _release(sample_product, "1.0", 2020)
        _limit(sample_product, 1)
        assert release_limit.active_release_count(sample_product.team_id) == 1

        response = _create(
            authenticated_api_client, sample_product, "2.0", supersedes=[{"release_id": old.pk, "drop_in": False}]
        )

        assert response.status_code == 201, response.content
        latest.refresh_from_db()
        assert latest.archived_at is None
        assert _archived(sample_product.team_id) == {"1.0"}

    def test_no_limit_means_no_count_and_nothing_archived(
        self,
        authenticated_api_client: tuple[Client, AccessToken],
        sample_product: Product,
        django_assert_max_num_queries: Any,
    ) -> None:
        old, head = _release(sample_product, "1.0", 2020), _release(sample_product, "2.0", 2021)
        _new_line(old, head)
        _limit(sample_product, None)

        assert _create(authenticated_api_client, sample_product, "3.0").status_code == 201
        assert _archived(sample_product.team_id) == set()
        with django_assert_max_num_queries(1):
            with release_limit.enforce_release_limit(sample_product.team_id):
                pass

    def test_eviction_writes_no_edge_and_no_lifecycle_event(
        self, authenticated_api_client: tuple[Client, AccessToken], sample_product: Product
    ) -> None:
        old, head = _release(sample_product, "1.0", 2020), _release(sample_product, "2.0", 2021)
        _new_line(old, head)
        _limit(sample_product, 2)
        edges, events = ReleaseSupersession.objects.count(), ReleaseCLEEvent.objects.count()

        assert _create(authenticated_api_client, sample_product, "3.0").status_code == 201

        assert _archived(sample_product.team_id) == {"1.0"}
        assert (ReleaseSupersession.objects.count(), ReleaseCLEEvent.objects.count()) == (edges, events)


@pytest.mark.django_db
def test_a_workspace_already_over_a_new_limit_keeps_its_count(
    authenticated_api_client: tuple[Client, AccessToken], sample_product: Product
) -> None:
    releases = [_release(sample_product, f"1.{n}", 2015 + n) for n in range(4)]
    head = _release(sample_product, "2.0", 2022)
    for release in releases:
        _new_line(release, head)
    _limit(sample_product, 2)
    assert _archived(sample_product.team_id) == set()

    assert _create(authenticated_api_client, sample_product, "3.0").status_code == 201

    assert _archived(sample_product.team_id) == {"1.0"}
    assert release_limit.active_release_count(sample_product.team_id) == 5


@pytest.mark.django_db
class TestReactivation:
    def test_reactivating_archives_another_release_never_itself(self, sample_product: Product) -> None:
        older, revived = _release(sample_product, "1.0", 2019), _release(sample_product, "1.1", 2020)
        head = _release(sample_product, "2.0", 2021)
        _new_line(older, head)
        _new_line(revived, head)
        assert set_release_state(revived, "archive").ok
        _limit(sample_product, 2)

        result = set_release_state(revived, "reactivate")

        assert result.ok, result.error
        assert result.value is not None and result.value.archived_at is None
        assert _archived(sample_product.team_id) == {"1.0"}

    def test_withdrawing_an_edge_that_brings_a_release_back_archives_another(self, sample_product: Product) -> None:
        oldest, head = _release(sample_product, "1.0", 2019), _release(sample_product, "2.0", 2022)
        _new_line(oldest, head)
        retired, replacement = _release(sample_product, "1.5", 2020), _release(sample_product, "1.6", 2021)
        replaced = create_release_cle_event(
            retired,
            "supersededBy",
            replacement.released_at,
            superseded_by_version="1.6",
            drop_in=True,
            actor_id=release_manager(),
        )
        assert replaced.ok and replaced.value is not None
        _limit(sample_product, 3)

        result = create_release_cle_event(
            retired, "withdrawn", timezone.now(), withdrawn_event_id=replaced.value.event_id
        )

        assert result.ok, result.error
        assert _archived(sample_product.team_id) == {"1.0"}
        assert release_limit.active_release_count(sample_product.team_id) == 3

    def test_withdrawing_a_product_end_of_life_archives_the_excess(self, sample_product: Product) -> None:
        old, newer, head = (_release(sample_product, n, y) for n, y in (("1.0", 2019), ("1.1", 2020), ("2.0", 2021)))
        _new_line(old, head)
        _new_line(newer, head)
        ended = create_cle_event(
            sample_product, "endOfLife", datetime(2023, 1, 1, tzinfo=dt_timezone.utc), versions=EVERY_VERSION
        )
        assert ended.ok and ended.value is not None
        assert release_limit.active_release_count(sample_product.team_id) == 0
        _limit(sample_product, 1)

        result = create_cle_event(sample_product, "withdrawn", timezone.now(), withdrawn_event_id=ended.value.event_id)

        assert result.ok, result.error
        assert _archived(sample_product.team_id) == {"1.0", "1.1"}
        assert release_limit.active_release_count(sample_product.team_id) == 1

    def test_moving_a_successor_date_ahead_brings_its_predecessor_back_and_archives_another(
        self, authenticated_api_client: tuple[Client, AccessToken], sample_product: Product
    ) -> None:
        oldest, head = _release(sample_product, "1.0", 2018), _release(sample_product, "2.0", 2022)
        _new_line(oldest, head)
        retired = _release(sample_product, "1.5", 2019)
        response = _create(authenticated_api_client, sample_product, "1.6", supersedes=[{"release_id": retired.pk}])
        assert response.status_code == 201, response.content
        _limit(sample_product, 3)
        client, token = authenticated_api_client

        moved = client.patch(
            f"/api/v1/releases/{response.json()['id']}",
            data={"released_at": (timezone.now() + timedelta(days=365)).isoformat()},
            content_type="application/json",
            **get_api_headers(token),
        )

        assert moved.status_code == 200, moved.content
        assert _archived(sample_product.team_id) == {"1.0"}


@pytest.mark.django_db
class TestAfterEviction:
    def _evict_one(self, api: tuple[Client, AccessToken], product: Product, capture: Any) -> Release:
        old, head = _release(product, "1.0", 2020), _release(product, "2.0", 2021)
        _new_line(old, head)
        _limit(product, 2)
        with capture(execute=True):
            assert _create(api, product, "3.0").status_code == 201
        return old

    def test_one_email_goes_out_after_commit(
        self,
        authenticated_api_client: tuple[Client, AccessToken],
        sample_product: Product,
        quiet_email: Any,
        django_capture_on_commit_callbacks: Any,
    ) -> None:
        old = self._evict_one(authenticated_api_client, sample_product, django_capture_on_commit_callbacks)

        quiet_email.assert_called_once()
        team_id, archived, limit = quiet_email.call_args.args
        assert team_id == sample_product.team_id
        assert limit == 2
        assert [item["name"] for item in archived] == [f"{sample_product.name} 1.0"]
        assert archived[0]["path"] == f"/product/{sample_product.pk}/release/{old.pk}/"

    def test_the_email_reaches_owners_and_admins_only(
        self, sample_product: Product, guest_user: Any, mocker: Any
    ) -> None:
        from sbomify.apps.billing import email_notifications

        Member.objects.create(team=sample_product.team, user=guest_user, role="admin")
        send = mocker.patch.object(email_notifications, "send_billing_email")

        email_notifications.notify_releases_archived(sample_product.team_id, [{"name": "P 1.0", "path": "/x/"}], 2)

        assert sorted(call.args[1].role for call in send.call_args_list) == ["admin", "owner"]
        assert {call.args[3] for call in send.call_args_list} == {"releases_archived"}

    def test_the_release_page_says_why_and_the_trust_center_does_not(
        self,
        authenticated_api_client: tuple[Client, AccessToken],
        sample_product: Product,
        django_capture_on_commit_callbacks: Any,
    ) -> None:
        old = self._evict_one(authenticated_api_client, sample_product, django_capture_on_commit_callbacks)
        old = Release.objects.select_related("product").get(pk=old.pk)

        private, public = untracked_notice(old), untracked_notice(old, public_only=True)

        assert private is not None and public is not None
        assert private["reason"] == "It was archived to stay within the plan's limit on active releases"
        assert public["reason"] == "It was archived"

    def test_the_lifecycle_card_says_why_on_a_release_with_nothing_to_scan(
        self,
        authenticated_api_client: tuple[Client, AccessToken],
        sample_product: Product,
        sample_user: Any,
        guest_user: Any,
        django_capture_on_commit_callbacks: Any,
    ) -> None:
        """No artifacts means no vulnerabilities panel and no notice there, so the card is where the reason goes."""
        old = self._evict_one(authenticated_api_client, sample_product, django_capture_on_commit_callbacks)
        by_hand = _release(sample_product, "0.9", 2019)
        assert set_release_state(by_hand, "archive").ok
        client = Client()
        setup_authenticated_client_session(client, sample_product.team, sample_user)

        def page(release: Release) -> str:
            response = client.get(reverse("core:release_details", args=[sample_product.pk, release.pk]))
            assert response.status_code == 200
            return response.content.decode()

        reason = "to stay within the plan's limit on active releases"
        assert reason in page(old)
        assert reason not in page(by_hand)

        # A public release opens for anyone signed in, but the plan is the workspace's own business.
        Product.objects.filter(pk=sample_product.pk).update(is_public=True)
        elsewhere = Workspace.objects.create(name="Elsewhere")
        Member.objects.create(team=elsewhere, user=guest_user, role="owner")
        setup_authenticated_client_session(client, elsewhere, guest_user)
        seen_from_outside = page(old)
        assert "Archived" in seen_from_outside
        assert reason not in seen_from_outside

    def test_the_audit_line_names_the_system_the_limit_and_the_count(
        self,
        authenticated_api_client: tuple[Client, AccessToken],
        sample_product: Product,
        django_capture_on_commit_callbacks: Any,
        caplog: Any,
    ) -> None:
        # The audit tree does not propagate to the root logger caplog listens on.
        audit_logger = logging.getLogger("sbomify.audit.release")
        audit_logger.addHandler(caplog.handler)
        try:
            with caplog.at_level("INFO", logger="sbomify.audit.release"):
                old = self._evict_one(authenticated_api_client, sample_product, django_capture_on_commit_callbacks)
        finally:
            audit_logger.removeHandler(caplog.handler)

        lines = [record for record in caplog.records if getattr(record, "release_id", None) == old.pk]
        assert [(r.action, r.actor_id, r.actor_kind, r.reason, r.limit, r.active) for r in lines] == [
            ("archive", None, "system", "plan_limit", 2, 3)
        ]

    def test_the_workspace_hears_about_the_archived_release(
        self,
        authenticated_api_client: tuple[Client, AccessToken],
        sample_product: Product,
        django_capture_on_commit_callbacks: Any,
        mocker: Any,
    ) -> None:
        sent = mocker.patch("sbomify.apps.core.services.release_lifecycle.broadcast_to_workspace")

        old = self._evict_one(authenticated_api_client, sample_product, django_capture_on_commit_callbacks)

        updated = [
            call.kwargs["data"]["release_id"]
            for call in sent.call_args_list
            if call.kwargs["message_type"] == "release_updated"
        ]
        assert old.pk in updated

    def test_reactivating_by_hand_clears_the_reason(
        self,
        authenticated_api_client: tuple[Client, AccessToken],
        sample_product: Product,
        django_capture_on_commit_callbacks: Any,
    ) -> None:
        old = self._evict_one(authenticated_api_client, sample_product, django_capture_on_commit_callbacks)
        _limit(sample_product, None)

        assert set_release_state(old, "reactivate").ok
        old.refresh_from_db()
        assert (old.archived_at, old.archived_reason) == (None, "")


@pytest.mark.django_db(transaction=True)
def test_two_concurrent_creates_archive_two_different_releases(mocker: Any) -> None:
    """Two creates on two products of one workspace, both inserted before either decides.

    Each archives its own excess. Without a lock on the victims both pick the
    same oldest release, archive it twice between them, and leave the workspace
    one over.
    """
    from sbomify.apps.access_tokens.utils import create_personal_access_token
    from sbomify.apps.core.models import User
    from sbomify.apps.teams.models import Workspace

    plan = BillingPlan.objects.create(key="race_plan", name="Race", max_active_releases=None)
    team = Workspace.objects.create(name="Race", billing_plan=plan.key)
    user = User.objects.create_user(username="racer", email="racer@example.com")
    Member.objects.create(team=team, user=user, role="owner", is_default_team=True)
    token = AccessToken.objects.create(user=user, encoded_token=create_personal_access_token(user), description="t")
    first, second = (Product.objects.create(team=team, name=name) for name in ("First", "Second"))
    old_one, old_two = _release(first, "1.0", 2019), _release(second, "1.0", 2020)
    _new_line(old_one, _release(first, "2.0", 2021))
    _new_line(old_two, _release(second, "2.0", 2021))
    BillingPlan.objects.filter(pk=plan.pk).update(max_active_releases=4)

    both_inserted = Barrier(2, timeout=10)
    real_evict = release_limit._evict

    def evict_together(*args: Any, **kwargs: Any) -> Any:
        both_inserted.wait()
        return real_evict(*args, **kwargs)

    mocker.patch.object(release_limit, "_evict", side_effect=evict_together)

    def create(product: Product) -> int:
        close_old_connections()
        try:
            return _create((Client(), token), product, "3.0").status_code
        finally:
            close_old_connections()

    with ThreadPoolExecutor(max_workers=2) as pool:
        statuses = list(pool.map(create, [first, second]))

    assert statuses == [201, 201]
    assert _archived(team.pk) == {"1.0"}
    assert Release.objects.filter(archived_reason=Release.ArchivedReason.PLAN_LIMIT).count() == 2
    assert release_limit.active_release_count(team.pk) == 4
