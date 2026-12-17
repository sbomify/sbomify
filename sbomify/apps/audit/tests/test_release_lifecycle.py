"""A release's lifecycle in the audit log: who retired it, who linked it to its successor, and when.

sbomify never infers a supersession. A person, a token or a pipeline asserts
each edge, so every edge names who asserted it, and its event carries them. A
date passing or a product reaching end of life retires releases without
linking any.
"""

from __future__ import annotations

import json
from datetime import UTC, date, datetime

import pytest
from django.db import transaction

from sbomify.apps.audit.models import ActorType
from sbomify.apps.audit.signals import record_update
from sbomify.apps.billing.models import BillingPlan
from sbomify.apps.core.models import Product, Release, ReleaseSupersession
from sbomify.apps.core.services.cle import create_release_cle_event, set_product_dates
from sbomify.apps.core.services.release_lifecycle import set_release_state
from sbomify.apps.core.tests.shared_fixtures import get_api_headers, setup_authenticated_client_session

from .conftest import events

pytestmark = pytest.mark.django_db

PAST = datetime(2025, 1, 1, tzinfo=UTC)


@pytest.fixture
def product(enterprise):
    return Product.objects.create(team=enterprise, name="Router")


def _release(product: Product, version: str) -> Release:
    return Release.objects.create(product=product, name=version, version=version, created_at=PAST, released_at=PAST)


def _post(client, path: str, body: dict, **headers):
    return client.post(path, json.dumps(body), content_type="application/json", **headers)


def _state(release: Release) -> str:
    return Release.objects.select_related("product").get(pk=release.pk).lifecycle_state


@pytest.mark.parametrize(
    ("body", "fields"),
    [
        ({"action": "withdraw", "reason": "compromised"}, {"withdrawn_at", "withdrawn_reason"}),
        ({"action": "archive"}, {"archived_at"}),
    ],
)
def test_retiring_a_release_by_hand_is_recorded(
    owner_client, enterprise, product, body, fields, django_capture_on_commit_callbacks
):
    release = _release(product, "1.0.0")
    with django_capture_on_commit_callbacks(execute=True):
        response = _post(owner_client, f"/api/v1/releases/{release.pk}/lifecycle", body)
    assert response.status_code == 200, response.content

    [event] = events(enterprise, action="release.updated", target_id=release.pk)
    assert set(event.metadata["changes"]) == fields
    assert all(change["from"] in (None, "") and change["to"] for change in event.metadata["changes"].values())

    with django_capture_on_commit_callbacks(execute=True):
        _post(owner_client, f"/api/v1/releases/{release.pk}/lifecycle", {"action": "reactivate"})

    reactivated = events(enterprise, action="release.updated", target_id=release.pk)[-1]
    assert set(reactivated.metadata["changes"]) == fields
    assert all(change["to"] in (None, "") for change in reactivated.metadata["changes"].values())


def test_a_new_edge_is_recorded_with_what_it_asserts(
    owner_client, enterprise, product, sample_user, django_capture_on_commit_callbacks
):
    old = _release(product, "1.0.0")
    with django_capture_on_commit_callbacks(execute=True):
        response = _post(
            owner_client,
            "/api/v1/releases",
            {"product_id": product.pk, "name": "1.0.1", "version": "1.0.1", "supersedes": [{"release_id": old.pk}]},
        )
    assert response.status_code == 201, response.content
    new = Release.objects.get(product=product, name="1.0.1")
    edge = ReleaseSupersession.objects.get(from_release=old)

    [event] = events(enterprise, action="release_supersession.created")
    assert (event.target_type, event.target_id) == ("release_supersession", edge.pk)
    assert event.target_label == "1.0.0 superseded by 1.0.1"
    assert event.actor_user_id == sample_user.pk
    fields = dict(event.metadata["fields"])
    assert fields.pop("effective")
    assert fields == {"from_release_id": old.pk, "to_release_id": new.pk, "successor_label": "1.0.1", "drop_in": True}

    # The line moving on retires the release it replaced, and that is on its record too.
    [retired] = events(enterprise, action="release.updated", target_id=old.pk)
    assert retired.metadata["changes"]["superseded_at"]["from"] is None
    assert retired.metadata["changes"]["superseded_at"]["to"]


def test_removing_an_edge_is_recorded_and_hands_the_release_back(
    owner_client, enterprise, product, django_capture_on_commit_callbacks
):
    old, _new = _release(product, "1.0.0"), _release(product, "1.0.1")
    with django_capture_on_commit_callbacks(execute=True):
        _post(
            owner_client,
            f"/api/v1/releases/{old.pk}/cle/events",
            {
                "event_type": "supersededBy",
                "effective": PAST.isoformat(),
                "superseded_by_version": "1.0.1",
                "drop_in": True,
            },
        )
    edge = ReleaseSupersession.objects.get(from_release=old)

    with django_capture_on_commit_callbacks(execute=True):
        response = _post(
            owner_client,
            f"/api/v1/releases/{old.pk}/cle/events",
            {"event_type": "withdrawn", "effective": PAST.isoformat(), "withdrawn_event_id": edge.cle_event.event_id},
        )
    assert response.status_code == 201, response.content

    [withdrawn] = events(enterprise, action="release_supersession.updated", target_id=edge.pk)
    assert withdrawn.metadata["changes"]["withdrawn_at"]["from"] is None
    assert withdrawn.metadata["changes"]["withdrawn_at"]["to"]
    back = events(enterprise, action="release.updated", target_id=old.pk)[-1]
    assert back.metadata["changes"]["superseded_at"]["to"] is None


def test_an_edge_linked_to_a_release_made_later_is_recorded_and_its_reason_is_not(
    owner_client, enterprise, product, django_capture_on_commit_callbacks
):
    old = _release(product, "1.0.0")
    with django_capture_on_commit_callbacks(execute=True):
        _post(
            owner_client,
            f"/api/v1/releases/{old.pk}/cle/events",
            {
                "event_type": "supersededBy",
                "effective": PAST.isoformat(),
                "superseded_by_version": "2.0.0",
                "reason": "Ends the boot loop on rev B boards",
            },
        )
    [created] = events(enterprise, action="release_supersession.created")
    assert created.metadata["fields"]["successor_label"] == "2.0.0"
    assert "to_release_id" not in created.metadata["fields"]
    assert "boot loop" not in json.dumps(created.metadata)

    with django_capture_on_commit_callbacks(execute=True):
        _post(owner_client, "/api/v1/releases", {"product_id": product.pk, "name": "2.0.0", "version": "2.0.0"})
    new = Release.objects.get(product=product, name="2.0.0")

    [linked] = events(enterprise, action="release_supersession.updated", target_id=created.target_id)
    assert linked.metadata["changes"] == {"to_release_id": {"from": None, "to": new.pk}}


def test_a_release_end_of_life_is_recorded(owner_client, enterprise, product, django_capture_on_commit_callbacks):
    release = _release(product, "1.0.0")
    with django_capture_on_commit_callbacks(execute=True):
        response = _post(
            owner_client,
            f"/api/v1/releases/{release.pk}/cle/events",
            {"event_type": "endOfLife", "effective": "2025-06-30T00:00:00Z", "versions": [{"version": "1.0.0"}]},
        )
    assert response.status_code == 201, response.content

    [event] = events(enterprise, action="release.updated", target_id=release.pk)
    assert event.metadata["changes"]["end_of_life"] == {"from": None, "to": "2025-06-30"}


@pytest.mark.parametrize("via", ["session", "token"])
def test_an_edge_event_names_the_person_or_token_that_asserted_it(
    client, enterprise, product, sample_user, make_token, via, django_capture_on_commit_callbacks
):
    old = _release(product, "1.0.0")
    body = {"product_id": product.pk, "name": "1.0.1", "version": "1.0.1", "supersedes": [{"release_id": old.pk}]}
    if via == "session":
        setup_authenticated_client_session(client, enterprise, sample_user)
        headers = {}
    else:
        headers = get_api_headers(make_token())
    with django_capture_on_commit_callbacks(execute=True):
        response = _post(client, "/api/v1/releases", body, **headers)
    assert response.status_code == 201, response.content

    [event] = events(enterprise, action="release_supersession.created")
    assert event.actor_type in {ActorType.USER, ActorType.AGENT, ActorType.BOT}
    assert event.actor_user_id == sample_user.pk
    assert event.credential_kind == ("session" if via == "session" else "pat")


def test_an_edge_nobody_asserted_is_refused(product):
    old, _new = _release(product, "1.0.0"), _release(product, "1.0.1")

    result = create_release_cle_event(old, "supersededBy", PAST, superseded_by_version="1.0.1", drop_in=True)

    assert not result.ok
    assert result.status_code == 400
    assert not ReleaseSupersession.objects.exists()
    assert not old.cle_events.exists()


def test_a_system_task_still_retires_releases_without_linking_them(product):
    """A date passing, a product's end of life or a quota needs nobody behind it, and never links."""
    old, new = _release(product, "1.0.0"), _release(product, "2.0.0")
    spare = _release(product, "0.9.0")

    with transaction.atomic():
        assert set_product_dates(product, {"end_of_life": date(2025, 6, 30)}).ok
    assert set_release_state(spare, "archive").ok

    assert {_state(old), _state(new)} == {Release.LifecycleState.END_OF_LIFE}
    assert Release.objects.get(pk=spare.pk).archived_at is not None
    assert not ReleaseSupersession.objects.exists()


def test_a_plan_limit_archive_is_recorded_as_sbomify_s_own_action(
    owner_client, enterprise, product, sample_user, mocker, django_capture_on_commit_callbacks
):
    """The person whose create took the workspace over its limit did not archive anything: sbomify did."""
    mocker.patch("sbomify.apps.core.services.release_limit.notify_releases_archived")
    old, _head = _release(product, "1.0.0"), _release(product, "2.0.0")
    assert create_release_cle_event(
        old, "supersededBy", PAST, superseded_by_version="2.0.0", drop_in=False, actor_id=sample_user.pk
    ).ok
    BillingPlan.objects.filter(key=enterprise.billing_plan).update(max_active_releases=2)

    with django_capture_on_commit_callbacks(execute=True):
        response = _post(
            owner_client, "/api/v1/releases", {"product_id": product.pk, "name": "3.0.0", "version": "3.0.0"}
        )
    assert response.status_code == 201, response.content

    [event] = events(enterprise, action="release.updated", target_id=old.pk)
    assert (event.actor_type, event.actor_user_id, event.actor_label, event.actor_role) == (
        ActorType.SYSTEM,
        None,
        "sbomify",
        "",
    )
    assert event.credential_kind == event.credential_id == ""
    assert event.metadata["changes"]["archived_at"]["from"] is None
    assert event.metadata["changes"]["archived_at"]["to"]
    assert (event.metadata["reason"], event.metadata["limit"], event.metadata["active"]) == ("plan_limit", 2, 3)


def test_a_system_detail_cannot_overwrite_the_recorded_changes(
    enterprise, product, django_capture_on_commit_callbacks
):
    release = _release(product, "1.0.0")
    release.archived_at = datetime.now(UTC)
    Release.objects.filter(pk=release.pk).update(archived_at=release.archived_at)

    with django_capture_on_commit_callbacks(execute=True):
        record_update(release, {"archived_at": None}, system={"changes": "not a diff", "reason": "plan_limit"})

    [event] = events(enterprise, action="release.updated", target_id=release.pk)
    assert event.metadata["changes"]["archived_at"]["from"] is None
    assert event.metadata["reason"] == "plan_limit"
