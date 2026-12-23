"""Writing an advisory up after the fact: a post-mortem.

The incident is over by the time anyone writes it down. The fix may have
shipped in no version at all (a WAF rule, a server-side change), and the
advisory has to say so and still publish.
"""

from __future__ import annotations

from datetime import timedelta

import pytest
from django.urls import reverse
from django.utils import timezone

from sbomify.apps.core.tests.shared_fixtures import get_api_headers, setup_authenticated_client_session
from sbomify.apps.security_advisories.forms import AdvisoryCreateForm
from sbomify.apps.security_advisories.models import AdvisoryEvent, AdvisoryProductStatus, SecurityAdvisory
from sbomify.apps.security_advisories.services.advisories import (
    create_advisory,
    get_advisory,
    post_update,
    publish_advisory,
    update_product_status,
)

pytestmark = pytest.mark.django_db


@pytest.fixture
def user(sample_team_with_owner_member):
    return sample_team_with_owner_member.user


def _only_row(advisory_id: str) -> AdvisoryProductStatus:
    return AdvisoryProductStatus.objects.get(vulnerability__advisory_id=advisory_id)


class TestFixWithNoVersion:
    def test_a_fixed_row_with_no_version_or_explanation_blocks_publishing(self, team, user, product):
        created = create_advisory(
            team, user, title="Attempted attack", products=[product], remediation_status="resolved"
        )

        result = publish_advisory(team, user, created.value, visibility=SecurityAdvisory.Visibility.PUBLIC)

        assert not result.ok
        assert "Acme Gateway is fixed but names no fixed version" in (result.error or "")

    @pytest.mark.parametrize("resubmit", [False, True])
    def test_moving_to_fixed_requires_new_advice_without_a_version(self, team, user, product, resubmit):
        advisory_id = create_advisory(team, user, title="Incident", products=[product]).value
        row = _only_row(advisory_id)
        advice = {"action_statement": "No fix available. Disable uploads."}
        assert update_product_status(team, user, advisory_id, row.id, changes=advice).ok
        changes = {"status": "resolved", **(advice if resubmit else {})}
        result = update_product_status(team, user, advisory_id, row.id, changes=changes)
        assert not result.ok
        assert "new explanation" in result.error
        row.refresh_from_db()
        assert row.status != "resolved"

    def test_a_fixed_row_that_says_how_it_was_fixed_publishes(self, team, user, product):
        created = create_advisory(team, user, title="Attempted attack", products=[product])
        row = _only_row(created.value)
        assert update_product_status(
            team,
            user,
            created.value,
            row.id,
            changes={"status": "resolved", "action_statement": "Blocked at the WAF. No action needed."},
        ).ok

        result = publish_advisory(team, user, created.value, visibility=SecurityAdvisory.Visibility.PUBLIC)

        assert result.ok, result.error


class TestOpenResolved:
    def test_a_post_mortem_opens_resolved_and_publishes_once_it_says_how(self, team, user, product):
        created = create_advisory(
            team, user, title="Attempted attack", remediation_status="resolved", products=[product]
        )
        assert created.ok, created.error
        row = _only_row(created.value)
        assert row.status == AdvisoryProductStatus.Status.RESOLVED
        assert update_product_status(
            team, user, created.value, row.id, changes={"action_statement": "Blocked at the WAF."}
        ).ok

        result = publish_advisory(team, user, created.value, visibility=SecurityAdvisory.Visibility.PUBLIC)

        assert result.ok, result.error
        advisory = SecurityAdvisory.objects.get(pk=created.value)
        assert advisory.remediation_status == SecurityAdvisory.RemediationStatus.RESOLVED


class TestBackdating:
    def test_an_advisory_can_be_dated_when_it_happened(self, team, user):
        day = timezone.localdate() - timedelta(days=10)

        created = create_advisory(team, user, title="Attempted attack", occurred_on=day)

        assert created.ok, created.error
        advisory = SecurityAdvisory.objects.get(pk=created.value)
        opening = advisory.events.get()
        assert timezone.localtime(opening.occurred_at).date() == day
        # Recording time is never rewritten: it is the evidence of when it was written.
        assert timezone.localtime(opening.created_at).date() == timezone.localdate()
        assert timezone.localtime(advisory.vulnerabilities.get().discovery_date).date() == day

    def test_today_is_not_backdating(self, team, user):
        created = create_advisory(team, user, title="Today", occurred_on=timezone.localdate())

        assert SecurityAdvisory.objects.get(pk=created.value).events.get().occurred_at is None

    def test_a_future_date_is_refused(self, team, user):
        result = create_advisory(team, user, title="Tomorrow", occurred_on=timezone.localdate() + timedelta(days=1))

        assert result.status_code == 400
        assert not SecurityAdvisory.objects.filter(title="Tomorrow").exists()

    def test_the_timeline_reads_in_the_order_things_happened(self, team, user):
        created = create_advisory(
            team, user, title="Attempted attack", occurred_on=timezone.localdate() - timedelta(days=5)
        )
        assert post_update(
            team,
            user,
            created.value,
            kind="update",
            note="Blocked at the WAF.",
            occurred_on=timezone.localdate() - timedelta(days=4),
        ).ok
        assert post_update(team, user, created.value, kind="update", note="Post-mortem published.").ok
        # Recorded last, happened second.
        assert post_update(
            team,
            user,
            created.value,
            kind="investigating",
            note="Logs reviewed.",
            occurred_on=timezone.localdate() - timedelta(days=3),
        ).ok

        timeline = get_advisory(team, created.value).value["timeline"]

        assert [entry["note"] for entry in timeline] == [
            "Post-mortem published.",
            "Logs reviewed.",
            "Blocked at the WAF.",
            "",
        ]
        assert timeline[1]["recorded_display"]
        assert not timeline[0]["recorded_display"]

    def test_an_update_cannot_be_dated_in_the_future(self, team, user):
        created = create_advisory(team, user, title="Attempted attack")

        result = post_update(
            team, user, created.value, kind="update", note="Soon.", occurred_on=timezone.localdate() + timedelta(days=1)
        )

        assert result.status_code == 400

    def test_the_form_refuses_a_future_date(self, team):
        form = AdvisoryCreateForm(
            team, {"title": "Tomorrow", "occurred_on": (timezone.localdate() + timedelta(days=1)).isoformat()}
        )

        assert not form.is_valid()
        assert "occurred_on" in form.errors

    def test_the_new_advisory_page_backdates(self, client, sample_team_with_owner_member):
        team, user = sample_team_with_owner_member.team, sample_team_with_owner_member.user
        setup_authenticated_client_session(client, team, user)
        day = timezone.localdate() - timedelta(days=7)

        response = client.post(
            reverse("core:security_advisory_new"),
            {"title": "Attempted attack", "remediation_status": "resolved", "occurred_on": day.isoformat()},
        )

        assert response.status_code == 302
        advisory = SecurityAdvisory.objects.get(title="Attempted attack")
        assert advisory.remediation_status == "resolved"
        assert timezone.localtime(advisory.events.get().occurred_at).date() == day

    def test_the_composer_backdates_an_update(self, client, sample_team_with_owner_member):
        team, user = sample_team_with_owner_member.team, sample_team_with_owner_member.user
        setup_authenticated_client_session(client, team, user)
        created = create_advisory(team, user, title="Attempted attack")
        day = timezone.localdate() - timedelta(days=2)

        client.post(
            reverse("core:security_advisory_detail", args=[created.value]),
            {"kind": "update", "note": "Blocked at the WAF.", "occurred_on": day.isoformat()},
        )

        update = AdvisoryEvent.objects.get(advisory_id=created.value, event_type="update")
        assert timezone.localtime(update.occurred_at).date() == day

    def test_the_api_backdates_and_reports_when(self, authenticated_api_client, sample_team_with_owner_member):
        client, token = authenticated_api_client
        day = timezone.localdate() - timedelta(days=3)

        response = client.post(
            "/api/v2/advisories/",
            data={"title": "Attempted attack", "occurred_on": day.isoformat()},
            content_type="application/json",
            **get_api_headers(token),
        )

        assert response.status_code == 201, response.content
        assert response.json()["timeline"][0]["occurred_at"].startswith(day.isoformat())


class TestTimelineEditor:
    def test_the_page_offers_a_full_editor_with_a_preview_and_a_date(self, client, sample_team_with_owner_member):
        team, user = sample_team_with_owner_member.team, sample_team_with_owner_member.user
        setup_authenticated_client_session(client, team, user)
        created = create_advisory(team, user, title="Attempted attack")
        assert post_update(team, user, created.value, kind="update", note="Blocked at the WAF.").ok

        html = client.get(reverse("core:security_advisory_detail", args=[created.value])).content.decode()

        assert 'id="timelineEditorModal"' in html
        assert 'id="timelineEditorNote"' in html
        assert 'id="timelineEditorDate"' in html
        assert f'hx-post="{reverse("core:markdown_preview")}"' in html
        # The quick composer and the dialog offer the same kinds, in one order.
        assert html.count('<option value="fix_in_progress">Fix in progress</option>') == 2
        assert '<option value="identified">' not in html
        # Editing an existing update gets the same editor.
        assert 'id="editUpdate1-preview"' in html

    def test_a_backdated_entry_says_when_it_was_recorded(self, client, sample_team_with_owner_member):
        team, user = sample_team_with_owner_member.team, sample_team_with_owner_member.user
        setup_authenticated_client_session(client, team, user)
        created = create_advisory(
            team, user, title="Attempted attack", occurred_on=timezone.localdate() - timedelta(days=3)
        )

        html = client.get(reverse("core:security_advisory_detail", args=[created.value])).content.decode()

        assert 'title="Recorded ' in html


def test_historical_status_cannot_reopen_a_resolved_advisory(team, user, product):
    advisory_id = create_advisory(team, user, title="Incident", products=[product], remediation_status="resolved").value
    day = timezone.localdate() - timedelta(days=2)
    result = post_update(team, user, advisory_id, kind="investigating", occurred_on=day)
    assert not result.ok
    assert "later status change" in result.error
    assert SecurityAdvisory.objects.get(id=advisory_id).remediation_status == "resolved"
    assert post_update(team, user, advisory_id, kind="update", note="Initial investigation", occurred_on=day).ok
    assert [e["kind"] for e in get_advisory(team, advisory_id).value["timeline"]] == ["status_change", "update"]


def test_timeline_write_and_edit_share_preview_limit(team, user):
    from sbomify.apps.core.markdown_limits import MAX_NOTE_LENGTH, NOTE_TOO_LONG
    from sbomify.apps.security_advisories.services.advisories import edit_message

    advisory_id = create_advisory(team, user, title="Incident").value
    note = "a" * MAX_NOTE_LENGTH
    assert post_update(team, user, advisory_id, kind="update", note=note).ok
    event = AdvisoryEvent.objects.get(advisory_id=advisory_id, event_type="update")
    assert post_update(team, user, advisory_id, kind="update", note=note + "!").error == NOTE_TOO_LONG
    assert edit_message(team, user, advisory_id, event.id, note=note + "!").error == NOTE_TOO_LONG


def test_backdated_midnight_cannot_precede_a_live_status_on_the_same_day(team, user):
    from freezegun import freeze_time

    recorded = timezone.now().replace(hour=15, minute=0) - timedelta(days=2)
    day = recorded.date()
    with freeze_time(recorded):
        advisory_id = create_advisory(team, user, title="Incident", remediation_status="investigating").value

    result = post_update(team, user, advisory_id, kind="resolved", occurred_on=day)
    assert not result.ok
    assert "midnight UTC" in result.error
    assert SecurityAdvisory.objects.get(id=advisory_id).remediation_status == "investigating"
    assert post_update(team, user, advisory_id, kind="update", note="First report", occurred_on=day).ok
    events = get_advisory(team, advisory_id).value["timeline"]
    assert [event["kind"] for event in events] == ["status_change", "update"]
