"""The team's pages: the triage queue and one report, who sees them, and what they can do there."""

from __future__ import annotations

import json
import re

import pytest
from django.test import Client
from django.urls import reverse

from sbomify.apps.core.spotlight import search_destinations
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.security_reports import services
from sbomify.apps.security_reports.models import InternalNote, ResearcherReply, SecurityReport, Status
from sbomify.apps.security_reports.queue import filters_for
from sbomify.apps.teams.models import Member

from .conftest import submit

pytestmark = pytest.mark.django_db

S = Status
PAYLOAD = "<script>alert(1)</script><img src=http://example.com/x>"
ESCAPED = "&lt;script&gt;alert(1)&lt;/script&gt;&lt;img src=http://example.com/x&gt;"
INTERNAL_ONLY = "INTERNAL-ONLY reproduced on staging"
TO_RESEARCHER = "TO-RESEARCHER which build did you test?"


def queue_url(team, query: str = "") -> str:
    return reverse("security_reports_triage:queue", args=[team.key]) + (f"?{query}" if query else "")


def report_url(team, report: SecurityReport) -> str:
    return reverse("security_reports_triage:report", args=[team.key, report.pk])


def act_url(team, report: SecurityReport) -> str:
    return reverse("security_reports_triage:act", args=[team.key, report.pk])


def between(html: str, start: str, end: str) -> str:
    return html.split(f'id="{start}"', 1)[1].split(f'id="{end}"', 1)[0]


@pytest.fixture
def signed_in(django_user_model, workspace):
    """A signed-in client for a new user with ``role`` in the workspace."""

    def make(role: str = "owner") -> tuple[Client, object]:
        user = django_user_model.objects.create_user(username=f"{role}-pages", email=f"{role}-pages@example.com")
        Member.objects.create(team=workspace, user=user, role=role)
        client = Client()
        setup_authenticated_client_session(client, workspace, user)
        return client, user

    return make


@pytest.fixture
def owner(workspace, sample_user):
    client = Client()
    setup_authenticated_client_session(client, workspace, sample_user)
    return client


def confirm_form(html: str) -> dict[str, str]:
    """What the page's Confirm closure form sends, token aside."""
    [form] = [form for form in re.findall(r"<form.*?</form>", html, re.S) if 'name="action" value="confirm"' in form]
    fields = dict(re.findall(r'name="([^"]+)"\s+value="([^"]*)"', form))
    fields.pop("csrfmiddlewaretoken", None)
    return fields


def post(client: Client, url: str, htmx: bool = True, **data: str):
    headers = {"HX-Request": "true"} if htmx else {}
    return client.post(url, data, headers=headers)


class TestWhoSeesThePages:
    @pytest.mark.parametrize("role", ["owner", "admin", "member", "operator"])
    def test_every_internal_role_reads_both_pages(self, role, workspace, signed_in):
        report = submit(workspace, title="Session fixation on sign in")
        client, _ = signed_in(role)

        queue = client.get(queue_url(workspace))
        page = client.get(report_url(workspace, report))

        assert queue.status_code == 200
        assert "Session fixation on sign in" in queue.content.decode()
        assert page.status_code == 200
        assert "Session fixation on sign in" in page.content.decode()

    def test_an_operator_sees_no_action_forms(self, workspace, signed_in):
        report = submit(workspace)
        client, _ = signed_in("operator")

        html = client.get(report_url(workspace, report)).content.decode()

        assert act_url(workspace, report) not in html
        assert 'name="action"' not in html

    def test_a_member_sees_the_action_forms(self, workspace, signed_in):
        report = submit(workspace)
        client, _ = signed_in("member")

        html = client.get(report_url(workspace, report)).content.decode()

        for action in ("move", "severity", "assign", "note", "reply"):
            assert f'name="action" value="{action}"' in html

    def test_a_guest_is_sent_to_the_public_page(self, workspace, signed_in):
        report = submit(workspace)
        client, _ = signed_in("guest")

        for url in (queue_url(workspace), report_url(workspace, report)):
            response = client.get(url)
            assert response.status_code == 302
            assert response.url == reverse("core:workspace_public", kwargs={"workspace_key": workspace.key})

    def test_someone_outside_the_workspace_gets_a_404(self, workspace, django_user_model):
        report = submit(workspace)
        outsider = django_user_model.objects.create_user(username="outsider", email="outsider@example.com")
        client = Client()
        client.force_login(outsider)

        assert client.get(queue_url(workspace)).status_code == 404
        assert client.get(report_url(workspace, report)).status_code == 404
        assert post(client, act_url(workspace, report), action="note", body="x").status_code == 404

    def test_an_unknown_workspace_is_a_404(self, owner):
        assert owner.get(reverse("security_reports_triage:queue", args=["nosuchkey"])).status_code == 404

    def test_another_workspaces_report_is_a_404_here_even_for_a_member_of_both(
        self, workspace, team_with_enterprise_plan, owner
    ):
        elsewhere = submit(team_with_enterprise_plan)

        assert owner.get(report_url(workspace, elsewhere)).status_code == 404
        assert post(owner, act_url(workspace, elsewhere), action="move", to=S.SPAM).status_code == 404
        elsewhere.refresh_from_db()
        assert elsewhere.status == S.NEW

    def test_the_queue_never_lists_another_workspaces_reports(self, workspace, team_with_enterprise_plan, owner):
        submit(team_with_enterprise_plan, title="Elsewhere only")

        assert "Elsewhere only" not in owner.get(queue_url(workspace)).content.decode()


class TestTheQueue:
    def test_the_open_tab_counts_what_is_waiting_and_follows_the_broadcast(self, workspace, owner):
        submit(workspace)
        submit(workspace)

        html = owner.get(queue_url(workspace)).content.decode()

        assert "x-data=\"{ badge: '2' }\"" in html
        assert "@ws:security_report_updated.window=\"badge = $event.detail.waiting || ''\"" in html

    def test_the_panel_refreshes_on_the_broadcast(self, workspace, owner):
        html = owner.get(queue_url(workspace)).content.decode()

        assert 'id="report-queue"' in html
        assert "liveRegion({ refresh: [], refreshAny: ['security_report_updated']" in html

    def test_filters_come_from_the_url(self, workspace, owner):
        submit(workspace, title="SQL injection in search")
        submit(workspace, title="Open redirect after sign in")

        html = owner.get(queue_url(workspace, "q=injection")).content.decode()

        assert "SQL injection in search" in html
        assert "Open redirect after sign in" not in html

    def test_the_closed_tab_lists_closed_reports(self, workspace, owner, person):
        spam = submit(workspace, title="Buy cheap watches")
        services.change_status(person, spam.pk, S.SPAM)
        submit(workspace, title="Still open")

        html = owner.get(queue_url(workspace, "view=closed")).content.decode()

        assert "Buy cheap watches" in html
        assert "Still open" not in html

    def test_a_row_shows_the_suggested_severity_and_its_confidence(self, workspace, owner, agent):
        report = submit(workspace)
        services.suggest_severity(agent, report.pk, "high", confidence=80)

        html = owner.get(queue_url(workspace)).content.decode()

        assert "High" in html
        assert "80%" in html

    def test_garbage_in_the_url_still_opens_the_queue(self, workspace, owner):
        submit(workspace)

        assert owner.get(queue_url(workspace, "assignee=x&page=zz&status=nope&severity=%00")).status_code == 200
        assert owner.get(queue_url(workspace, "q=%00")).status_code == 200

    def test_a_null_character_in_a_path_is_a_404(self, workspace, owner):
        base = queue_url(workspace)

        assert owner.get(f"{base}%00/").status_code == 404
        assert owner.post(f"{base}%00/act/", {"action": "note", "body": "x"}).status_code == 404
        assert owner.post(f"{base}filters/%00/delete/").status_code == 404


class TestTheReportPage:
    def test_possible_duplicates_are_listed(self, workspace, owner):
        report = submit(workspace, title="SQL injection in the login form")
        twin = submit(workspace, title="Login form SQL injection")

        html = owner.get(report_url(workspace, report)).content.decode()

        assert report_url(workspace, twin) in between(html, "possible-duplicates", "report-history")

    def test_a_proposed_closure_offers_confirm_and_reject(self, workspace, owner, agent):
        report = submit(workspace)
        services.propose_closure(agent, report.pk, S.INFORMATIVE)

        html = owner.get(report_url(workspace, report)).content.decode()

        assert 'name="action" value="confirm"' in html
        assert 'name="action" value="reject_proposal"' in html

    def test_a_closure_the_agent_made_offers_reopen(self, workspace, owner, agent):
        report = submit(workspace)
        services.change_status(agent, report.pk, S.SPAM)

        html = owner.get(report_url(workspace, report)).content.decode()

        assert "Reopen" in html
        assert f'value="{S.PENDING_REVIEW}"' in html

    def test_the_timeline_says_who_did_what(self, workspace, owner, person):
        report = submit(workspace)
        services.change_status(person, report.pk, S.TRIAGED)

        html = owner.get(report_url(workspace, report)).content.decode().split('id="report-history"', 1)[1]

        assert "Submitted" in html
        assert "Triaged" in html

    def test_the_two_threads_stay_apart(self, workspace, owner, person):
        report = submit(workspace)
        services.add_note(person, report.pk, INTERNAL_ONLY)
        services.add_reply(person, report.pk, TO_RESEARCHER)

        html = owner.get(report_url(workspace, report)).content.decode()
        researcher_thread = between(html, "researcher-thread", "internal-notes")
        notes = between(html, "internal-notes", "possible-duplicates")

        assert TO_RESEARCHER in researcher_thread
        assert INTERNAL_ONLY not in researcher_thread
        assert INTERNAL_ONLY in notes
        assert TO_RESEARCHER not in notes

    def test_the_panel_refreshes_on_the_broadcast(self, workspace, owner):
        html = owner.get(report_url(workspace, submit(workspace))).content.decode()

        assert 'id="report-panel"' in html
        assert "liveRegion({ refresh: [], refreshAny: ['security_report_updated', 'advisory_updated']" in html

    def test_an_assignee_who_can_no_longer_triage_still_shows(self, workspace, owner, person, signed_in):
        _, user = signed_in("member")
        report = submit(workspace)
        services.assign(person, report.pk, user.pk)
        Member.objects.filter(team=workspace, user=user).update(role="operator")

        html = owner.get(report_url(workspace, report)).content.decode()

        option = html.split(f'<option value="{user.pk}"', 1)[1].split("</option>", 1)[0]
        assert "selected" in option
        assert "can no longer triage" in option


class TestPlainText:
    def test_markup_in_a_report_renders_as_text_everywhere(self, workspace, owner, person):
        report = submit(workspace, title=PAYLOAD, details=PAYLOAD)
        services.add_note(person, report.pk, PAYLOAD)
        services.add_reply(person, report.pk, PAYLOAD)

        for url in (queue_url(workspace), report_url(workspace, report)):
            html = owner.get(url).content.decode()
            assert ESCAPED in html
            assert "<script>alert(1)" not in html
            assert "<img src=http://example.com" not in html
            assert '<img src="http://example.com' not in html
            assert "&amp;lt;" not in html


class TestActions:
    @pytest.fixture
    def report(self, workspace):
        return submit(workspace)

    def test_move(self, workspace, owner, report):
        response = post(owner, act_url(workspace, report), action="move", to=S.TRIAGED)

        assert response.status_code == 200
        report.refresh_from_db()
        assert report.status == S.TRIAGED
        assert 'id="report-panel"' in response.content.decode()
        assert json.loads(response["HX-Trigger"])["messages"][0]["type"] == "success"

    def test_move_as_a_duplicate_of_a_possible_duplicate(self, workspace, owner, report):
        original = submit(workspace)

        post(owner, act_url(workspace, report), action="move", to=S.DUPLICATE, duplicate_of=original.pk)

        report.refresh_from_db()
        assert (report.status, report.duplicate_of_id) == (S.DUPLICATE, original.pk)

    def test_confirm(self, workspace, owner, report, agent):
        services.propose_closure(agent, report.pk, S.INFORMATIVE)
        shown = confirm_form(owner.get(report_url(workspace, report)).content.decode())

        post(owner, act_url(workspace, report), **shown)

        report.refresh_from_db()
        assert report.status == S.INFORMATIVE

    def test_confirm_a_proposed_duplicate(self, workspace, owner, report, agent):
        original = submit(workspace)
        services.propose_closure(agent, report.pk, S.DUPLICATE, duplicate_of=original.pk)
        shown = confirm_form(owner.get(report_url(workspace, report)).content.decode())

        post(owner, act_url(workspace, report), **shown)

        report.refresh_from_db()
        assert (report.status, report.duplicate_of_id) == (S.DUPLICATE, original.pk)

    def test_confirm_closes_nothing_when_the_proposal_changed_since_the_page_showed_it(
        self, workspace, owner, report, agent
    ):
        first, second = submit(workspace), submit(workspace)
        services.propose_closure(agent, report.pk, S.DUPLICATE, duplicate_of=first.pk)
        shown = confirm_form(owner.get(report_url(workspace, report)).content.decode())
        services.propose_closure(agent, report.pk, S.DUPLICATE, duplicate_of=second.pk)

        response = post(owner, act_url(workspace, report), **shown)

        report.refresh_from_db()
        assert (report.status, report.duplicate_of_id) == (S.NEW, second.pk)
        message = json.loads(response["HX-Trigger"])["messages"][0]
        assert (message["type"], message["message"]) == (
            "error",
            "The proposed closure changed. Read the report again.",
        )

    def test_confirm_without_the_proposal_closes_nothing(self, workspace, owner, report, agent):
        services.propose_closure(agent, report.pk, S.INFORMATIVE)

        post(owner, act_url(workspace, report), action="confirm")

        report.refresh_from_db()
        assert (report.status, report.proposed_status) == (S.NEW, S.INFORMATIVE)

    def test_reject_proposal(self, workspace, owner, report, agent):
        services.propose_closure(agent, report.pk, S.INFORMATIVE)

        post(owner, act_url(workspace, report), action="reject_proposal")

        report.refresh_from_db()
        assert (report.status, report.proposed_status) == (S.NEW, "")

    def test_severity(self, workspace, owner, report):
        post(owner, act_url(workspace, report), action="severity", severity="critical")

        report.refresh_from_db()
        assert report.severity == "critical"

    def test_assign_and_unassign(self, workspace, owner, report, sample_user):
        post(owner, act_url(workspace, report), action="assign", assignee=str(sample_user.pk))
        report.refresh_from_db()
        assert report.assignee == sample_user

        post(owner, act_url(workspace, report), action="assign", assignee="")
        report.refresh_from_db()
        assert report.assignee is None

    def test_an_assignee_that_is_not_an_id_is_refused(self, workspace, owner, report):
        response = post(owner, act_url(workspace, report), action="assign", assignee="9" * 5000)

        assert response["HX-Reswap"] == "none"

    def test_note(self, workspace, owner, report):
        response = post(owner, act_url(workspace, report), action="note", body=INTERNAL_ONLY)

        assert InternalNote.objects.get(report=report).body == INTERNAL_ONLY
        # The note form empties itself on this event, and only on a note that was saved.
        assert "report-note-added" in json.loads(response["HX-Trigger"])
        assert 'report-note-added.window="$el.reset()"' in response.content.decode()

    def test_reply(self, workspace, owner, report):
        response = post(owner, act_url(workspace, report), action="reply", body=TO_RESEARCHER)

        assert ResearcherReply.objects.get(report=report).body == TO_RESEARCHER
        assert "report-reply-sent" in json.loads(response["HX-Trigger"])
        assert 'report-reply-sent.window="$el.reset()"' in response.content.decode()

    @pytest.mark.parametrize(
        ("action", "data", "focused"),
        [
            ("note", {"body": "n"}, 'id="report-note"'),
            ("reply", {"body": "r"}, 'id="report-reply"'),
            ("severity", {"severity": "low"}, 'id="report-decision"'),
            ("move", {"to": "triaged"}, 'id="report-decision"'),
            ("ask", {"body": "q"}, 'id="report-reply"'),
        ],
    )
    def test_focus_stays_where_the_action_was_taken(self, workspace, owner, report, action, data, focused):
        """The app focuses the first field after a swap unless told otherwise, which was the reply box."""
        html = post(owner, act_url(workspace, report), action=action, **data).content.decode()

        [marked] = [tag for tag in html.split("<")[1:] if "data-focus-after-swap" in tag.split(">")[0]]
        assert focused in marked

    def test_a_page_load_marks_nothing_to_focus(self, workspace, owner, report):
        assert "data-focus-after-swap" not in owner.get(report_url(workspace, report)).content.decode()

    def test_a_refused_message_keeps_its_text(self, workspace, signed_in, report):
        client, _ = signed_in("operator")

        response = post(client, act_url(workspace, report), action="note", body="typed")

        assert "report-note-added" not in json.loads(response["HX-Trigger"])

    def test_an_unknown_action_changes_nothing(self, workspace, owner, report):
        response = post(owner, act_url(workspace, report), action="delete")

        assert response["HX-Reswap"] == "none"
        assert SecurityReport.objects.filter(pk=report.pk, status=S.NEW).exists()

    def test_a_refusal_comes_back_as_an_error_and_changes_nothing(self, workspace, signed_in, report):
        client, _ = signed_in("operator")

        response = post(client, act_url(workspace, report), action="move", to=S.TRIAGED)

        assert response["HX-Reswap"] == "none"
        assert json.loads(response["HX-Trigger"])["messages"][0]["type"] == "error"
        report.refresh_from_db()
        assert report.status == S.NEW

    def test_without_htmx_the_page_reloads(self, workspace, owner, report):
        response = post(owner, act_url(workspace, report), htmx=False, action="note", body="x")

        assert response.status_code == 303
        assert response.url == report_url(workspace, report)

    def test_a_get_is_not_an_action(self, workspace, owner, report):
        assert owner.get(act_url(workspace, report)).status_code == 405


class TestAskTheResearcher:
    @pytest.fixture
    def report(self, workspace):
        return submit(workspace)

    def test_asking_sends_the_question_and_waits_on_the_researcher(self, workspace, owner, report):
        response = post(owner, act_url(workspace, report), action="ask", body=TO_RESEARCHER)

        report.refresh_from_db()
        assert report.status == S.NEEDS_MORE_INFO
        assert ResearcherReply.objects.get(report=report).body == TO_RESEARCHER
        assert "report-reply-sent" in json.loads(response["HX-Trigger"])
        assert json.loads(response["HX-Trigger"])["messages"][0]["type"] == "success"

    def test_an_empty_question_changes_nothing(self, workspace, owner, report):
        response = post(owner, act_url(workspace, report), action="ask", body="  ")

        assert response["HX-Reswap"] == "none"
        report.refresh_from_db()
        assert report.status == S.NEW
        assert not ResearcherReply.objects.exists()

    def test_an_operator_cannot_ask(self, workspace, signed_in, report):
        client, _ = signed_in("operator")

        response = post(client, act_url(workspace, report), action="ask", body="q")

        assert response["HX-Reswap"] == "none"
        report.refresh_from_db()
        assert report.status == S.NEW

    def test_it_is_offered_while_the_report_can_wait_on_the_researcher(self, workspace, owner, report, person):
        assert 'value="ask"' in owner.get(report_url(workspace, report)).content.decode()

        assert services.change_status(person, report.pk, S.TRIAGED).ok

        assert 'value="ask"' not in owner.get(report_url(workspace, report)).content.decode()

    def test_ask_goes_once_the_report_waits_on_the_researcher(self, workspace, owner, report):
        """Asking again would only send a reply, which the other button already does."""
        post(owner, act_url(workspace, report), action="ask", body="Which build?")

        html = owner.get(report_url(workspace, report)).content.decode()
        assert 'value="ask"' not in html
        assert "Asking moves the report to Needs more info" not in html
        assert 'value="reply"' in html

    def test_writing_to_the_researcher_still_works_on_its_own(self, workspace, owner, report):
        html = owner.get(report_url(workspace, report)).content.decode()

        reply_form = between(html, "researcher-thread", "internal-notes")
        assert 'name="action"' in reply_form and 'value="reply"' in reply_form


class TestCreateAdvisory:
    @pytest.fixture
    def report(self, workspace, person):
        report = submit(workspace)
        assert services.change_status(person, report.pk, S.TRIAGED).ok
        return report

    def test_one_action_makes_the_draft_and_the_panel_links_it(self, workspace, owner, report):
        assert "Create advisory" in owner.get(report_url(workspace, report)).content.decode()

        response = post(owner, act_url(workspace, report), action="advisory")

        report.refresh_from_db()
        assert report.advisory_id
        html = response.content.decode()
        assert reverse("core:security_advisory_detail", args=[report.advisory_id]) in html
        assert "Create advisory" not in html
        assert json.loads(response["HX-Trigger"])["messages"][0]["type"] == "success"
        [marked] = [tag for tag in html.split("<")[1:] if "data-focus-after-swap" in tag.split(">")[0]]
        assert 'id="report-advisory"' in marked

    def test_a_report_with_an_advisory_links_it_on_load(self, workspace, owner, report, person):
        assert services.create_advisory_from_report(person, report.pk).ok
        report.refresh_from_db()

        html = owner.get(report_url(workspace, report)).content.decode()

        assert reverse("core:security_advisory_detail", args=[report.advisory_id]) in html
        assert "Create advisory" not in html

    def test_not_offered_before_triage(self, workspace, owner):
        fresh = submit(workspace)

        assert "Create advisory" not in owner.get(report_url(workspace, fresh)).content.decode()

    @pytest.mark.parametrize("role", ["member", "operator"])
    def test_not_offered_to_someone_who_cannot_manage_advisories(self, role, workspace, signed_in, report):
        client, _ = signed_in(role)

        assert "Create advisory" not in client.get(report_url(workspace, report)).content.decode()
        response = post(client, act_url(workspace, report), action="advisory")
        assert response["HX-Reswap"] == "none"
        report.refresh_from_db()
        assert report.advisory_id is None

    def test_the_panel_says_who_would_be_credited_as_plain_text(self, workspace, owner, person):
        result = services.submit_report(
            workspace, email="finder@example.com", title="T", details="D", credit_name="<b>Ada</b>"
        )
        assert result.value is not None
        credited = result.value[0]
        assert services.change_status(person, credited.pk, S.TRIAGED).ok

        html = owner.get(report_url(workspace, credited)).content.decode()

        assert "&lt;b&gt;Ada&lt;/b&gt;" in html
        assert "<b>Ada</b>" not in html

    def test_the_credit_stays_in_view_once_the_advisory_exists(self, workspace, owner, person):
        result = services.submit_report(
            workspace, email="finder@example.com", title="T", details="D", credit_name="Ada Lovelace"
        )
        assert result.value is not None
        credited = result.value[0]
        assert services.change_status(person, credited.pk, S.TRIAGED).ok
        assert services.create_advisory_from_report(person, credited.pk).ok

        html = between(
            owner.get(report_url(workspace, credited)).content.decode(), "report-advisory", "possible-duplicates"
        )

        assert "Open the advisory" in html
        assert "Credits the researcher as" in html and "Ada Lovelace" in html

    def test_the_copy_names_the_severity_only_when_one_is_set(self, workspace, owner, report, person):
        assert "title and severity" not in owner.get(report_url(workspace, report)).content.decode()

        assert services.set_severity(person, report.pk, "high").ok

        assert "title and severity" in owner.get(report_url(workspace, report)).content.decode()

    def test_the_panel_follows_a_change_to_its_advisory(self, workspace, owner, report):
        """Deleting the advisory unlinks it without touching the report, so the panel listens for advisories too."""
        html = owner.get(report_url(workspace, report)).content.decode()

        assert "refreshAny: ['security_report_updated', 'advisory_updated']" in html

    def test_the_panel_says_when_nobody_is_credited(self, workspace, owner, report):
        assert "did not ask for credit" in owner.get(report_url(workspace, report)).content.decode()


class TestBulk:
    def bulk(self, client, team, ids, htmx: bool = True, **data):
        headers = {"HX-Request": "true"} if htmx else {}
        url = reverse("security_reports_triage:bulk", args=[team.key])
        return client.post(url, {"report_ids": ids, **data}, headers=headers)

    def test_a_member_sees_the_selection_boxes_and_an_operator_does_not(self, workspace, signed_in):
        submit(workspace)
        member, _ = signed_in("member")
        operator, _ = signed_in("operator")

        member_html = member.get(queue_url(workspace)).content.decode()
        operator_html = operator.get(queue_url(workspace)).content.decode()

        for marker in ("Select every report on this page", 'name="report_ids"'):
            assert marker in member_html
            assert marker not in operator_html

    def test_a_bulk_move_reports_what_it_did_and_what_it_skipped(self, workspace, owner):
        first, second, resolved = submit(workspace), submit(workspace), submit(workspace)
        SecurityReport.objects.filter(pk=resolved.pk).update(status=S.RESOLVED)

        response = self.bulk(owner, workspace, [first.pk, second.pk, resolved.pk], action="move", to=S.SPAM)

        trigger = json.loads(response["HX-Trigger"])
        assert trigger["messages"][0]["message"].startswith("2 reports changed. 1 skipped")
        assert "report-queue-refresh" in trigger
        assert SecurityReport.objects.filter(status=S.SPAM).count() == 2

    def test_bulk_assign(self, workspace, owner, sample_user):
        report = submit(workspace)

        self.bulk(owner, workspace, [report.pk], action="assign", assignee=str(sample_user.pk))

        report.refresh_from_db()
        assert report.assignee == sample_user

    def test_an_operator_changes_nothing(self, workspace, signed_in):
        report = submit(workspace)
        client, _ = signed_in("operator")

        response = self.bulk(client, workspace, [report.pk], action="move", to=S.SPAM)

        assert json.loads(response["HX-Trigger"])["messages"][0]["type"] == "error"
        report.refresh_from_db()
        assert report.status == S.NEW

    def test_another_workspaces_reports_are_skipped(self, workspace, team_with_enterprise_plan, owner):
        elsewhere = submit(team_with_enterprise_plan)

        self.bulk(owner, workspace, [elsewhere.pk], action="move", to=S.SPAM)

        elsewhere.refresh_from_db()
        assert elsewhere.status == S.NEW

    def test_without_htmx_it_returns_to_the_queue_it_came_from(self, workspace, owner):
        report = submit(workspace)

        response = self.bulk(owner, workspace, [report.pk], htmx=False, action="move", to=S.SPAM, query="q=x&evil=1")

        assert response.status_code == 303
        assert response.url == queue_url(workspace, "q=x")

    def test_someone_outside_the_workspace_gets_a_404(self, workspace, django_user_model):
        report = submit(workspace)
        outsider = django_user_model.objects.create_user(username="bulk-out", email="bulk-out@example.com")
        client = Client()
        client.force_login(outsider)

        assert self.bulk(client, workspace, [report.pk], action="move", to=S.SPAM).status_code == 404


class TestSavedFiltersOnThePage:
    def save(self, client, team, **data):
        return client.post(reverse("security_reports_triage:save_filter", args=[team.key]), data)

    def test_saving_returns_to_the_filtered_queue_and_lists_the_filter(self, workspace, owner):
        response = self.save(owner, workspace, name="Triaged SQL", status=S.TRIAGED, q="sql")

        assert response.status_code == 303
        assert response.url == queue_url(workspace, "status=triaged&q=sql")
        html = owner.get(queue_url(workspace)).content.decode()
        assert "Triaged SQL" in html
        assert 'href="?status=triaged&amp;q=sql"' in html

    def test_a_name_is_plain_text(self, workspace, owner):
        self.save(owner, workspace, name="<b>bold</b>")

        html = owner.get(queue_url(workspace)).content.decode()
        assert "&lt;b&gt;bold&lt;/b&gt;" in html
        assert "<b>bold</b>" not in html

    def test_deleting_your_own(self, workspace, owner, sample_user):
        self.save(owner, workspace, name="Gone soon")
        [saved] = filters_for(workspace, sample_user)

        response = owner.post(reverse("security_reports_triage:delete_filter", args=[workspace.key, saved.pk]))

        assert response.status_code == 303
        assert filters_for(workspace, sample_user) == []

    def test_not_someone_elses(self, workspace, owner, signed_in):
        client, user = signed_in("member")
        self.save(client, workspace, name="Theirs")
        [theirs] = filters_for(workspace, user)

        response = owner.post(reverse("security_reports_triage:delete_filter", args=[workspace.key, theirs.pk]))

        assert response.status_code == 404
        assert filters_for(workspace, user) == [theirs]

    def test_an_operator_saves_filters_too(self, workspace, signed_in):
        client, user = signed_in("operator")

        assert self.save(client, workspace, name="Mine").status_code == 303
        assert len(filters_for(workspace, user)) == 1


class TestNavigation:
    def test_the_sidebar_links_the_queue_on_a_plan_with_the_program(self, workspace, owner):
        html = owner.get(reverse("core:security_advisories_dashboard")).content.decode()

        assert f'href="{queue_url(workspace)}"' in html

    def test_not_on_a_plan_without_it(self, team_with_community_plan, sample_user, settings):
        settings.BILLING = True
        client = Client()
        setup_authenticated_client_session(client, team_with_community_plan, sample_user)

        html = client.get(reverse("core:security_advisories_dashboard")).content.decode()

        assert "Security advisories" in html
        assert queue_url(team_with_community_plan) not in html

    @pytest.mark.parametrize("words", ["bug bounty", "researcher reports", "vulnerability reports", "disclosure"])
    def test_the_search_bar_finds_it_for_everyone_who_reads_it(self, words):
        for role in ("owner", "admin", "member", "operator"):
            titles = [hit["title"] for hit in search_destinations(words, role=role, workspace_key="AAAAAAAA")]
            assert "Bug bounty" in titles

    def test_a_guest_does_not_find_it(self):
        assert "Bug bounty" not in [hit["title"] for hit in search_destinations("bug bounty", role="guest")]
