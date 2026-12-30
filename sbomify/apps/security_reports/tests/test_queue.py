"""The triage queue: which reports it lists, in what order, and the count of those waiting for someone."""

from __future__ import annotations

from datetime import timedelta

import pytest
from django.core import mail
from django.http import QueryDict
from django.utils import timezone

from sbomify.apps.security_reports import services
from sbomify.apps.security_reports.models import SecurityReport, Status
from sbomify.apps.security_reports.queue import (
    QueueFilters,
    delete_filter,
    filters_for,
    queue,
    save_filter,
    waiting_count,
)
from sbomify.apps.teams.models import Member

from .conftest import submit

pytestmark = pytest.mark.django_db

S = Status


def ids(page) -> list[str]:
    return [report.pk for report in page.object_list]


def moved(person, report: SecurityReport, *path: str) -> SecurityReport:
    for to in path:
        result = services.change_status(person, report.pk, to)
        assert result.ok, result.error
    report.refresh_from_db()
    return report


def filters(query: str = "") -> QueueFilters:
    return QueueFilters.from_query(QueryDict(query))


@pytest.fixture
def teammate(django_user_model, workspace):
    user = django_user_model.objects.create_user(username="teammate", email="teammate@example.com")
    Member.objects.create(team=workspace, user=user, role="member")
    return user


class TestWhatIsListed:
    def test_open_reports_by_default(self, workspace, person, sample_user):
        waiting = submit(workspace, title="Waiting")
        triaged = moved(person, submit(workspace, title="Accepted"), S.TRIAGED)
        moved(person, submit(workspace, title="Junk"), S.SPAM)

        assert set(ids(queue(workspace, filters(), sample_user))) == {waiting.pk, triaged.pk}

    def test_the_closed_view_lists_closed_reports(self, workspace, person, sample_user):
        submit(workspace)
        spam = moved(person, submit(workspace), S.SPAM)
        resolved = moved(person, submit(workspace), S.TRIAGED, S.RESOLVED)

        assert set(ids(queue(workspace, filters("view=closed"), sample_user))) == {spam.pk, resolved.pk}

    def test_by_status(self, workspace, person, sample_user):
        submit(workspace)
        triaged = moved(person, submit(workspace), S.TRIAGED)
        retesting = moved(person, submit(workspace), S.TRIAGED, S.RETESTING)

        found = ids(queue(workspace, filters("status=triaged&status=retesting"), sample_user))

        assert set(found) == {triaged.pk, retesting.pk}

    def test_by_severity_the_final_one_over_a_suggestion(self, workspace, person, sample_user):
        suggested_high = submit(workspace)
        services.suggest_severity(person, suggested_high.pk, "high", confidence=70)
        set_high = submit(workspace)
        services.set_severity(person, set_high.pk, "high")
        overruled = submit(workspace)
        services.suggest_severity(person, overruled.pk, "high", confidence=90)
        services.set_severity(person, overruled.pk, "low")

        found = ids(queue(workspace, filters("severity=high"), sample_user))

        assert set(found) == {suggested_high.pk, set_high.pk}

    def test_by_assignee(self, workspace, person, sample_user, teammate):
        mine, theirs, nobodys = submit(workspace), submit(workspace), submit(workspace)
        services.assign(person, mine.pk, sample_user.pk)
        services.assign(person, theirs.pk, teammate.pk)

        assert ids(queue(workspace, filters("assignee=me"), sample_user)) == [mine.pk]
        assert ids(queue(workspace, filters("assignee=none"), sample_user)) == [nobodys.pk]
        assert ids(queue(workspace, filters(f"assignee={teammate.pk}"), sample_user)) == [theirs.pk]

    def test_proposed_closures_only(self, workspace, person, agent, sample_user):
        submit(workspace)
        proposed = submit(workspace)
        assert services.propose_closure(agent, proposed.pk, S.INFORMATIVE).ok

        assert ids(queue(workspace, filters("proposed=1"), sample_user)) == [proposed.pk]

    def test_search_matches_the_title(self, workspace, sample_user):
        sqli = submit(workspace, title="SQL injection in login")
        submit(workspace, title="Open redirect")

        assert ids(queue(workspace, filters("q=injection"), sample_user)) == [sqli.pk]

    def test_another_workspaces_reports_never_appear(self, workspace, team_with_enterprise_plan, sample_user):
        here = submit(workspace)
        submit(team_with_enterprise_plan)

        assert ids(queue(workspace, filters(), sample_user)) == [here.pk]

    def test_each_row_counts_its_duplicates(self, workspace, person, sample_user):
        original = moved(person, submit(workspace), S.TRIAGED)
        for _ in range(2):
            copy = submit(workspace)
            assert services.change_status(person, copy.pk, S.DUPLICATE, duplicate_of=original.pk).ok

        [row] = queue(workspace, filters("status=triaged"), sample_user).object_list

        assert row.duplicate_count == 2

    def test_fifty_to_a_page(self, workspace, sample_user):
        for _ in range(51):
            submit(workspace)

        assert len(queue(workspace, filters(), sample_user).object_list) == 50
        assert len(queue(workspace, filters("page=2"), sample_user).object_list) == 1


class TestOrder:
    def test_proposed_closures_first_then_newest(self, workspace, agent, sample_user):
        oldest, middle, newest = submit(workspace), submit(workspace), submit(workspace)
        now = timezone.now()
        for age, report in enumerate((newest, middle, oldest)):
            SecurityReport.objects.filter(pk=report.pk).update(created_at=now - timedelta(days=age))
        assert services.propose_closure(agent, oldest.pk, S.INFORMATIVE).ok

        assert ids(queue(workspace, filters(), sample_user)) == [oldest.pk, newest.pk, middle.pk]


class TestFilters:
    def test_unknown_values_are_dropped(self):
        parsed = filters(
            "status=bogus&status=triaged&severity=apocalyptic&assignee=someone&proposed=maybe&page=-3&q=%20x%20"
        )

        assert parsed == QueueFilters(statuses=(S.TRIAGED,), q="x")

    @pytest.mark.parametrize("assignee", ["0", "007", "99999999999", "1e3", "²", "-1"])
    def test_an_assignee_that_is_not_an_id_is_dropped(self, assignee):
        assert filters(f"assignee={assignee}").assignee == ""

    @pytest.mark.parametrize("page", ["0", "zz", "", "9" * 5000])
    def test_a_page_that_is_not_a_page_is_the_first(self, page):
        assert filters(f"page={page}").page == 1

    def test_a_closed_status_belongs_to_the_closed_view(self):
        assert filters("status=spam").statuses == ()
        assert filters("view=closed&status=spam&status=triaged").statuses == (S.SPAM,)

    def test_a_null_character_never_reaches_the_database(self, workspace, sample_user):
        """psycopg refuses a NUL in a parameter, so one left in the search would be a 500."""
        report = submit(workspace, title="SQL injection")

        parsed = filters("q=%00injection%00")

        assert parsed.q == "injection"
        assert ids(queue(workspace, filters("q=%00"), sample_user)) == [report.pk]

    def test_the_query_round_trips(self):
        original = QueueFilters(
            statuses=(S.NEW, S.TRIAGED), severity="high", assignee="me", proposed=True, q="sql & <b>", page=3
        )

        assert QueueFilters.from_query(QueryDict(original.to_query())) == original

    def test_the_default_filter_is_an_empty_query(self):
        assert QueueFilters().to_query() == ""

    def test_garbage_never_reaches_the_database(self, workspace, sample_user):
        submit(workspace)

        page = queue(workspace, filters("assignee=99999999999&page=99999&severity=x"), sample_user)

        assert len(page.object_list) == 1


class TestWaitingCount:
    def test_counts_everything_waiting_for_a_person_once_each(self, workspace, person, agent):
        submit(workspace)
        moved(person, submit(workspace), S.PENDING_REVIEW)
        proposed = submit(workspace)
        assert services.propose_closure(agent, proposed.pk, S.NOT_APPLICABLE).ok
        moved(person, submit(workspace), S.TRIAGED)
        # Moved there with no question, so it waits on the team, not the researcher.
        moved(person, submit(workspace), S.NEEDS_MORE_INFO)
        moved(person, submit(workspace), S.SPAM)

        assert waiting_count(workspace.pk) == 4

    def test_a_question_that_reached_the_researcher_leaves_the_count(
        self, workspace, person, django_capture_on_commit_callbacks
    ):
        report = submit(workspace)
        with django_capture_on_commit_callbacks(execute=True):
            assert services.ask_researcher(person, report.pk, "Which version?").ok

        assert waiting_count(workspace.pk) == 0

    def test_a_question_whose_email_failed_stays_with_the_team(
        self, workspace, person, mocker, django_capture_on_commit_callbacks
    ):
        mocker.patch("django.core.mail.EmailMultiAlternatives.send", side_effect=OSError("mail is down"))
        report = submit(workspace)
        with django_capture_on_commit_callbacks(execute=True):
            assert services.ask_researcher(person, report.pk, "Which version?").ok

        assert waiting_count(workspace.pk) == 1

    def test_a_question_from_before_the_latest_move_does_not_count(
        self, workspace, person, django_capture_on_commit_callbacks
    ):
        report = submit(workspace)
        with django_capture_on_commit_callbacks(execute=True):
            assert services.ask_researcher(person, report.pk, "Which version?").ok
        moved(person, report, S.PENDING_REVIEW, S.NEEDS_MORE_INFO)

        assert waiting_count(workspace.pk) == 1

    def test_only_this_workspace(self, workspace, team_with_enterprise_plan):
        submit(team_with_enterprise_plan)

        assert waiting_count(workspace.pk) == 0


class TestBroadcast:
    @pytest.fixture
    def broadcast(self, mocker):
        return mocker.patch("sbomify.apps.core.utils.broadcast_to_workspace", return_value=True)

    def test_every_change_is_announced_once_after_commit(
        self, workspace, person, agent, sample_user, teammate, broadcast, django_capture_on_commit_callbacks
    ):
        def announced(change) -> list:
            broadcast.reset_mock()
            with django_capture_on_commit_callbacks(execute=True):
                result = change()
                assert result.ok, result.error
            return [call.args for call in broadcast.call_args_list]

        key = workspace.key
        report, first = services.submit_report(workspace, email="a@example.com", title="T", details="D").value
        update = (key, "security_report_updated")

        def token() -> str:
            """The researcher's link: the one in their latest email, since each email replaces it."""
            sent = [m.body for m in mail.outbox if m.to == ["a@example.com"]]
            return sent[-1].split("/report/r/")[1].split("/")[0] if sent else first

        steps = [
            lambda: services.submit_report(workspace, email="b@example.com", title="T", details="D"),
            lambda: services.change_status(agent, report.pk, S.NEEDS_MORE_INFO),
            lambda: services.add_reply(person, report.pk, "Which page?"),
            lambda: services.researcher_reply(token(), "The search page."),
            lambda: services.add_note(person, report.pk, "Reproduced"),
            lambda: services.suggest_severity(agent, report.pk, "high", confidence=80),
            lambda: services.set_severity(person, report.pk, "high"),
            lambda: services.assign(person, report.pk, teammate.pk),
            lambda: services.propose_closure(agent, report.pk, S.INFORMATIVE),
            lambda: services.withdraw(token()),
        ]
        for step in steps:
            calls = announced(step)
            assert len(calls) == 1
            assert calls[0][:2] == update
            assert set(calls[0][2]) == {"waiting"}

    def test_the_count_is_read_after_the_change(self, workspace, person, broadcast, django_capture_on_commit_callbacks):
        report = submit(workspace)

        with django_capture_on_commit_callbacks(execute=True):
            services.change_status(person, report.pk, S.TRIAGED)

        broadcast.assert_called_once_with(workspace.key, "security_report_updated", {"waiting": 0})

    def test_a_refused_change_announces_nothing(self, workspace, agent, broadcast, django_capture_on_commit_callbacks):
        report = submit(workspace)
        broadcast.reset_mock()

        with django_capture_on_commit_callbacks(execute=True):
            assert not services.change_status(agent, report.pk, S.TRIAGED).ok

        broadcast.assert_not_called()


class TestSavedFilters:
    def test_a_saved_filter_round_trips_its_query(self, workspace, sample_user):
        mine = QueueFilters(statuses=(S.TRIAGED,), assignee="me", q="sql", page=4)

        result = save_filter(workspace, sample_user, "My triaged", mine)

        assert result.ok, result.error
        [saved] = filters_for(workspace, sample_user)
        assert saved.name == "My triaged"
        assert QueueFilters.from_query(QueryDict(saved.query)) == QueueFilters(
            statuses=(S.TRIAGED,), assignee="me", q="sql"
        )

    def test_a_null_character_is_dropped_from_a_name(self, workspace, sample_user):
        assert save_filter(workspace, sample_user, "Mi\x00ne", QueueFilters()).ok
        assert [saved.name for saved in filters_for(workspace, sample_user)] == ["Mine"]

    def test_the_same_name_overwrites(self, workspace, sample_user):
        save_filter(workspace, sample_user, "Mine", QueueFilters(q="old"))

        assert save_filter(workspace, sample_user, "Mine", QueueFilters(q="new")).ok

        [saved] = filters_for(workspace, sample_user)
        assert QueueFilters.from_query(QueryDict(saved.query)).q == "new"

    @pytest.mark.parametrize("name", ["", "   ", "x" * 61])
    def test_a_name_is_one_to_sixty_characters(self, workspace, sample_user, name):
        assert save_filter(workspace, sample_user, name, QueueFilters()).status_code == 400
        assert filters_for(workspace, sample_user) == []

    def test_twenty_per_person_per_workspace(self, workspace, sample_user, team_with_enterprise_plan):
        for number in range(20):
            assert save_filter(workspace, sample_user, f"Filter {number}", QueueFilters()).ok

        assert save_filter(workspace, sample_user, "One more", QueueFilters()).status_code == 400
        assert save_filter(workspace, sample_user, "Filter 3", QueueFilters(q="changed")).ok
        assert save_filter(team_with_enterprise_plan, sample_user, "Elsewhere", QueueFilters()).ok

    def test_each_person_sees_only_their_own_in_this_workspace(
        self, workspace, sample_user, teammate, team_with_enterprise_plan
    ):
        save_filter(workspace, sample_user, "Mine", QueueFilters())
        save_filter(workspace, teammate, "Theirs", QueueFilters())
        save_filter(team_with_enterprise_plan, sample_user, "Other workspace", QueueFilters())

        assert [saved.name for saved in filters_for(workspace, sample_user)] == ["Mine"]

    def test_only_your_own_filter_can_be_deleted(self, workspace, sample_user, teammate):
        theirs = save_filter(workspace, teammate, "Theirs", QueueFilters()).value
        mine = save_filter(workspace, sample_user, "Mine", QueueFilters()).value

        assert delete_filter(workspace, sample_user, theirs.pk).status_code == 404
        assert delete_filter(workspace, sample_user, mine.pk).ok
        assert [saved.name for saved in filters_for(workspace, teammate)] == ["Theirs"]
        assert filters_for(workspace, sample_user) == []

    def test_not_through_another_workspace(self, workspace, sample_user, team_with_enterprise_plan):
        elsewhere = save_filter(team_with_enterprise_plan, sample_user, "Elsewhere", QueueFilters()).value

        assert delete_filter(workspace, sample_user, elsewhere.pk).status_code == 404
        assert len(filters_for(team_with_enterprise_plan, sample_user)) == 1
