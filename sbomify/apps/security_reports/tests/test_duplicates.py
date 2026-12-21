"""Duplicate search: reports about the same flaw find each other, and only within one workspace."""

from __future__ import annotations

import pytest

from sbomify.apps.security_reports.duplicates import search_reports, similar_reports

from .conftest import submit

pytestmark = pytest.mark.django_db


@pytest.fixture
def sqli(workspace):
    return submit(
        workspace,
        title="SQL injection in the login form",
        details="The username field is concatenated into the query. Send ' OR 1=1 -- to log in as anyone.",
    )


@pytest.fixture
def same_sqli(workspace):
    return submit(
        workspace,
        title="Login bypass through SQL injection",
        details="Injecting SQL into the username parameter of the login request skips the password check.",
    )


@pytest.fixture
def unrelated(workspace):
    return submit(
        workspace,
        title="Missing security headers on the marketing site",
        details="No Content-Security-Policy or Strict-Transport-Security header is sent.",
    )


class TestSimilarReports:
    def test_two_reports_about_the_same_flaw_find_each_other(self, sqli, same_sqli, unrelated):
        assert similar_reports(sqli) == [same_sqli]
        assert similar_reports(same_sqli) == [sqli]

    def test_an_unrelated_report_finds_neither(self, sqli, same_sqli, unrelated):
        assert similar_reports(unrelated) == []

    def test_another_workspaces_identical_report_never_appears(self, sqli, team_with_enterprise_plan):
        submit(team_with_enterprise_plan, title=sqli.title, details=sqli.details)

        assert similar_reports(sqli) == []

    def test_the_limit_holds(self, workspace, sqli):
        for _ in range(4):
            submit(workspace, title=sqli.title, details=sqli.details)

        assert len(similar_reports(sqli, limit=2)) == 2


class TestSearch:
    def test_free_text_finds_by_title_and_details(self, workspace, sqli, same_sqli, unrelated):
        assert set(search_reports(workspace, "password check")) == {same_sqli}
        assert set(search_reports(workspace, "injection")) == {sqli, same_sqli}

    def test_a_title_match_ranks_above_a_details_match(self, workspace):
        in_title = submit(workspace, title="Clickjacking on settings", details="Frame the page.")
        in_details = submit(workspace, title="UI redress", details="Clickjacking is possible on settings.")

        assert search_reports(workspace, "clickjacking") == [in_title, in_details]

    def test_one_report_can_be_left_out(self, workspace, sqli, same_sqli):
        assert search_reports(workspace, "injection", exclude_id=sqli.pk) == [same_sqli]

    def test_only_the_given_workspace(self, workspace, sqli, team_with_enterprise_plan):
        submit(team_with_enterprise_plan, title=sqli.title, details=sqli.details)

        assert search_reports(workspace, "injection") == [sqli]

    @pytest.mark.parametrize("text", ["", "   ", "!!! ??? <> & | ' \" -", "the and of"])
    def test_text_with_no_words_finds_nothing(self, workspace, sqli, text):
        assert search_reports(workspace, text) == []

    @pytest.mark.parametrize("text", ["or", "injection or", "!injection", '"injection', "injection -login"])
    def test_search_syntax_is_read_as_words(self, workspace, sqli, text):
        search_reports(workspace, text)

    def test_the_limit_holds(self, workspace, sqli, same_sqli):
        assert len(search_reports(workspace, "injection", limit=1)) == 1
