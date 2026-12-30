"""The bell: one row while reports wait for a person, for everyone who can decide them."""

from __future__ import annotations

from typing import Any

import pytest
from django.test import Client

from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.security_reports import services
from sbomify.apps.security_reports.models import Status
from sbomify.apps.teams.models import Member

from .conftest import submit

pytestmark = pytest.mark.django_db

TYPE = "security_report_pending"


@pytest.fixture
def signed_in(django_user_model, workspace):
    def make(role: str) -> Client:
        user = django_user_model.objects.create_user(username=f"{role}-bell", email=f"{role}-bell@example.com")
        Member.objects.create(team=workspace, user=user, role=role)
        client = Client()
        setup_authenticated_client_session(client, workspace, user)
        return client

    return make


def bell(client: Client) -> list[dict[str, Any]]:
    response = client.get("/api/v1/notifications/")
    assert response.status_code == 200
    return [row for row in response.json() if row["type"] == TYPE]


def test_a_member_sees_how_many_reports_wait(workspace, signed_in):
    submit(workspace)
    submit(workspace, email="second@example.com")

    [row] = bell(signed_in("member"))

    assert row["message"] == "2 bug bounty reports waiting for review."
    assert row["action_url"] == f"/workspaces/{workspace.key}/bug-bounty/"


def test_one_report_reads_as_one(workspace, signed_in):
    submit(workspace)

    assert bell(signed_in("member"))[0]["message"] == "1 bug bounty report waiting for review."


@pytest.mark.parametrize("role", ["operator", "guest"])
def test_someone_who_cannot_decide_is_not_told(role, workspace, signed_in):
    submit(workspace)

    assert bell(signed_in(role)) == []


def test_nothing_waiting_shows_nothing(workspace, signed_in, person):
    report = submit(workspace)
    assert services.change_status(person, report.pk, Status.TRIAGED).ok

    assert bell(signed_in("member")) == []


def test_clear_all_cannot_hide_it_while_reports_wait(workspace, signed_in):
    submit(workspace)
    client = signed_in("member")

    assert client.post("/api/v1/notifications/clear/").status_code == 200
    assert f"security_reports_waiting_{workspace.key}" in client.session["dismissed_notifications"]

    assert len(bell(client)) == 1


def test_another_workspaces_reports_are_not_counted(workspace, team_with_enterprise_plan, signed_in):
    submit(team_with_enterprise_plan)

    assert bell(signed_in("member")) == []


def test_no_report_text_reaches_it(workspace, signed_in):
    submit(workspace, title="<img src=x onerror=alert(1)>")

    [row] = bell(signed_in("member"))

    assert "<img" not in str(row)
