"""The researcher's pages on the Trust Center: the form, the confirmation and the private page."""

from __future__ import annotations

import pytest
from django.core import mail
from django.test import Client
from django.urls import reverse

from sbomify.apps.security_reports import intake, services, views
from sbomify.apps.security_reports.models import InternalNote, PendingReport, SecurityReport, Status

pytestmark = pytest.mark.django_db

PAYLOAD = '<script>alert(1)</script><img src="https://evil.example/x.png">'
# same-origin, not no-referrer: no-referrer makes a browser send "Origin: null"
# with the page's own form, and Django's CSRF check refuses it.
PRIVATE_HEADERS = {"Referrer-Policy": "same-origin", "Cache-Control": "no-store", "X-Robots-Tag": "noindex"}


def url(name: str, team, **kwargs) -> str:
    return reverse(f"security_reports:{name}", kwargs={"workspace_key": team.key, **kwargs})


def send(client: Client, team, **fields):
    data = {"title": "Stored XSS", "details": "Steps to reproduce", "email": "finder@example.com"}
    data.update(fields)
    data.setdefault("h-captcha-response", "good")
    return client.post(url("report_form", team), data)


def confirm_token() -> str:
    return mail.outbox[-1].body.split("/report/confirm/")[1].split("/")[0]


def assert_private(response) -> None:
    for header, value in PRIVATE_HEADERS.items():
        assert response[header] == value


@pytest.fixture
def client():
    return Client()


@pytest.fixture
def filed(live, client, django_capture_on_commit_callbacks):
    """A confirmed report on a live program, and its private link token."""
    with django_capture_on_commit_callbacks(execute=True):
        send(client, live, title=PAYLOAD, details=PAYLOAD)
    with django_capture_on_commit_callbacks(execute=True):
        response = client.post(url("report_confirm", live, token=confirm_token()))
    token = response["Location"].rstrip("/").rsplit("/", 1)[1]
    return SecurityReport.objects.get(team=live), token


class TestTheForm:
    def test_the_form_is_not_there_while_the_program_is_off(self, ready, client):
        assert client.get(url("report_form", ready)).status_code == 404

    def test_the_form_carries_the_installs_captcha(self, live, client):
        page = client.get(url("report_form", live)).content.decode()
        assert 'class="h-captcha"' in page
        assert 'data-sitekey="site"' in page
        assert "https://js.hcaptcha.com/1/api.js" in page

    def test_sending_asks_the_researcher_to_check_their_email(self, live, client, django_capture_on_commit_callbacks):
        with django_capture_on_commit_callbacks(execute=True):
            response = send(client, live)
        assert response.status_code == 200
        assert "Check your email" in response.content.decode()
        assert PendingReport.objects.filter(team=live).count() == 1
        assert len(mail.outbox) == 1

    def test_a_failed_captcha_keeps_what_was_typed(self, live, client):
        response = send(client, live, **{"h-captcha-response": "bad", "title": "Keep me"})
        assert response.status_code == 400
        page = response.content.decode()
        assert "The security check failed" in page
        assert 'value="Keep me"' in page
        assert not PendingReport.objects.exists()

    @pytest.mark.parametrize("field", ["title", "details"])
    def test_a_null_character_is_refused_not_a_server_error(self, live, client, field):
        response = send(client, live, **{field: "Stored\x00XSS"})
        assert response.status_code == 400
        assert not PendingReport.objects.exists()


class TestCreditOnTheForm:
    def test_the_form_offers_credit_with_a_name_field(self, live, client):
        page = client.get(url("report_form", live)).content.decode()
        assert "Credit me if this becomes an advisory" in page
        assert 'type="checkbox"' in page and 'name="credit"' in page
        assert 'name="credit_name"' in page and 'maxlength="100"' in page

    def test_a_ticked_box_carries_the_name(self, live, client):
        send(client, live, credit="1", credit_name="Ada Lovelace")
        assert PendingReport.objects.get(team=live).credit_name == "Ada Lovelace"

    def test_an_unticked_box_drops_the_name(self, live, client):
        send(client, live, credit_name="Ada Lovelace")
        assert PendingReport.objects.get(team=live).credit_name == ""

    def test_a_refused_name_keeps_what_was_typed(self, live, client):
        response = send(client, live, credit="1", credit_name="x" * 101, title="Keep me")
        assert response.status_code == 400
        page = response.content.decode()
        assert 'value="Keep me"' in page
        assert f'value="{"x" * 101}"' in page
        assert not PendingReport.objects.exists()

    def test_the_name_is_plain_text(self, live, client):
        response = send(client, live, credit="1", credit_name=PAYLOAD, **{"h-captcha-response": "bad"})
        page = response.content.decode()
        assert PAYLOAD not in page
        assert "&lt;script&gt;" in page


class TestConfirming:
    def test_opening_the_link_files_nothing(self, live, client, django_capture_on_commit_callbacks):
        with django_capture_on_commit_callbacks(execute=True):
            send(client, live)
        response = client.get(url("report_confirm", live, token=confirm_token()))
        assert response.status_code == 200
        assert "Confirm report" in response.content.decode()
        assert_private(response)
        assert not SecurityReport.objects.exists()

    def test_confirming_opens_the_private_page(self, filed, live):
        report, token = filed
        assert report.status == Status.NEW
        assert token and not PendingReport.objects.exists()

    def test_a_wrong_link_is_not_found(self, live, client):
        response = client.get(url("report_confirm", live, token="nope"))
        assert response.status_code == 404
        assert_private(response)


class TestThePrivatePage:
    def test_the_report_shows_as_inert_text(self, filed, live, client):
        response = client.get(url("report_private", live, token=filed[1]))
        assert response.status_code == 200
        assert_private(response)
        page = response.content.decode()
        assert PAYLOAD not in page
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
        assert '<img src="https://evil.example' not in page

    def test_internal_notes_never_show(self, filed, live, client):
        report, token = filed
        InternalNote.objects.create(report=report, actor_kind="person", body="INTERNAL ONLY")
        assert "INTERNAL ONLY" not in client.get(url("report_private", live, token=token)).content.decode()

    def test_a_link_from_another_workspace_is_not_found(self, filed, client, team_with_community_plan):
        team = team_with_community_plan
        assert client.get(url("report_private", team, token=filed[1])).status_code == 404

    def test_a_guessed_link_is_not_found(self, live, client):
        assert client.get(url("report_private", live, token="A" * 43)).status_code == 404

    def test_the_researcher_replies(self, filed, live, client):
        report, token = filed
        response = client.post(url("report_private", live, token=token), {"action": "reply", "body": "More detail"})
        assert response.status_code == 303
        assert response["Location"] == url("report_private", live, token=token) + "?done=reply"
        assert report.researcher_replies.get().body == "More detail"

    def test_a_reply_has_the_same_ceiling_as_a_report(self, filed, live, client):
        report, token = filed
        body = "x" * (intake.MAX_DETAILS + 1)
        response = client.post(url("report_private", live, token=token), {"action": "reply", "body": body})
        assert response.status_code == 400
        assert not report.researcher_replies.exists()

    def test_a_null_character_in_a_reply_is_refused_not_a_server_error(self, filed, live, client):
        report, token = filed
        response = client.post(url("report_private", live, token=token), {"action": "reply", "body": "a\x00b"})
        assert response.status_code == 400
        assert not report.researcher_replies.exists()

    def test_one_ipv6_network_cannot_post_past_the_limit_by_changing_address(self, filed, live, client):
        report, token = filed
        page = url("report_private", live, token=token)
        for n in range(views.ACTIONS_PER_IP):
            client.post(page, {"action": "reply", "body": f"Detail {n}"}, REMOTE_ADDR=f"2001:db8:0:1::{n + 1:x}")
        response = client.post(page, {"action": "reply", "body": "One more"}, REMOTE_ADDR="2001:db8:0:1::ffff")
        assert response.status_code == 429
        assert report.researcher_replies.count() == views.ACTIONS_PER_IP

    def test_the_researcher_withdraws(self, filed, live, client):
        report, token = filed
        response = client.post(url("report_private", live, token=token), {"action": "withdraw"})
        assert response.status_code == 303
        report.refresh_from_db()
        assert report.status == Status.NOT_APPLICABLE

    def test_a_triaged_report_offers_no_withdraw(self, filed, live, client):
        report, token = filed
        SecurityReport.objects.filter(pk=report.pk).update(status=Status.TRIAGED)
        page = client.get(url("report_private", live, token=token)).content.decode()
        assert 'value="withdraw"' not in page
        assert 'value="reply"' in page
        assert services.withdraw(token).status_code == 409


class TestTheTrustCenterNav:
    def test_the_nav_links_the_form_while_the_program_is_live(self, live, client):
        page = client.get(reverse("core:workspace_public", kwargs={"workspace_key": live.key})).content.decode()
        assert url("report_form", live) in page
        assert "Report a vulnerability" in page

    def test_the_nav_has_no_form_while_the_program_is_off(self, ready, client):
        page = client.get(reverse("core:workspace_public", kwargs={"workspace_key": ready.key})).content.decode()
        assert "Report a vulnerability" not in page
