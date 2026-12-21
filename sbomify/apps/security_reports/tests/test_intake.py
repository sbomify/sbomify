"""The researcher side: the program switch, a submission, and confirming it by email."""

from __future__ import annotations

from datetime import timedelta

import pytest
from django.core import mail
from django.templatetags.static import static
from django.utils import timezone

from sbomify.apps.core.url_utils import get_base_url
from sbomify.apps.security_reports import intake, services
from sbomify.apps.security_reports.models import BugBountyProgram, PendingReport, SecurityReport, Status
from sbomify.apps.teams.models import Member, Workspace

pytestmark = pytest.mark.django_db

TITLE = "Stored XSS in the search box"
DETAILS = "Search for <script>alert(1)</script> and open the result."
EMAIL = "finder@example.com"


@pytest.fixture
def submit(django_capture_on_commit_callbacks):
    """Submit as the form would, sending the email as the commit would."""

    def run(workspace, **fields):
        values = {
            "title": TITLE,
            "details": DETAILS,
            "email": EMAIL,
            "captcha_token": "good",
            "remote_ip": "203.0.113.1",
        }
        values.update(fields)
        with django_capture_on_commit_callbacks(execute=True):
            return intake.start_submission(workspace, **values)

    return run


@pytest.fixture
def confirm(django_capture_on_commit_callbacks):
    def run(workspace, token):
        with django_capture_on_commit_callbacks(execute=True):
            return intake.confirm_submission(workspace, token)

    return run


def confirm_token() -> str:
    """The confirmation token, read back out of the email that carried it."""
    [message] = mail.outbox
    return message.body.split("/report/confirm/")[1].split("/")[0]


class TestTheSwitch:
    def test_an_owner_turns_the_program_on(self, ready, person):
        result = intake.set_program(person, ready, enabled=True, daily_cap=20)
        assert result.ok, result.error
        assert (result.value.enabled, result.value.daily_cap) == (True, 20)
        assert intake.program_live(ready)

    @pytest.mark.parametrize("role", ["member", "operator"])
    def test_only_owners_and_admins_switch_it(self, role, ready, member_of):
        assert intake.set_program(member_of(role), ready, enabled=True, daily_cap=50).status_code == 403

    def test_it_will_not_go_on_without_a_captcha(self, ready, person, settings):
        settings.CAPTCHA_PROVIDER = settings.CAPTCHA_SITE_KEY = settings.CAPTCHA_SECRET_KEY = ""
        settings.TURNSTILE_SITE_KEY = settings.TURNSTILE_SECRET_KEY = ""
        result = intake.set_program(person, ready, enabled=True, daily_cap=50)
        assert result.status_code == 409
        assert "CAPTCHA" in result.error

    def test_it_will_not_go_on_for_a_private_workspace(self, ready, person):
        ready.is_public = False
        ready.save(update_fields=["is_public"])
        assert intake.set_program(person, ready, enabled=True, daily_cap=50).status_code == 409

    def test_it_will_not_go_on_without_the_plan(self, team_with_community_plan, sample_user, settings, monkeypatch):
        from .conftest import request_for

        team = team_with_community_plan
        team.is_public = True
        team.save(update_fields=["is_public"])
        Member.objects.update_or_create(team=team, user=sample_user, defaults={"role": "owner"})
        settings.CAPTCHA_PROVIDER, settings.CAPTCHA_SITE_KEY, settings.CAPTCHA_SECRET_KEY = "hcaptcha", "s", "s"
        monkeypatch.setattr("sbomify.apps.security_reports.services.is_billing_enabled", lambda: True)
        assert intake.set_program(request_for(sample_user), team, enabled=True, daily_cap=50).status_code == 403

    def test_switching_off_needs_nothing_configured(self, live, person, settings):
        settings.CAPTCHA_PROVIDER = settings.CAPTCHA_SITE_KEY = settings.CAPTCHA_SECRET_KEY = ""
        settings.TURNSTILE_SITE_KEY = settings.TURNSTILE_SECRET_KEY = ""
        assert intake.set_program(person, live, enabled=False, daily_cap=50).ok
        assert not intake.program_live(live)

    @pytest.mark.parametrize("cap", [0, 1001])
    def test_the_daily_cap_stays_sensible(self, cap, ready, person):
        assert intake.set_program(person, ready, enabled=True, daily_cap=cap).status_code == 400

    def test_a_program_that_loses_its_captcha_is_no_longer_live(self, live, settings):
        settings.CAPTCHA_PROVIDER = settings.CAPTCHA_SITE_KEY = settings.CAPTCHA_SECRET_KEY = ""
        settings.TURNSTILE_SITE_KEY = settings.TURNSTILE_SECRET_KEY = ""
        assert not intake.program_live(live)


class TestSubmitting:
    def test_a_submission_waits_for_its_email_to_be_confirmed(self, live, submit):
        assert submit(live).ok
        assert PendingReport.objects.filter(team=live).count() == 1
        assert not SecurityReport.objects.exists()

    def test_the_email_carries_a_link_and_never_the_report(self, live, submit):
        submit(live)
        [message] = mail.outbox
        assert message.to == [EMAIL]
        assert "/report/confirm/" in message.body
        for text in (TITLE, DETAILS, "<script>"):
            assert text not in message.subject
            assert text not in message.body
            assert text not in message.alternatives[0][0]

    def test_nothing_is_taken_while_the_program_is_off(self, ready, submit):
        assert submit(ready).status_code == 404
        assert not PendingReport.objects.exists()
        assert mail.outbox == []

    def test_a_failed_captcha_takes_nothing(self, live, submit):
        assert submit(live, captcha_token="bad").status_code == 400
        assert not PendingReport.objects.exists()
        assert mail.outbox == []

    @pytest.mark.parametrize("field", ["title", "details", "email"])
    def test_every_field_is_required(self, field, live, submit):
        assert submit(live, **{field: "  "}).status_code == 400

    def test_details_have_a_ceiling(self, live, submit):
        assert submit(live, details="x" * (intake.MAX_DETAILS + 1)).status_code == 400

    def test_one_address_cannot_flood_the_form(self, live, submit):
        for n in range(intake.SUBMITS_PER_IP):
            assert submit(live, email=f"r{n}@example.com").ok
        assert submit(live, email="another@example.com").status_code == 429

    def test_one_ipv6_network_cannot_flood_the_form_by_changing_address(self, live, submit):
        """One IPv6 client usually holds a whole /64, so the /64 is what is counted."""
        for n in range(intake.SUBMITS_PER_IP):
            assert submit(live, email=f"r{n}@example.com", remote_ip=f"2001:db8:0:1::{n + 1:x}").ok
        assert submit(live, email="another@example.com", remote_ip="2001:db8:0:1:ffff::1").status_code == 429
        assert submit(live, email="elsewhere@example.com", remote_ip="2001:db8:0:2::1").ok

    def test_an_ipv4_mapped_address_counts_as_its_ipv4_address(self, live, submit):
        for n in range(intake.SUBMITS_PER_IP):
            assert submit(live, email=f"r{n}@example.com", remote_ip="::ffff:203.0.113.5").ok
        assert submit(live, email="another@example.com", remote_ip="203.0.113.5").status_code == 429
        assert submit(live, email="elsewhere@example.com", remote_ip="::ffff:203.0.113.6").ok

    def test_one_mailbox_cannot_flood_the_form_from_many_addresses(self, live, submit):
        for n in range(intake.SUBMITS_PER_EMAIL):
            assert submit(live, remote_ip=f"203.0.113.{n + 10}").ok
        assert submit(live, remote_ip="203.0.113.99").status_code == 429

    def test_one_mailbox_cannot_be_flooded_through_many_workspaces(self, live, submit, monkeypatch):
        other = Workspace.objects.create(name="Other", billing_plan=live.billing_plan)
        other.is_public = True  # a paid workspace starts private whatever it is created with
        other.save(update_fields=["is_public"])
        BugBountyProgram.objects.create(team=other, enabled=True)
        monkeypatch.setattr(intake, "SUBMITS_PER_EMAIL_ANYWHERE", 2)
        assert submit(live, remote_ip="198.51.100.1").ok
        assert submit(other, remote_ip="198.51.100.2").ok
        assert submit(other, remote_ip="198.51.100.3").status_code == 429

    def test_a_failed_captcha_does_not_use_up_a_mailbox_allowance(self, live, submit):
        for n in range(intake.SUBMITS_PER_EMAIL + 1):
            assert submit(live, captcha_token="bad", remote_ip=f"198.51.100.{n + 10}").status_code == 400
        assert submit(live, remote_ip="198.51.100.50").ok

    def test_unconfirmed_submissions_do_not_use_up_the_daily_cap(self, live, submit, confirm):
        BugBountyProgram.objects.filter(team=live).update(daily_cap=1)
        assert submit(live, remote_ip="198.51.100.1", email="a@example.com").ok
        first = confirm_token()
        mail.outbox.clear()
        assert submit(live, remote_ip="198.51.100.2", email="b@example.com").ok
        second = confirm_token()

        assert confirm(live, first).ok
        assert confirm(live, second).status_code == 429
        assert SecurityReport.objects.count() == 1
        assert intake.confirmation_waiting(live, second), "kept, so it can be confirmed tomorrow"

    def test_a_full_day_turns_new_submissions_away_at_the_form(self, live, submit):
        BugBountyProgram.objects.filter(team=live).update(daily_cap=1)
        services.submit_report(live, email="early@example.com", title="One", details="Steps")
        assert submit(live).status_code == 429
        assert [m for m in mail.outbox if m.to == [EMAIL]] == []

    def test_unconfirmed_submissions_have_their_own_ceiling(self, live, submit, monkeypatch):
        monkeypatch.setattr(intake, "MAX_PENDING_PER_DAY", 2)
        assert submit(live, remote_ip="198.51.100.1", email="a@example.com").ok
        assert submit(live, remote_ip="198.51.100.2", email="b@example.com").ok
        assert submit(live, remote_ip="198.51.100.3", email="c@example.com").status_code == 429

    def test_expired_submissions_are_cleared_by_the_next_one(self, live, submit):
        submit(live, email="old@example.com")
        PendingReport.objects.update(expires_at=timezone.now() - timedelta(minutes=1))
        submit(live, remote_ip="198.51.100.3")
        assert list(PendingReport.objects.values_list("email", flat=True)) == [EMAIL]


class TestConfirming:
    def test_confirming_files_the_report_and_mails_the_private_link(self, live, submit, confirm):
        submit(live)
        token = confirm_token()
        mail.outbox.clear()

        result = confirm(live, token)

        assert result.ok, result.error
        report = SecurityReport.objects.get(team=live)
        assert (report.title, report.details, report.status) == (TITLE, DETAILS, Status.NEW)
        assert not PendingReport.objects.exists()
        assert services.researcher_view(result.value).ok
        [message] = [m for m in mail.outbox if m.to == [EMAIL]]
        assert f"/report/r/{result.value}/" in message.body
        assert TITLE not in message.subject + message.body

    def test_both_emails_load_the_logo_from_an_absolute_address(self, live, submit, confirm):
        logo = f'src="{get_base_url()}{static("img/sbomify-white-email.png")}"'
        submit(live)
        token = confirm_token()
        confirm(live, token)

        to_researcher = [message for message in mail.outbox if message.to == [EMAIL]]
        assert [logo in message.alternatives[0][0] for message in to_researcher] == [True, True]

    def test_a_confirmation_link_works_once(self, live, submit, confirm):
        submit(live)
        token = confirm_token()
        assert confirm(live, token).ok
        assert confirm(live, token).status_code == 404
        assert SecurityReport.objects.count() == 1

    def test_an_expired_link_files_nothing(self, live, submit, confirm):
        submit(live)
        token = confirm_token()
        PendingReport.objects.update(expires_at=timezone.now() - timedelta(minutes=1))
        assert confirm(live, token).status_code == 404
        assert not SecurityReport.objects.exists()

    def test_a_link_only_works_on_its_own_workspace(self, live, team_with_community_plan, submit, confirm):
        submit(live)
        assert confirm(team_with_community_plan, confirm_token()).status_code == 404

    def test_the_waiting_check_matches_the_link(self, live, submit):
        submit(live)
        token = confirm_token()
        assert intake.confirmation_waiting(live, token)
        assert not intake.confirmation_waiting(live, token + "x")

    def test_a_program_switched_off_since_takes_no_confirmation(self, live, submit, confirm):
        submit(live)
        token = confirm_token()
        BugBountyProgram.objects.filter(team=live).update(enabled=False)
        assert confirm(live, token).status_code == 404
        assert not SecurityReport.objects.exists()


class TestCredit:
    """A researcher may ask to be credited if the report becomes an advisory. Nobody is credited otherwise."""

    def test_the_name_carries_from_the_submission_to_the_report(self, live, submit, confirm):
        assert submit(live, credit=True, credit_name="  Ada Lovelace ").ok
        assert PendingReport.objects.get(team=live).credit_name == "Ada Lovelace"

        assert confirm(live, confirm_token()).ok

        assert SecurityReport.objects.get(team=live).credit_name == "Ada Lovelace"

    def test_unticked_means_no_credit_even_with_a_name(self, live, submit, confirm):
        assert submit(live, credit=False, credit_name="Ada Lovelace").ok
        assert confirm(live, confirm_token()).ok

        assert SecurityReport.objects.get(team=live).credit_name == ""

    def test_ticked_needs_a_name(self, live, submit):
        assert submit(live, credit=True, credit_name="   ").status_code == 400
        assert not PendingReport.objects.exists()

    def test_a_name_over_100_characters_is_refused(self, live, submit):
        assert submit(live, credit=True, credit_name="x" * 101).status_code == 400
        assert not PendingReport.objects.exists()

    @pytest.mark.parametrize("name", ["Ada\nLovelace", "Ada\x00", "\u202eecalevoL adA", "Ada \u2066Lovelace"])
    def test_control_and_direction_characters_are_refused(self, name, live, submit):
        """The name is published as typed, so it may not hide text or turn it around."""
        assert submit(live, credit=True, credit_name=name).status_code == 400
        assert not PendingReport.objects.exists()

    @pytest.mark.parametrize(
        "invisible", ["\u200b", "\u200e", "\u200f", "\u061c", "\u2060", "\u2028", "\u2029", "\ufeff"]
    )
    def test_invisible_marks_are_refused(self, invisible, live, submit):
        assert submit(live, credit=True, credit_name=f"Ada{invisible}Lovelace").status_code == 400
        assert not PendingReport.objects.exists()

    @pytest.mark.parametrize("title", ["Stored\nXSS", "Stored\u202eSSX", "Stored\u200bXSS", "Stored\u2066XSS"])
    def test_the_title_is_screened_too_since_an_advisory_publishes_it(self, title, live, submit):
        assert submit(live, title=title).status_code == 400
        assert not PendingReport.objects.exists()

    def test_a_lone_surrogate_is_refused_not_a_server_error(self, live, submit):
        assert submit(live, credit=True, credit_name="Ada\ud800").status_code == 400
        assert not PendingReport.objects.exists()

    @pytest.mark.parametrize("name", ["Zoë Đurić", "علي", "Mehr\u200cnaz", "李雷"])
    def test_names_in_any_script_are_taken(self, name, live, submit):
        assert submit(live, credit=True, credit_name=name).ok
        assert PendingReport.objects.get(team=live).credit_name == name

    def test_a_report_filed_directly_carries_its_name_too(self, live):
        result = services.submit_report(live, email=EMAIL, title=TITLE, details=DETAILS, credit_name="Ada")
        assert result.ok and result.value is not None
        assert result.value[0].credit_name == "Ada"
        assert (
            services.submit_report(live, email=EMAIL, title=TITLE, details=DETAILS, credit_name="x" * 101).status_code
            == 400
        )
