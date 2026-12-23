"""Where a live program shows up outside its own pages: security.txt and the CRA wizard."""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from sbomify.apps.compliance.services.wizard_service import _auto_fill_from_contacts
from sbomify.apps.security_reports import intake
from sbomify.apps.security_reports.models import BugBountyProgram
from sbomify.apps.teams.models import ContactEntity, ContactProfile, ContactProfileContact
from sbomify.apps.teams.services.security_txt import generate_security_txt

pytestmark = pytest.mark.django_db


def contacts(text: str) -> list[str]:
    return [line.removeprefix("Contact: ") for line in text.splitlines() if line.startswith("Contact: ")]


@pytest.fixture
def mailbox(ready):
    """A workspace whose security.txt is on, with a security mailbox and a CSIRT one."""
    profile = ContactProfile.objects.create(team=ready, name="Default", is_default=True)
    entity = ContactEntity.objects.create(profile=profile, name="Acme", email="info@example.com", is_manufacturer=True)
    ContactProfileContact.objects.create(
        entity=entity, name="PSIRT", email="security@example.com", is_security_contact=True
    )
    ready.security_txt_config = {"enabled": True, "csirt_email": "csirt@example.com"}
    ready.save(update_fields=["security_txt_config"])
    return ready


def test_the_form_takes_the_mailboxs_place_while_the_program_is_live(mailbox):
    BugBountyProgram.objects.create(team=mailbox, enabled=True)
    assert contacts(generate_security_txt(mailbox)) == [intake.form_url(mailbox), "mailto:csirt@example.com"]


def test_the_mailbox_comes_back_when_the_program_goes_off(mailbox):
    BugBountyProgram.objects.create(team=mailbox, enabled=False)
    assert contacts(generate_security_txt(mailbox)) == ["mailto:security@example.com", "mailto:csirt@example.com"]


def test_a_live_program_needs_no_mailbox_and_no_security_txt_switch(live):
    assert contacts(generate_security_txt(live)) == [intake.form_url(live)]


def test_the_cra_wizard_takes_the_form_as_the_reporting_address(live):
    blank = dict.fromkeys(("csirt_contact_email", "vdp_url", "security_contact_url", "support_email"), "")
    assessment = SimpleNamespace(team=live, **blank)
    _auto_fill_from_contacts(assessment)
    assert assessment.security_contact_url == intake.form_url(live)
