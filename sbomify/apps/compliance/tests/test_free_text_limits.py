"""A compliance answer is held to a length, and one stored longer before that stays usable."""

from __future__ import annotations

import json

import pytest

from sbomify.apps.compliance.models import CRAAssessment, OSCALFinding, OSCALObservation
from sbomify.apps.compliance.services.wizard_service import save_step_data
from sbomify.apps.compliance.tests.test_apis import (  # noqa: F401
    _disable_billing,
    _valid_manufacturer,
    assessment,
    product,
)
from sbomify.apps.core.tests.shared_fixtures import get_api_headers

pytestmark = pytest.mark.django_db

CAP = 4_000


@pytest.fixture
def finding(assessment):  # noqa: F811
    return OSCALFinding.objects.filter(
        assessment_result=assessment.oscal_assessment_result, control__is_mandatory=False
    ).first()


@pytest.fixture
def send(authenticated_api_client, assessment, finding):  # noqa: F811
    client, token = authenticated_api_client

    def call(verb, tail="", **body):
        return getattr(client, verb)(
            f"/api/v1/compliance/cra/{assessment.id}/findings/{finding.id}{tail}",
            data=json.dumps(body),
            content_type="application/json",
            **get_api_headers(token),
        )

    return call


@pytest.mark.parametrize("field", ["notes", "justification"])
def test_a_finding_takes_text_up_to_the_cap(send, finding, field):
    answer = {"status": "not-applicable", "justification": "Not relevant here.", field: "x" * CAP}

    assert send("put", **answer).status_code == 200
    refused = send("put", **{**answer, field: "x" * (CAP + 1)})

    assert (refused.status_code, refused.json()["error"]) == (400, f"{field} exceeds the 4000-character cap")
    finding.refresh_from_db()
    assert getattr(finding, field) == "x" * CAP


def test_notes_stored_longer_can_be_read_saved_back_and_shortened(send, finding):
    """The page sends the notes with every change of status."""
    long = "x" * 9_000
    OSCALFinding.objects.filter(pk=finding.pk).update(notes=long)

    answered = send("put", status="satisfied", notes=long)

    assert (answered.status_code, answered.json()["notes"]) == (200, long)
    assert send("put", status="satisfied", notes=long[:-1]).status_code == 400
    assert send("put", status="satisfied", notes="Short again.").status_code == 200


def test_an_observation_takes_text_up_to_the_cap(send):
    assert send("post", "/observations", description="x" * CAP, method="TEST").status_code == 201
    refused = send("post", "/observations", description="x" * (CAP + 1), method="TEST")

    assert (refused.status_code, refused.json()["error"]) == (400, "description exceeds the 4000-character cap")
    assert OSCALObservation.objects.count() == 1


@pytest.mark.parametrize(
    ("step", "field", "wrap", "cap"),
    [
        (3, "incident_response_notes", lambda value: {"article_14": value}, CAP),
        (3, "vdp_url", lambda value: {"vulnerability_handling": value}, 200),
        (4, "data_deletion_instructions", lambda value: value, CAP),
        (4, "support_hours", lambda value: value, 100),
    ],
)
def test_a_wizard_answer_takes_text_up_to_its_cap(assessment, sample_user, step, field, wrap, cap):  # noqa: F811
    """The column's own limit where it has one: past it the save used to fail in the database."""
    assert save_step_data(assessment, step, wrap({field: "x" * cap}), sample_user).ok
    refused = save_step_data(assessment, step, wrap({field: "x" * (cap + 1)}), sample_user)

    assert (refused.status_code, refused.error) == (400, f"{field} exceeds the {cap}-character cap")
    assert getattr(CRAAssessment.objects.get(pk=assessment.pk), field) == "x" * cap


def test_a_wizard_answer_stored_longer_can_be_saved_back(assessment, sample_user):  # noqa: F811
    assessment.data_deletion_instructions = "x" * 9_000
    assessment.save()

    saved = save_step_data(
        assessment, 4, {"data_deletion_instructions": "x" * 9_000, "support_hours": "9 to 5"}, sample_user
    )

    assert saved.ok, saved.error
