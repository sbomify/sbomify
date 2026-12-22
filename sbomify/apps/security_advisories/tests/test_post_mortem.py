"""Writing an advisory up after the fact: a post-mortem.

The incident is over by the time anyone writes it down. The fix may have
shipped in no version at all (a WAF rule, a server-side change), and the
advisory has to say so and still publish.
"""

from __future__ import annotations

import pytest

from sbomify.apps.security_advisories.models import AdvisoryProductStatus, SecurityAdvisory
from sbomify.apps.security_advisories.services.advisories import (
    create_advisory,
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
        created = create_advisory(team, user, title="Attempted attack", products=[product])
        row = _only_row(created.value)
        assert update_product_status(team, user, created.value, row.id, changes={"status": "resolved"}).ok

        result = publish_advisory(team, user, created.value, visibility=SecurityAdvisory.Visibility.PUBLIC)

        assert not result.ok
        assert "Acme Gateway is fixed but names no fixed version" in (result.error or "")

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
