from __future__ import annotations

# Fixtures for team related test cases
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, Generator

import pytest

from sbomify.apps.core.tests.fixtures import guest_user, sample_user  # noqa: F401
from sbomify.apps.core.utils import number_to_random_token

from .models import ContactEntity, ContactProfile, ContactProfileContact, Member, Workspace

if TYPE_CHECKING:
    from sbomify.apps.core.models import User


@pytest.fixture
def sample_team() -> Generator[Workspace, Any, None]:
    team = Workspace(name="test team")
    team.save()
    team.key = number_to_random_token(team.pk)
    team.save()
    yield team

    team.delete()


# Note: The 3 fixtures below are mutually exclusive, use on of them in a single test as they
# rely on the same user account.
@pytest.fixture
def sample_team_with_owner_member(
    sample_team: Workspace,
    sample_user: User,  # noqa: F811
) -> Generator[Member, Any, None]:
    # First try to get existing membership
    try:
        membership = Member.objects.get(user=sample_user, team=sample_team)
        membership.role = "owner"
        membership.is_default_team = True
        membership.save()
    except Member.DoesNotExist:
        membership = Member(user=sample_user, team=sample_team, role="owner", is_default_team=True)
        membership.save()
    yield membership

    try:
        membership.delete()
    except Member.DoesNotExist:
        pass


@pytest.fixture
def sample_team_with_admin_member(
    sample_team: Workspace,
    sample_user: User,  # noqa: F811
) -> Generator[Member, Any, None]:
    # First try to get existing membership
    try:
        membership = Member.objects.get(user=sample_user, team=sample_team)
        membership.role = "admin"
        membership.save()
    except Member.DoesNotExist:
        membership = Member(user=sample_user, team=sample_team, role="admin")
        membership.save()
    yield membership

    try:
        membership.delete()
    except Member.DoesNotExist:
        pass


@pytest.fixture
def sample_team_with_operator_member(
    sample_team: Workspace,
    sample_user: User,  # noqa: F811
) -> Generator[Member, Any, None]:
    # First try to get existing membership
    try:
        membership = Member.objects.get(user=sample_user, team=sample_team)
        membership.role = "operator"
        membership.save()
    except Member.DoesNotExist:
        membership = Member(user=sample_user, team=sample_team, role="operator")
        membership.save()
    yield membership

    try:
        membership.delete()
    except Member.DoesNotExist:
        pass


@pytest.fixture
def sample_team_with_guest_member(
    sample_team: Workspace,
    sample_user: User,  # noqa: F811
) -> Generator[Member, Any, None]:
    # First try to get existing membership
    try:
        membership = Member.objects.get(user=sample_user, team=sample_team)
        membership.role = "guest"
        membership.save()
    except Member.DoesNotExist:
        membership = Member(user=sample_user, team=sample_team, role="guest")
        membership.save()
    yield membership

    try:
        membership.delete()
    except Member.DoesNotExist:
        pass


@pytest.fixture
def sample_contact_profile_with_contacts(
    sample_team: Workspace,
) -> Generator[ContactProfile, Any, None]:
    # Create profile (3-level hierarchy: Profile -> Entity -> Contact)
    # CycloneDX aligned: entities are manufacturer/supplier, authors are separate
    profile = ContactProfile.objects.create(
        team=sample_team,
        name="Test Profile",
    )

    # Create entity with manufacturer and supplier roles (CycloneDX aligned)
    entity = ContactEntity.objects.create(
        profile=profile,
        name="Test Company",
        email="company@example.com",
        is_manufacturer=True,
        is_supplier=False,
    )

    # Create contact linked to entity
    ContactProfileContact.objects.create(
        entity=entity,
        name="John Doe",
        email="john@example.com",
        order=0,
    )

    yield profile

    try:
        profile.delete()
    except ContactProfile.DoesNotExist:
        pass


@pytest.fixture
def sample_team_with_member_role(
    sample_team: Workspace,
    sample_user: User,  # noqa: F811
) -> Generator[Member, Any, None]:
    """A day-to-day contributor. Mutually exclusive with the fixtures above.

    Named ``..._with_member_role`` rather than following the
    ``sample_team_with_<role>_member`` pattern, which would read as
    ``..._with_member_member``.
    """
    try:
        membership = Member.objects.get(user=sample_user, team=sample_team)
        membership.role = "member"
        membership.is_default_team = True
        membership.save()
    except Member.DoesNotExist:
        membership = Member(user=sample_user, team=sample_team, role="member", is_default_team=True)
        membership.save()
    yield membership

    try:
        membership.delete()
    except Member.DoesNotExist:
        pass


@pytest.fixture
def domain_records(mocker: Any) -> dict[str, list[str]]:
    """The TXT records a test's custom domains have, by record name. No lookup leaves the test."""
    import dns.resolver

    records: dict[str, list[str]] = {}

    def resolve(name: str, rdtype: str, **kwargs: Any) -> list[SimpleNamespace]:
        if rdtype != "TXT" or name not in records:
            raise dns.resolver.NXDOMAIN
        return [SimpleNamespace(strings=(value.encode(),)) for value in records[name]]

    mocker.patch("dns.resolver.resolve", side_effect=resolve)
    return records


@pytest.fixture
def every_claim_proven(mocker: Any) -> None:
    """Every custom domain has the TXT record of every workspace, for tests about something else."""
    from .utils import domain_proof_value

    def resolve(name: str, rdtype: str, **kwargs: Any) -> list[SimpleNamespace]:
        keys = Workspace.objects.values_list("pk", flat=True)
        return [SimpleNamespace(strings=(domain_proof_value(pk).encode(),)) for pk in keys]

    mocker.patch("dns.resolver.resolve", side_effect=resolve)
