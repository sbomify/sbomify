"""A product stays while one of its CRA export packages has to be kept."""

from __future__ import annotations

import threading
from datetime import date, timedelta
from typing import Any

import pytest
from django.contrib.auth import get_user_model
from django.db import IntegrityError, connection
from django.test import Client
from django.urls import reverse
from pytest_mock import MockerFixture

from sbomify.apps.compliance.models import (
    CRAAssessment,
    CRAExportPackage,
    CRAGeneratedDocument,
    OSCALAssessmentResult,
    OSCALCatalog,
)
from sbomify.apps.core.models import Product
from sbomify.apps.core.services.account_deletion import soft_delete_user_account
from sbomify.apps.teams.models import Member, Workspace
from sbomify.apps.teams.utils import delete_workspace_with_billing_cleanup

YESTERDAY = date.today() - timedelta(days=1)


def _assessed(team: Workspace, name: str) -> CRAAssessment:
    product = Product.objects.create(name=name, team=team)
    catalog, _ = OSCALCatalog.objects.get_or_create(
        name="BSI TR-03183-1", version="1.0", defaults={"catalog_json": {"metadata": {"title": "BSI TR-03183-1"}}}
    )
    result = OSCALAssessmentResult.objects.create(catalog=catalog, team=team, title=name)
    return CRAAssessment.objects.create(team=team, product=product, oscal_assessment_result=result)


def _package(assessment: CRAAssessment, retain_until: date | None) -> CRAExportPackage:
    return CRAExportPackage.objects.create(
        assessment=assessment,
        storage_key=f"compliance/exports/{assessment.pk}/{retain_until}.zip",
        content_hash="0" * 64,
        manifest={"files": []},
        retain_until=retain_until,
    )


@pytest.fixture
def assessment(sample_team_with_owner_member: Member) -> CRAAssessment:
    return _assessed(sample_team_with_owner_member.team, "Exported product")


@pytest.fixture
def owner(sample_team_with_owner_member: Member) -> Client:
    client = Client()
    client.force_login(sample_team_with_owner_member.user)
    return client


def _delete(owner: Client, assessment: CRAAssessment) -> Any:
    return owner.delete(reverse("api-1:delete_product", kwargs={"product_id": assessment.product_id}))


@pytest.mark.django_db
@pytest.mark.parametrize(
    ("dates", "said"),
    [
        ([date(2099, 3, 1), date(2098, 1, 1), YESTERDAY], "must be kept until 1 March 2099"),
        ([date.today()], f"must be kept until {date.today().day} "),
        ([None, date(2099, 3, 1)], "must be kept, so the product cannot be deleted"),
    ],
    ids=["latest date", "last day", "no date"],
)
def test_the_product_of_a_package_that_must_be_kept_stays(
    owner: Client, assessment: CRAAssessment, dates: list[date | None], said: str
) -> None:
    for day in dates:
        _package(assessment, day)

    response = _delete(owner, assessment)

    assert response.status_code == 409
    assert said in response.json()["detail"]
    assert Product.objects.filter(pk=assessment.product_id).exists()
    assert CRAExportPackage.objects.filter(assessment=assessment).count() == len(dates)


@pytest.mark.django_db
def test_a_product_goes_once_its_packages_are_past_their_date(
    owner: Client, assessment: CRAAssessment, sample_team_with_owner_member: Member
) -> None:
    _package(assessment, YESTERDAY)
    _package(_assessed(sample_team_with_owner_member.team, "Another product"), date(2099, 3, 1))

    assert _delete(owner, assessment).status_code == 204

    assert not Product.objects.filter(pk=assessment.product_id).exists()
    assert CRAExportPackage.objects.count() == 1


@pytest.mark.django_db
def test_an_assessed_product_that_was_never_exported_goes(owner: Client, assessment: CRAAssessment) -> None:
    CRAGeneratedDocument.objects.create(assessment=assessment, document_kind="vdp", storage_key="compliance/vdp.md")

    assert _delete(owner, assessment).status_code == 204


@pytest.mark.django_db
@pytest.mark.parametrize("bulk", [False, True])
def test_the_admin_refuses_it_too(client: Client, assessment: CRAAssessment, bulk: bool) -> None:
    client.force_login(get_user_model().objects.create_superuser("root", "root@example.com", "pass"))
    package = _package(assessment, date(2099, 3, 1))
    if bulk:
        url = reverse("admin:core_product_changelist")
        data = {"action": "delete_selected", "_selected_action": [assessment.product_id], "post": "yes"}
    else:
        url, data = reverse("admin:core_product_delete", args=[assessment.product_id]), {"post": "yes"}

    response = client.post(url, data)

    assert Product.objects.filter(pk=assessment.product_id).exists()
    assert str(package) in response.content.decode()

    CRAExportPackage.objects.update(retain_until=YESTERDAY)
    client.post(url, data)
    assert not Product.objects.filter(pk=assessment.product_id).exists()


@pytest.mark.django_db
@pytest.mark.parametrize("account", [False, True], ids=["workspace", "account"])
def test_a_workspace_or_an_account_can_still_be_deleted(
    assessment: CRAAssessment, sample_team_with_owner_member: Member, account: bool
) -> None:
    """Refusing here would leave an account that made one export impossible to delete."""
    _package(assessment, date(2099, 3, 1))
    team = Workspace.objects.get(pk=assessment.team_id)

    if account:
        assert soft_delete_user_account(sample_team_with_owner_member.user).ok
    else:
        delete_workspace_with_billing_cleanup(team)

    assert not Workspace.objects.filter(pk=assessment.team_id).exists()


@pytest.mark.django_db(transaction=True)
def test_a_package_stored_after_the_check_is_refused_not_deleted_unseen(
    owner: Client, assessment: CRAAssessment, mocker: MockerFixture
) -> None:
    refused: list[IntegrityError] = []
    still_retained = CRAExportPackage.still_retained

    def export() -> None:
        try:
            _package(assessment, date(2099, 3, 1))
        except IntegrityError as exc:
            refused.append(exc)
        finally:
            connection.close()

    exporter = threading.Thread(target=export)

    def check_then_export(products: Any) -> Any:
        found = still_retained(products)
        dates = list(found.values_list("retain_until", flat=True))
        exporter.start()
        exporter.join(1)
        return mocker.Mock(values_list=lambda *args, **kwargs: dates)

    mocker.patch.object(CRAExportPackage, "still_retained", check_then_export)

    assert _delete(owner, assessment).status_code == 204
    exporter.join(10)

    assert len(refused) == 1
