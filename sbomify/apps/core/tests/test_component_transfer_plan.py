"""Transferring a component follows the receiving workspace's plan.

The receiving workspace gets the same billing checks as creating a component
there, and a workspace that cannot hold private items receives public
components only. What ties the component to the workspace it leaves stays behind.
"""

from __future__ import annotations

import datetime

import pytest
from django.conf import settings
from django.db import transaction
from django.db.models.signals import post_save
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from sbomify.apps.billing.models import BillingPlan
from sbomify.apps.core.apis import _check_billing_limits, _enforce_limit_under_lock
from sbomify.apps.core.models import Release, ReleaseArtifact
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.core.utils import number_to_random_token
from sbomify.apps.documents.models import Document
from sbomify.apps.oidc.models import OIDCBinding
from sbomify.apps.oidc.services import provision_bot_user_for_binding
from sbomify.apps.plugins.models import AssessmentRun
from sbomify.apps.sboms.models import SBOM, Component, Product
from sbomify.apps.security_advisories.models import AdvisoryComponent, SecurityAdvisory
from sbomify.apps.teams.models import ContactProfile, Member, Workspace
from sbomify.apps.vulnerability_scanning.models import VexSubmission
from sbomify.apps.vulnerability_scanning.services.vex_submissions import approve_submission

pytestmark = pytest.mark.django_db


def _transfer(user, component: Component, target: Workspace):
    client = Client()
    setup_authenticated_client_session(client, component.team, user)
    return client.post(
        reverse("core:transfer_component", kwargs={"component_id": component.id}), {"team_key": target.key}
    )


def _paid_workspace(owner, **billing_plan_limits) -> Workspace:
    workspace = Workspace.objects.create(name="Other paid", billing_plan="business", billing_plan_limits=billing_plan_limits)
    Member.objects.create(team=workspace, user=owner, role="owner")
    return workspace


def test_a_workspace_at_its_component_limit_receives_nothing(
    sample_user, team_with_business_plan, team_with_community_plan
):
    limit = BillingPlan.objects.get(key="community").max_components
    for index in range(limit):
        Component.objects.create(name=f"existing-{index}", team=team_with_community_plan)
    component = Component.objects.create(name="moving", team=team_with_business_plan)

    response = _transfer(sample_user, component, team_with_community_plan)

    assert response.status_code == 403
    component.refresh_from_db()
    assert component.team == team_with_business_plan


def test_a_workspace_suspended_for_payment_receives_nothing(sample_user, team_with_business_plan):
    failed_at = timezone.now() - datetime.timedelta(days=settings.PAYMENT_GRACE_PERIOD_DAYS + 1)
    target = _paid_workspace(sample_user, subscription_status="past_due", payment_failed_at=failed_at.isoformat())
    component = Component.objects.create(name="moving", team=team_with_business_plan)

    response = _transfer(sample_user, component, target)

    assert response.status_code == 403
    assert b"suspended due to payment failure" in response.content
    component.refresh_from_db()
    assert component.team == team_with_business_plan


def test_a_key_with_no_workspace_behind_it_is_refused(sample_user, team_with_business_plan):
    # The same answer as for a workspace the caller does not administer.
    component = Component.objects.create(name="moving", team=team_with_business_plan)

    response = _transfer(sample_user, component, Workspace(key=number_to_random_token(10**9)))

    assert response.status_code == 403
    assert b"Only allowed for admins or owners of the target team" in response.content
    component.refresh_from_db()
    assert component.team == team_with_business_plan


@pytest.mark.parametrize("visibility", [Component.Visibility.PRIVATE, Component.Visibility.GATED])
def test_a_move_never_makes_a_component_public(
    sample_user, team_with_business_plan, team_with_community_plan, visibility
):
    product = Product.objects.create(name="Shop", team=team_with_business_plan)
    component = Component.objects.create(name="moving", team=team_with_business_plan, visibility=visibility)
    component.products.add(product)

    response = _transfer(sample_user, component, team_with_community_plan)

    assert response.status_code == 403
    assert b"would become public" in response.content
    component.refresh_from_db()
    assert component.team == team_with_business_plan
    assert component.visibility == visibility
    assert list(component.products.all()) == [product]


def test_a_public_component_moves_to_any_plan(sample_user, team_with_business_plan, team_with_community_plan):
    component = Component.objects.create(
        name="moving", team=team_with_business_plan, visibility=Component.Visibility.PUBLIC
    )

    response = _transfer(sample_user, component, team_with_community_plan)

    assert response.status_code == 302
    component.refresh_from_db()
    assert component.team == team_with_community_plan
    assert component.visibility == Component.Visibility.PUBLIC


def test_a_paid_workspace_keeps_the_component_private(sample_user, team_with_business_plan, ensure_billing_plans):
    target = _paid_workspace(sample_user)
    component = Component.objects.create(
        name="moving", team=team_with_business_plan, visibility=Component.Visibility.PRIVATE
    )

    _transfer(sample_user, component, target)

    component.refresh_from_db()
    assert component.team == target
    assert component.visibility == Component.Visibility.PRIVATE


def test_the_plan_that_decides_visibility_is_read_under_the_lock(
    sample_user, team_with_business_plan, ensure_billing_plans, mocker
):
    target = _paid_workspace(sample_user)
    component = Component.objects.create(
        name="moving", team=team_with_business_plan, visibility=Component.Visibility.PRIVATE
    )

    def downgrade_then_take_lock(team_id: str, resource_type: str):
        # The plan changes after the view has read the workspace and before it locks it.
        Workspace.objects.filter(pk=target.pk).update(billing_plan="community")
        return _enforce_limit_under_lock(team_id, resource_type)

    mocker.patch("sbomify.apps.core.views._enforce_limit_under_lock", side_effect=downgrade_then_take_lock)

    response = _transfer(sample_user, component, target)

    assert response.status_code == 403
    component.refresh_from_db()
    assert component.team == team_with_business_plan
    assert component.visibility == Component.Visibility.PRIVATE


def test_the_count_under_the_lock_decides(sample_user, team_with_business_plan, team_with_community_plan, mocker):
    limit = BillingPlan.objects.get(key="community").max_components
    for index in range(limit - 1):
        Component.objects.create(name=f"existing-{index}", team=team_with_community_plan)
    component = Component.objects.create(name="moving", team=team_with_business_plan)

    def pre_check_then_fill_the_last_slot(team_id: str, resource_type: str):
        # The pre-check still sees room. Only the count under the lock sees the workspace full.
        verdict = _check_billing_limits(team_id, resource_type)
        Component.objects.create(name="arrived", team=team_with_community_plan)
        return verdict

    mocker.patch("sbomify.apps.core.views._check_billing_limits", side_effect=pre_check_then_fill_the_last_slot)

    response = _transfer(sample_user, component, team_with_community_plan)

    assert response.status_code == 403
    assert f"You currently have {limit} components".encode() in response.content
    component.refresh_from_db()
    assert component.team == team_with_business_plan


def test_the_receiving_workspace_is_counted_under_its_lock_inside_the_transaction(
    sample_user, team_with_business_plan, ensure_billing_plans, mocker
):
    target = _paid_workspace(sample_user)
    component = Component.objects.create(name="moving", team=team_with_business_plan)
    depth: dict[str, int] = {}
    savepoint: dict[str, str] = {}

    def at_depth(name: str, check):
        def record(team_id: str, resource_type: str):
            # Savepoint depth, not in_atomic_block: the test itself runs inside a transaction.
            savepoints = transaction.get_connection().savepoint_ids
            depth[name] = len(savepoints)
            if savepoints:
                savepoint[name] = savepoints[-1]
            return check(team_id, resource_type)

        return record

    def record_move(sender, instance, **kwargs):
        if instance.pk == component.pk:
            savepoint["move"] = transaction.get_connection().savepoint_ids[-1]

    post_save.connect(record_move, weak=False)

    pre_check = mocker.patch(
        "sbomify.apps.core.views._check_billing_limits", side_effect=at_depth("pre-check", _check_billing_limits)
    )
    lock = mocker.patch(
        "sbomify.apps.core.views._enforce_limit_under_lock", side_effect=at_depth("lock", _enforce_limit_under_lock)
    )

    try:
        response = _transfer(sample_user, component, target)
    finally:
        post_save.disconnect(record_move)

    assert response.status_code == 302
    pre_check.assert_called_once_with(str(target.id), "component")
    lock.assert_called_once_with(str(target.id), "component")
    assert depth["lock"] > depth["pre-check"]
    # The move is saved in the transaction that took the lock, so the lock holds until it commits.
    assert savepoint["move"] == savepoint["lock"]


class TestWhatStaysBehind:
    """Nothing of the workspace a component leaves is still reachable through it, or it through them."""

    @pytest.fixture
    def target(self, sample_user, ensure_billing_plans) -> Workspace:
        return _paid_workspace(sample_user)

    @pytest.fixture
    def component(self, team_with_business_plan) -> Component:
        return Component.objects.create(
            name="moving", team=team_with_business_plan, visibility=Component.Visibility.PRIVATE
        )

    def _sbom(self, component: Component) -> SBOM:
        return SBOM.objects.create(
            name=component.name, version="1.0", format="cyclonedx", format_version="1.6", component=component
        )

    def _document(self, component: Component) -> Document:
        return Document.objects.create(name="Agreement", version="1.0", document_type="nda", component=component)

    def test_the_contact_profile_is_replaced_by_the_new_workspaces(
        self, sample_user, team_with_business_plan, component, target
    ):
        component.contact_profile = ContactProfile.objects.create(team=team_with_business_plan, name="Old contacts")
        component.save()

        _transfer(sample_user, component, target)
        component.refresh_from_db()
        assert component.team == target
        assert component.contact_profile is None

        default = ContactProfile.objects.create(team=team_with_business_plan, name="Default", is_default=True)
        component.contact_profile = ContactProfile.objects.create(team=target, name="Contacts")
        component.save()
        _transfer(sample_user, component, team_with_business_plan)
        component.refresh_from_db()
        assert component.contact_profile == default

    def test_an_nda_of_the_old_workspace_is_not_asked_for_in_the_new_one(
        self, sample_user, team_with_business_plan, component, target
    ):
        holder = Component.objects.create(name="legal", team=team_with_business_plan, component_type="document")
        component.visibility = Component.Visibility.GATED
        component.gating_mode = Component.GatingMode.APPROVAL_PLUS_NDA
        component.nda_document = self._document(holder)
        component.save()

        _transfer(sample_user, component, target)

        component.refresh_from_db()
        assert component.team == target
        assert component.nda_document is None
        assert component.gating_mode == Component.GatingMode.APPROVAL_PLUS_NDA

    @pytest.mark.parametrize("used_by", ["workspace", "component"])
    def test_a_component_that_holds_an_nda_in_use_stays(self, sample_user, team_with_business_plan, target, used_by):
        holder = Component.objects.create(name="legal", team=team_with_business_plan, component_type="document")
        nda = self._document(holder)
        if used_by == "workspace":
            team_with_business_plan.branding_info = {"company_nda_document_id": nda.id}
            team_with_business_plan.save()
        else:
            Component.objects.create(
                name="gated",
                team=team_with_business_plan,
                visibility=Component.Visibility.GATED,
                gating_mode=Component.GatingMode.APPROVAL_PLUS_NDA,
                nda_document=nda,
            )

        response = _transfer(sample_user, holder, target)

        assert response.status_code == 403
        assert b"holds an NDA that this workspace uses" in response.content
        holder.refresh_from_db()
        assert holder.team == team_with_business_plan

    def test_its_artifacts_leave_the_old_workspaces_releases(
        self, sample_user, team_with_business_plan, component, target
    ):
        product = Product.objects.create(name="Shop", team=team_with_business_plan)
        other = Component.objects.create(name="staying", team=team_with_business_plan)
        component.products.add(product)
        other.products.add(product)
        moved, kept = self._sbom(component), self._sbom(other)
        release = Release.objects.create(product=product, name="v1", version="1")
        ReleaseArtifact.objects.create(release=release, sbom=moved)
        ReleaseArtifact.objects.create(release=release, sbom=kept)

        response = _transfer(sample_user, component, target)

        assert response.status_code == 302
        assert not ReleaseArtifact.objects.filter(sbom=moved).exists()
        assert list(release.artifacts.values_list("sbom_id", flat=True)) == [kept.id]
        assert SBOM.objects.filter(pk=moved.pk, component=component).exists()

    def test_its_assessments_no_longer_name_the_old_workspaces_releases(
        self, sample_user, team_with_business_plan, component, target
    ):
        product = Product.objects.create(name="Shop", team=team_with_business_plan)
        component.products.add(product)
        sbom = self._sbom(component)
        release = Release.objects.create(product=product, name="Unannounced", version="1")
        ReleaseArtifact.objects.create(release=release, sbom=sbom)
        run = AssessmentRun.objects.create(
            sbom=sbom, plugin_name="ntia", plugin_version="1.0", category="compliance", status="completed"
        )
        run.releases.add(release)

        assert _transfer(sample_user, component, target).status_code == 302

        client = Client()
        setup_authenticated_client_session(client, target, sample_user)
        answer = client.get(f"/api/v1/plugins/assessments/{sbom.id}")
        assert answer.status_code == 200, answer.content
        assert str(run.id) in answer.content.decode()
        assert "Unannounced" not in answer.content.decode()
        assert release.id not in answer.content.decode()

    def test_the_old_workspaces_trusted_publishers_lose_access(
        self, sample_user, team_with_business_plan, component, target
    ):
        binding = OIDCBinding.objects.create(component=component, repository="acme/api")
        bot = provision_bot_user_for_binding(binding)
        binding.bot_user = bot
        binding.save()

        response = _transfer(sample_user, component, target)

        assert response.status_code == 302
        assert not OIDCBinding.objects.filter(component=component).exists()
        assert not Member.objects.filter(user_id=bot.pk).exists()

    def test_the_old_workspaces_reviewers_cannot_write_to_it(
        self, sample_user, team_with_business_plan, component, target
    ):
        submission = VexSubmission.objects.create(
            team=team_with_business_plan,
            component=component,
            kind=VexSubmission.Kind.DECISIONS,
            channel=VexSubmission.Channel.API,
            document=b"{}",
            document_format="decisions",
        )

        _transfer(sample_user, component, target)

        submission.refresh_from_db()
        assert submission.status == VexSubmission.Status.WITHDRAWN
        assert not approve_submission(submission.id, team_id=team_with_business_plan.id, user=sample_user).ok
        client = Client()
        setup_authenticated_client_session(client, target, sample_user)
        listed = client.get(f"/api/v2/vulnerability-scanning/components/{component.id}/vex-submissions")
        assert listed.status_code == 200, listed.content
        assert submission.id not in listed.content.decode()

    def test_an_advisory_keeps_the_name_and_can_still_be_edited(
        self, sample_user, team_with_business_plan, component, target
    ):
        advisory = SecurityAdvisory.objects.create(team=team_with_business_plan, title="Leak in moving")
        row = AdvisoryComponent.objects.create(advisory=advisory, component=component)

        _transfer(sample_user, component, target)

        row.refresh_from_db()
        assert row.component is None
        assert row.component_name == "moving"
        row.save()

    def test_a_name_the_new_workspace_already_uses_is_refused(
        self, sample_user, team_with_business_plan, component, target
    ):
        Component.objects.create(name="moving", team=target)

        response = _transfer(sample_user, component, target)

        assert response.status_code == 403
        assert b"already has a component with this name" in response.content
        component.refresh_from_db()
        assert component.team == team_with_business_plan

    def test_choosing_the_same_workspace_changes_nothing(self, sample_user, team_with_business_plan, component):
        product = Product.objects.create(name="Shop", team=team_with_business_plan)
        component.products.add(product)

        response = _transfer(sample_user, component, team_with_business_plan)

        assert response.status_code == 403
        assert list(component.products.all()) == [product]
