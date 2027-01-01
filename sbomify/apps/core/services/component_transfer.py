"""Moving a component to another workspace: when it may move, and what must stay behind.

A component carries its own artifacts, licenses, suppliers and history with it.
Everything here is about the rows that tie it to the workspace it leaves.
"""

from __future__ import annotations

from django.db.models import Q

from sbomify.apps.core.models import Component, Release, ReleaseArtifact
from sbomify.apps.teams.models import ContactProfile, Workspace


def transfer_refusal(component: Component, target: Workspace) -> str | None:
    """Why ``component`` cannot move to ``target`` as it is, or None when it can."""
    if component.team_id == target.id:
        return "The component is already in this workspace"
    # Public is the one visibility every plan has. Moving must never widen who can read the component.
    if component.visibility != Component.Visibility.PUBLIC and not target.can_be_private():
        return (
            f"The plan of {target.name} has no private components, so this component would become public there. "
            "Upgrade that workspace, or make the component public before you transfer it."
        )
    if Component.objects.filter(team=target, name=component.name).exists():
        return f"{target.name} already has a component with this name. Rename one of them first."

    # An NDA that visitors sign lives in a document component. Its workspace would lose the document.
    company_nda = (component.team.branding_info or {}).get("company_nda_document_id")
    if (company_nda and component.document_set.filter(pk=company_nda).exists()) or Component.objects.filter(
        nda_document__component_id=component.pk
    ).exclude(pk=component.pk).exists():
        return "This component holds an NDA that this workspace uses. Choose another NDA first."
    return None


def leave_workspace(component: Component, target: Workspace) -> tuple[list[str], list[Release]]:
    """Remove the links between ``component`` and the workspace it leaves, before it moves to ``target``.

    Call it inside the transaction that moves the component, and save the
    component afterwards. Returns what was removed, in words for the person who
    moved it, and the releases that lost an artifact.
    """
    from sbomify.apps.compliance.models import OSCALObservation
    from sbomify.apps.plugins.models import AssessmentRunRelease
    from sbomify.apps.security_advisories.models import AdvisoryComponent, AdvisoryProductStatus
    from sbomify.apps.vulnerability_scanning.services.vex_submissions import withdraw_component_submissions

    # Must come before the workspace changes: a product may only hold components of its own workspace.
    component.products.clear()

    pins = ReleaseArtifact.objects.filter(
        Q(sbom__component_id=component.pk)
        | Q(document__component_id=component.pk)
        | Q(remote_artifact__release__subscription__component_id=component.pk)
    )
    releases = list(Release.objects.filter(artifacts__in=pins).select_related("product__team").distinct())
    pins.delete()
    # A queued task also removes these once a pin is gone. Until it ran, the new workspace could read the names.
    AssessmentRunRelease.objects.filter(assessment_run__sbom__component_id=component.pk).delete()

    # The old workspace granted these repositories access. The new one has to grant its own.
    # Each binding's delete signal removes its bot user, membership and tokens.
    publishers = component.oidc_bindings.count()
    component.oidc_bindings.all().delete()

    submissions = withdraw_component_submissions(component)

    # An advisory keeps the component's name, as it does when a component is deleted.
    AdvisoryComponent.objects.filter(component_id=component.pk).update(component=None)
    AdvisoryProductStatus.objects.filter(source_vex__component_id=component.pk).update(source_vex=None)
    OSCALObservation.objects.filter(evidence_document__component_id=component.pk).update(evidence_document=None)

    component.nda_document = None
    if component.contact_profile_id:
        # The profile a new component gets there.
        component.contact_profile = ContactProfile.objects.filter(team=target, is_default=True).first()

    counts = (
        (len(releases), "release"),
        (publishers, "trusted publisher"),
        (submissions, "pending VEX submission"),
    )
    return [f"{count} {name}{'' if count == 1 else 's'}" for count, name in counts if count], releases
