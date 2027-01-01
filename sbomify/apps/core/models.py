from __future__ import annotations

import contextvars
import uuid
from collections.abc import Collection
from datetime import datetime
from typing import Any

from django.contrib.auth.models import AbstractUser
from django.core.exceptions import ValidationError
from django.db import models, transaction
from django.db.models import F, Q, QuerySet
from django.db.models.functions import Lower
from django.utils import timezone
from django.utils.text import slugify

from sbomify.apps.core.utils import generate_id

# Import the original models to create proxy models
from sbomify.apps.sboms.models import (
    Component as SbomComponent,
)
from sbomify.apps.sboms.models import (
    Product as SbomProduct,
)

# Context-var flag to suppress collection versioning signals during bulk operations.
# Uses contextvars (not threading.local) for safety in both sync and async contexts.
_suppress_collection_signals: contextvars.ContextVar[bool] = contextvars.ContextVar(
    "_suppress_collection_signals", default=False
)

# Release constants
LATEST_RELEASE_NAME = "latest"
DEFAULT_LATEST_DESCRIPTION = "Automatically updated release containing the latest artifacts from all components"


class User(AbstractUser):
    """Custom user model."""

    email_verified = models.BooleanField(default=False)
    """Whether the user's email has been verified."""

    newsletter_opt_in = models.BooleanField(
        default=True,
        help_text="Whether the user is subscribed to the sbomify newsletter.",
    )

    deleted_at = models.DateTimeField(
        null=True,
        blank=True,
        help_text="When the user requested account deletion. Non-null means soft-deleted.",
    )

    class Meta:
        db_table = "core_users"
        indexes = [
            models.Index(fields=["date_joined"]),
            models.Index(fields=["last_login"]),
            models.Index(fields=["email_verified"]),
            models.Index(fields=["deleted_at"]),
        ]
        constraints = [
            models.UniqueConstraint(Lower("email"), condition=~Q(email=""), name="core_users_email_ci_unique"),
        ]

    def save(self, *args: Any, **kwargs: Any) -> None:
        # One account per address, compared without case. allauth lowercases
        # the address it looks up and then matches the stored value exactly.
        # Only when the address is written, so the instance never differs from its row.
        update_fields = kwargs.get("update_fields")
        if self.email and (update_fields is None or "email" in update_fields):
            self.email = self.email.lower()
        # email_verified is about the stored address. Whatever replaces it, the
        # Keycloak event poller or allauth's email pages, starts unconfirmed
        # until the next sign-in reads it from the identity provider again.
        # A full save of an unconfirmed flag writes False whatever the stored address was.
        if self.pk and (self.email_verified if update_fields is None else "email" in update_fields):
            stored = type(self).objects.filter(pk=self.pk).values_list("email", flat=True).first()
            if stored is not None and stored.lower() != (self.email or "").lower():
                self.email_verified = False
                if update_fields is not None:
                    kwargs["update_fields"] = {*update_fields, "email_verified"}
        super().save(*args, **kwargs)


# Proxy models for sbom entities - provides clean core app interface
# while keeping data in original sbom tables for backward compatibility


class Product(SbomProduct):
    """Proxy model for sboms.Product - moved to core app for better organization."""

    class Meta:
        proxy = True
        app_label = "core"


class Component(SbomComponent):
    """Proxy model for sboms.Component - moved to core app for better organization.

    Components contain artifacts, which can be either SBOMs or Documents.
    """

    class Meta:
        proxy = True
        app_label = "core"

    def get_latest_sboms_by_format(self) -> dict[Any, Any]:
        """Get the latest artifact for each (format, bom_type).

        Keyed on (format, bom_type) rather than format alone so a CBOM or VEX (which share the
        cyclonedx format) each keep their own latest slot instead of one displacing the other.

        Returns:
            Dict mapping (format, bom_type) tuples to their latest SBOM-table objects.
            Example: {('cyclonedx', 'sbom'): <SBOM>, ('cyclonedx', 'cbom'): <CBOM>, ('spdx', 'sbom'): <SBOM>}
        """
        from django.db.models import Max

        # Latest artifact per (format, bom_type). Keying on bom_type as well as format keeps a
        # newer CBOM or VEX (same cyclonedx format, different bom_type) from displacing the latest
        # real SBOM in the single cyclonedx slot. The key is a (format, bom_type) tuple.
        latest_by_format = self.sbom_set.values("format", "bom_type").annotate(latest_created=Max("created_at"))

        latest_sboms = {}
        for format_info in latest_by_format:
            format_name = format_info["format"]
            bom_type = format_info["bom_type"]
            latest_created = format_info["latest_created"]

            # Get the actual SBOM object for this (format, bom_type) and creation time
            sbom = self.sbom_set.filter(format=format_name, bom_type=bom_type, created_at=latest_created).first()

            if sbom:
                latest_sboms[(format_name, bom_type)] = sbom

        return latest_sboms

    def get_latest_documents_by_type(self) -> dict[str, Any]:
        """Get the latest Document for each document type (FCC, CE, etc.).

        Returns:
            Dict mapping document types to their latest Document objects.
            Example: {'fcc': <Document>, 'ce': <Document>}
        """
        from django.db.models import Max

        from sbomify.apps.documents.models import Document

        # Get the latest created_at for each document type
        latest_by_type = (
            Document.objects.filter(component=self).values("document_type").annotate(latest_created=Max("created_at"))
        )

        latest_documents = {}
        for type_info in latest_by_type:
            doc_type = type_info["document_type"] or "default"  # Handle empty document_type
            latest_created = type_info["latest_created"]

            # Get the actual Document object for this type and creation time
            document = Document.objects.filter(
                component=self,
                document_type=type_info["document_type"],  # Use original value (may be empty string)
                created_at=latest_created,
            ).first()

            if document:
                latest_documents[doc_type] = document

        return latest_documents

    def get_latest_artifacts_by_type(self) -> dict[str, Any]:
        """Get the latest artifacts of each type/format for this component.

        Returns:
            Dict with 'sboms' and 'documents' keys containing the latest artifacts.
            Example: {
                'sboms': {'cyclonedx': <SBOM>, 'spdx': <SBOM>},
                'documents': {'fcc': <Document>, 'ce': <Document>}
            }
        """
        return {"sboms": self.get_latest_sboms_by_format(), "documents": self.get_latest_documents_by_type()}

    def get_all_artifacts(self) -> list[Any]:
        """Get all artifacts (SBOMs and Documents) for this component ordered by creation date.

        Returns:
            A list of all artifacts (both SBOMs and Documents) ordered by most recent first.
        """
        from sbomify.apps.documents.models import Document

        artifacts: list[Any] = []

        # Add all SBOMs
        for sbom in self.sbom_set.all():
            artifacts.append(sbom)

        # Add all Documents
        for document in Document.objects.filter(component=self):
            artifacts.append(document)

        # Sort by created_at descending (most recent first)
        artifacts.sort(key=lambda x: x.created_at, reverse=True)

        return artifacts

    def get_artifacts_by_type(self, artifact_type: str) -> QuerySet[Any]:
        """Get artifacts of a specific type.

        Args:
            artifact_type: Either 'sbom' or 'document'

        Returns:
            QuerySet of artifacts of the specified type.
        """
        if artifact_type.lower() == "sbom":
            return self.sbom_set.order_by("-created_at")
        elif artifact_type.lower() == "document":
            from sbomify.apps.documents.models import Document

            return Document.objects.filter(component=self).order_by("-created_at")
        else:
            raise ValueError("artifact_type must be either 'sbom' or 'document'")

    def get_products(self) -> QuerySet[Product]:
        """Get all products that contain this component.

        Returns:
            QuerySet of Product objects that contain this component.
        """
        # Query through the core.Product proxy explicitly — the reverse
        # `self.products` accessor is declared on sboms.Component and would
        # return sboms.Product instances.
        return Product.objects.filter(components=self).order_by("id").distinct()


# New Release models


class Release(models.Model):
    """Represents a release of a product containing specific artifacts."""

    class Meta:
        db_table = "core_releases"
        unique_together = ("product", "name")
        ordering = [models.F("released_at").desc(nulls_last=True), "-created_at"]
        indexes = [
            models.Index(fields=["product", "-released_at"], name="core_rel_prod_released_idx"),
            models.Index(fields=["is_latest"], name="core_rel_is_latest_idx"),
            models.Index(fields=["is_prerelease"], name="core_rel_is_prerel_idx"),
            models.Index(fields=["product", "is_latest"], name="core_rel_prod_latest_idx"),
            models.Index(fields=["product", "version"], name="core_rel_prod_version_idx"),
        ]
        constraints = [
            # Partial unique constraint: version must be unique per product when not empty
            models.UniqueConstraint(
                fields=["product", "version"],
                condition=~models.Q(version=""),
                name="unique_product_version_when_not_empty",
            )
        ]

    id = models.CharField(max_length=20, primary_key=True, default=generate_id)
    uuid = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    product = models.ForeignKey(Product, on_delete=models.CASCADE, related_name="releases")
    name = models.CharField(max_length=255, help_text="Release name (e.g., 'v1.0.0', 'latest')")
    version = models.CharField(
        max_length=255,
        blank=True,
        default="",
        help_text="Version string (e.g., 'v1.0.0', '1.2.3'). Empty for legacy releases.",
    )
    description = models.TextField(blank=True, help_text="Optional release description")
    created_at = models.DateTimeField(default=timezone.now, help_text="When this release record was created")
    released_at = models.DateTimeField(blank=True, null=True, help_text="When this release became available")
    is_latest = models.BooleanField(
        default=False, help_text="Whether this is the default 'latest' release that auto-updates with new artifacts"
    )
    is_prerelease = models.BooleanField(
        default=False, help_text="Whether this is a pre-release version (alpha, beta, RC, etc.)"
    )

    class CollectionUpdateReason(models.TextChoices):
        INITIAL_RELEASE = "INITIAL_RELEASE"
        VEX_UPDATED = "VEX_UPDATED"
        ARTIFACT_UPDATED = "ARTIFACT_UPDATED"
        ARTIFACT_ADDED = "ARTIFACT_ADDED"
        ARTIFACT_REMOVED = "ARTIFACT_REMOVED"

    # TEA collection versioning — tracks how the artifact set evolves
    collection_version = models.PositiveIntegerField(default=1)
    collection_updated_at = models.DateTimeField(null=True, blank=True)
    collection_update_reason = models.CharField(
        max_length=30,
        choices=CollectionUpdateReason.choices,
        default=CollectionUpdateReason.INITIAL_RELEASE,
    )

    class WithdrawnReason(models.TextChoices):
        DEFECTIVE = "defective", "Defective"
        COMPROMISED = "compromised", "Compromised"
        PUBLISHED_IN_ERROR = "published_in_error", "Published in error"

    class ArchivedReason(models.TextChoices):
        PLAN_LIMIT = "plan_limit", "Plan limit"

    class LifecycleState(models.TextChoices):
        ACTIVE = "active", "Active"
        WITHDRAWN = "withdrawn", "Withdrawn"
        END_OF_LIFE = "end_of_life", "End of life"
        END_OF_SUPPORT = "end_of_support", "End of support"
        SUPERSEDED = "superseded", "Superseded"
        ARCHIVED = "archived", "Archived"

    # Derived from the release's CLE events by recompute_release_lifecycle; never written directly.
    superseded_at = models.DateTimeField(
        null=True, blank=True, help_text="When the earliest drop-in successor took over, derived from CLE events"
    )
    end_of_support = models.DateField(
        null=True, blank=True, help_text="Final end of support across support policies, derived from CLE events"
    )
    end_of_life = models.DateField(null=True, blank=True, help_text="End of life, derived from CLE events")
    # What monitoring reads: the release's own date, else the product's when that
    # date covers every version. Derived by recompute_release_lifecycle.
    effective_end_of_support = models.DateField(
        null=True, blank=True, help_text="End of support that applies: the release's own, else the product's"
    )
    effective_end_of_life = models.DateField(
        null=True, blank=True, help_text="End of life that applies: the release's own, else the product's"
    )
    # Set by a person. CLE has no event for a yanked or archived release.
    withdrawn_at = models.DateTimeField(null=True, blank=True, help_text="When the release was withdrawn")
    withdrawn_reason = models.CharField(
        max_length=30,
        blank=True,
        default="",
        choices=WithdrawnReason.choices,
        help_text="Why the release was withdrawn",
    )
    archived_at = models.DateTimeField(null=True, blank=True, help_text="When the release was archived")
    archived_reason = models.CharField(
        max_length=30,
        blank=True,
        default="",
        choices=ArchivedReason.choices,
        help_text="Why sbomify archived the release; empty when a person did",
    )

    def __str__(self) -> str:
        return f"{self.product.name} - {self.name}"

    @property
    def lifecycle_state(self) -> str:
        """Where the release stands, by the rules of ``release_lifecycle.tracked_releases()``.

        First match wins: withdrawn, end of life, end of support, superseded,
        archived, active. ``latest`` is always active.
        """
        if self.is_latest:
            return self.LifecycleState.ACTIVE
        now = timezone.now()
        today = now.date()
        if self.withdrawn_at is not None:
            return self.LifecycleState.WITHDRAWN
        if self.effective_end_of_life is not None and self.effective_end_of_life < today:
            return self.LifecycleState.END_OF_LIFE
        if self.effective_end_of_support is not None and self.effective_end_of_support < today:
            return self.LifecycleState.END_OF_SUPPORT
        if self.superseded_at is not None and self.superseded_at <= now:
            return self.LifecycleState.SUPERSEDED
        if self.archived_at is not None:
            return self.LifecycleState.ARCHIVED
        return self.LifecycleState.ACTIVE

    @property
    def is_tracked(self) -> bool:
        return self.lifecycle_state == self.LifecycleState.ACTIVE

    @property
    def slug(self) -> str:
        """Generate a URL-safe slug from the release name.

        Note: Computed property - see Product.slug in sboms/models.py for rationale.

        Returns:
            URL-safe slug string derived from the release name.
        """
        return slugify(self.name, allow_unicode=True)

    @staticmethod
    def _as_aware(value: Any) -> Any:
        """Attach the current timezone to a naive datetime.

        ``created_at`` is always aware (it comes from ``timezone.now()``), but
        ``released_at`` arrives from callers: the API accepts an ISO-8601
        string, and one without an offset parses to a naive datetime. Comparing
        the two then raised ``can't compare offset-naive and offset-aware
        datetimes``, which the release endpoints reported to the caller as
        "Internal server error". Reading a bare timestamp as local time is what
        the rest of Django does with one, so it is read that way here.

        Anything that is not a datetime is handed back untouched. A date field
        also accepts a string or an ``F()`` expression, and neither is this
        function's business — the ORM resolves those on the way to the column.
        """
        if isinstance(value, datetime) and timezone.is_naive(value):
            return timezone.make_aware(value)
        return value

    def clean(self) -> None:
        """Ensure only one latest release per product and valid release dates."""
        if self.is_latest:
            # Check if another release is already marked as latest for this product
            existing_latest = Release.objects.filter(product=self.product, is_latest=True).exclude(pk=self.pk)

            if existing_latest.exists():
                raise ValidationError("A product can only have one latest release.")

        # Normalized for the comparison rather than assigned, so ``full_clean()``
        # on its own stays free of side effects; ``save()`` does the writing.
        created_at = self._as_aware(self.created_at)
        released_at = self._as_aware(self.released_at)
        if isinstance(created_at, datetime) and isinstance(released_at, datetime) and released_at < created_at:
            raise ValidationError("Release date cannot be earlier than creation date.")

    def save(self, *args: Any, **kwargs: Any) -> None:
        if not self.created_at:
            self.created_at = timezone.now()

        if self._state.adding and self.released_at is None:
            # Default release date to creation time for new records only
            self.released_at = self.created_at

        self.created_at = self._as_aware(self.created_at)
        self.released_at = self._as_aware(self.released_at)

        self.clean()
        super().save(*args, **kwargs)

    def component_releases(self) -> "models.QuerySet[ComponentRelease]":
        """The component versions this release ships.

        Derived, not stored. The relationship already exists through the SBOM:
        a ReleaseArtifact names an SBOM, and ComponentReleaseArtifact.sbom is
        unique, so each SBOM belongs to exactly one ComponentRelease and the
        join is single-valued. It resolves in one query.

        A stored edge would have to be maintained on every pin and unpin, and
        would go stale the moment one was missed, in exchange for a join the
        database already does. The method exists so callers stop rewriting it,
        not because the edge was missing.
        """
        return ComponentRelease.objects.filter(
            artifacts__sbom__in=ReleaseArtifact.objects.filter(release=self, sbom__isnull=False).values("sbom_id")
        ).distinct()

    def bump_collection_version(self, reason: "Release.CollectionUpdateReason") -> None:
        """Increment the collection version when artifacts change.

        Uses F() expression for an atomic increment, preventing lost updates
        from concurrent artifact uploads.

        Args:
            reason: TEA UpdateReasonType value (e.g., "ARTIFACT_ADDED", "ARTIFACT_REMOVED")
        """
        Release.objects.filter(pk=self.pk).update(
            collection_version=F("collection_version") + 1,
            collection_updated_at=timezone.now(),
            collection_update_reason=reason,
        )
        self.refresh_from_db(fields=["collection_version", "collection_updated_at", "collection_update_reason"])

    @classmethod
    @transaction.atomic
    def get_or_create_latest_release(cls, product: "Product") -> "Release":
        """Get or create the default 'latest' release for a product.

        Atomic: only the call that creates the release fills it from every component, so
        one kept without those pins would never get them.

        Args:
            product: The product to get/create the latest release for

        Returns:
            The latest release for the product
        """
        latest_release, created = cls.objects.get_or_create(
            product=product,
            name=LATEST_RELEASE_NAME,
            defaults={
                "is_latest": True,
                "description": DEFAULT_LATEST_DESCRIPTION,
            },
        )

        if created:
            # If we created a new latest release, refresh its artifacts
            latest_release.refresh_latest_artifacts()

        return latest_release

    @transaction.atomic
    def refresh_latest_artifacts(self, component_ids: Collection[Any] | None = None) -> None:
        """Refresh this release to contain the latest artifacts from all components in the product.

        This method should only be called on releases marked as is_latest=True.
        It replaces all current artifacts with the latest ones from each component.
        With ``component_ids`` only the pins of those components are replaced: each
        pin removed or added has receivers of its own, scan tasks among them.

        Suppresses collection versioning signals during the bulk delete+re-add
        to prevent N*2 version bumps, then bumps once at the end.

        Atomic, like the other pin upkeep the signal handlers call: they log an error and
        go on, so without a savepoint it would roll back the change they react to.
        """
        if not self.is_latest:
            raise ValueError("refresh_latest_artifacts() can only be called on latest releases")

        from sbomify.apps.core.signals import releases_told_together

        stale = self.artifacts.all()
        # Get all components that belong to this product. Query via the
        # core.Component proxy (rather than self.product.components, which
        # returns sboms.Component) so methods like
        # get_latest_sboms_by_format remain accessible.
        components = Component.objects.filter(products=self.product).order_by("id").distinct()
        if component_ids is not None:
            stale = stale.filter(
                Q(sbom__component__in=component_ids)
                | Q(document__component__in=component_ids)
                | Q(remote_artifact__release__subscription__component__in=component_ids)
            )
            components = components.filter(id__in=component_ids)

        token = _suppress_collection_signals.set(True)
        try:
            with releases_told_together():
                # Clear existing artifacts
                stale.delete()

                for component in components:
                    # Add latest artifacts from each component
                    self._add_latest_artifacts_from_component(component)
        finally:
            _suppress_collection_signals.reset(token)

        # Bump once with a semantically accurate reason
        self.bump_collection_version(self.CollectionUpdateReason.ARTIFACT_UPDATED)

    def _add_latest_artifacts_from_component(self, component: Component) -> None:
        """Add the latest artifacts from a component to this release.

        Args:
            component: The component to add artifacts from
        """
        from sbomify.apps.core.services.vex_pins import sync_vex_pins
        from sbomify.apps.sboms.models import SBOM

        if component.component_type == Component.ComponentType.TEA_SUBSCRIPTION:
            from sbomify.apps.tea.pins import head_artifacts, subscription_of

            subscription = subscription_of(component)
            if subscription is not None:
                for remote_artifact in head_artifacts(subscription):
                    ReleaseArtifact.objects.create(release=self, remote_artifact=remote_artifact, auto_pinned=True)
            return

        # Add latest SBOMs by format. VEX is not taken by recency: the newest VEX
        # may be for another version than the newest SBOM, so it is pinned below
        # only when written for a version this release ships.
        latest_sboms = component.get_latest_sboms_by_format()
        for format_name, sbom in latest_sboms.items():
            if sbom.bom_type == SBOM.BomType.VEX.value:
                continue
            ReleaseArtifact.objects.create(release=self, sbom=sbom, auto_pinned=True)
        sync_vex_pins(self, component, bump=False)

        # Add latest Documents by type
        latest_documents = component.get_latest_documents_by_type()
        for doc_type, document in latest_documents.items():
            ReleaseArtifact.objects.create(release=self, document=document, auto_pinned=True)

    @transaction.atomic
    def add_artifact_to_latest_release(self, artifact: Any) -> None:
        """Add or update an artifact in the latest release.

        This method handles adding a new artifact to the latest release,
        replacing any existing artifact of the same type/format from the same component.

        Args:
            artifact: SBOM or Document instance to add
        """
        if not self.is_latest:
            raise ValueError("add_artifact_to_latest_release() can only be called on latest releases")

        from sbomify.apps.core.services.vex_pins import sync_vex_pins
        from sbomify.apps.sboms.models import SBOM

        # Suppress collection signals during delete+create to avoid a double bump
        # (ARTIFACT_REMOVED + ARTIFACT_ADDED). Bump once at the end if an artifact was replaced.
        token = _suppress_collection_signals.set(True)
        replaced = False
        try:
            # Determine if this is an SBOM or Document
            if hasattr(artifact, "format") and artifact.bom_type == SBOM.BomType.VEX.value:
                # A VEX lands here only when written for a version this release
                # ships; otherwise it would speak for a build it never saw.
                replaced = sync_vex_pins(self, artifact.component, bump=False)
            elif hasattr(artifact, "format"):  # SBOM
                # Remove any existing artifact of the same format AND bom_type from the same
                # component. Keying on bom_type keeps a CBOM/VEX (same cyclonedx format) from
                # evicting the component's real SBOM: each bom_type replaces only its own slot.
                deleted, _ = self.artifacts.filter(
                    sbom__component=artifact.component,
                    sbom__format=artifact.format,
                    sbom__bom_type=artifact.bom_type,
                ).delete()
                replaced = deleted > 0

                # Add the new SBOM. Latest-release maintenance is sbomify-managed,
                # so the pin is marked auto — for VEX slots this keeps
                # refresh_vex_pins free to re-point it (there are no true
                # manual pins on latest releases; the API rejects them).
                ReleaseArtifact.objects.create(release=self, sbom=artifact, auto_pinned=True)
                # A new version of the component's SBOM changes which VEX applies.
                replaced = sync_vex_pins(self, artifact.component, bump=False) or replaced

            elif hasattr(artifact, "document_type"):  # Document
                # Remove any existing Document of the same type from the same component
                deleted, _ = self.artifacts.filter(
                    document__component=artifact.component, document__document_type=artifact.document_type
                ).delete()
                replaced = deleted > 0

                # Add the new Document
                ReleaseArtifact.objects.create(release=self, document=artifact, auto_pinned=True)
        finally:
            _suppress_collection_signals.reset(token)

        if replaced:
            self.bump_collection_version(self.CollectionUpdateReason.ARTIFACT_UPDATED)
        elif self.artifacts.count() > 1:
            self.bump_collection_version(self.CollectionUpdateReason.ARTIFACT_ADDED)

    def get_artifacts(self) -> QuerySet[ReleaseArtifact]:
        """Get all artifacts (ReleaseArtifact objects) in this release.

        Returns:
            QuerySet of ReleaseArtifact objects ordered by creation date.
        """
        return self.artifacts.order_by("-created_at")

    def get_sboms(self) -> list[Any]:
        """Get all SBOM objects in this release.

        Returns:
            List of SBOM objects from the release artifacts.
        """
        sbom_artifacts = self.artifacts.filter(sbom__isnull=False).select_related("sbom")
        return [artifact.sbom for artifact in sbom_artifacts]

    def get_documents(self) -> list[Any]:
        """Get all Document objects in this release.

        Returns:
            List of Document objects from the release artifacts.
        """
        document_artifacts = self.artifacts.filter(document__isnull=False).select_related("document")
        return [artifact.document for artifact in document_artifacts]

    def add_sbom(self, sbom: Any) -> None:
        """Add an SBOM to this release.

        Args:
            sbom: SBOM instance to add to the release.
        """
        ReleaseArtifact.objects.create(release=self, sbom=sbom)

    def add_document(self, document: Any) -> None:
        """Add a Document to this release.

        Args:
            document: Document instance to add to the release.
        """
        ReleaseArtifact.objects.create(release=self, document=document)

    def remove_sbom(self, sbom: Any) -> None:
        """Remove an SBOM from this release.

        Args:
            sbom: SBOM instance to remove from the release.
        """
        self.artifacts.filter(sbom=sbom).delete()

    def remove_document(self, document: Any) -> None:
        """Remove a Document from this release.

        Args:
            document: Document instance to remove from the release.
        """
        self.artifacts.filter(document=document).delete()


class ComponentRelease(models.Model):
    """Represents a release of a specific component, tracking build variants via PURL qualifiers.

    Mirrors Release's collection versioning pattern for TEA compliance.
    """

    class Meta:
        db_table = "core_component_releases"
        constraints = [
            models.UniqueConstraint(
                fields=["component", "version", "qualifiers"],
                name="unique_component_version_qualifiers",
            ),
        ]
        indexes = [
            models.Index(fields=["component", "-created_at"], name="core_cr_component_created_idx"),
        ]
        ordering = ["-created_at"]

    id = models.CharField(max_length=20, primary_key=True, default=generate_id, editable=False)
    uuid = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    component = models.ForeignKey("sboms.Component", on_delete=models.CASCADE, related_name="component_releases")
    version = models.CharField(max_length=255, default="")
    qualifiers = models.JSONField(default=dict, blank=True)
    created_at = models.DateTimeField(auto_now_add=True)

    class CollectionUpdateReason(models.TextChoices):
        INITIAL_RELEASE = "INITIAL_RELEASE"
        ARTIFACT_ADDED = "ARTIFACT_ADDED"
        ARTIFACT_UPDATED = "ARTIFACT_UPDATED"
        ARTIFACT_REMOVED = "ARTIFACT_REMOVED"

    collection_version = models.PositiveIntegerField(default=1)
    collection_updated_at = models.DateTimeField(null=True, blank=True)
    collection_update_reason = models.CharField(
        max_length=30,
        choices=CollectionUpdateReason.choices,
        default=CollectionUpdateReason.INITIAL_RELEASE,
    )

    MAX_QUALIFIER_KEYS = 20
    MAX_QUALIFIER_KEY_LEN = 128
    MAX_QUALIFIER_VALUE_LEN = 1024

    def save(self, *args: Any, **kwargs: Any) -> None:
        if self.qualifiers is None:
            self.qualifiers = {}
        if not isinstance(self.qualifiers, dict):
            raise ValidationError("ComponentRelease.qualifiers must be a JSON object (dict).")
        if self.qualifiers:
            from sbomify.apps.core.purl import canonicalize_qualifiers

            # Validate size limits before canonicalization
            if len(self.qualifiers) > self.MAX_QUALIFIER_KEYS:
                raise ValidationError(f"qualifiers cannot have more than {self.MAX_QUALIFIER_KEYS} keys.")
            for k, v in self.qualifiers.items():
                if not isinstance(k, str) or not isinstance(v, str):
                    raise ValidationError("qualifier keys and values must be strings.")
                if len(k) > self.MAX_QUALIFIER_KEY_LEN:
                    raise ValidationError(f"qualifier key exceeds {self.MAX_QUALIFIER_KEY_LEN} characters.")
                if len(v) > self.MAX_QUALIFIER_VALUE_LEN:
                    raise ValidationError(f"qualifier value exceeds {self.MAX_QUALIFIER_VALUE_LEN} characters.")
            self.qualifiers = canonicalize_qualifiers(self.qualifiers)
        super().save(*args, **kwargs)

    def __str__(self) -> str:
        label = f"{self.component.name} v{self.version}"
        if self.qualifiers:
            label += f" ({self.qualifiers})"
        return label

    def product_releases(self) -> "models.QuerySet[Release]":
        """The product releases shipping this component version.

        The mirror of :meth:`Release.component_releases`, derived the same way
        and for the same reason.
        """
        return Release.objects.filter(
            artifacts__sbom__in=ComponentReleaseArtifact.objects.filter(component_release=self).values("sbom_id")
        ).distinct()

    def bump_collection_version(self, reason: "ComponentRelease.CollectionUpdateReason") -> None:
        """Increment the collection version when artifacts change.

        Uses F() expression for an atomic increment, preventing lost updates
        from concurrent artifact uploads.

        Args:
            reason: CollectionUpdateReason value (e.g., ARTIFACT_ADDED, ARTIFACT_REMOVED)
        """
        ComponentRelease.objects.filter(pk=self.pk).update(
            collection_version=F("collection_version") + 1,
            collection_updated_at=timezone.now(),
            collection_update_reason=reason,
        )
        self.refresh_from_db(fields=["collection_version", "collection_updated_at", "collection_update_reason"])


class ComponentReleaseArtifact(models.Model):
    """Links an SBOM artifact to a ComponentRelease.

    Each SBOM maps to exactly one ComponentRelease (determined by component+version+qualifiers),
    so the sbom FK is unique — enforced by the unique_sbom_one_component_release constraint.
    """

    class Meta:
        db_table = "core_component_release_artifacts"
        constraints = [
            models.UniqueConstraint(
                fields=["component_release", "sbom"],
                name="unique_component_release_sbom",
            ),
            models.UniqueConstraint(
                fields=["sbom"],
                name="unique_sbom_one_component_release",
            ),
        ]

    id = models.CharField(max_length=20, primary_key=True, default=generate_id, editable=False)
    component_release = models.ForeignKey(ComponentRelease, on_delete=models.CASCADE, related_name="artifacts")
    sbom = models.ForeignKey("sboms.SBOM", on_delete=models.CASCADE, related_name="component_release_artifacts")
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        return f"ComponentReleaseArtifact {self.pk}"


class ReleaseArtifact(models.Model):
    """Junction table linking releases to specific artifacts (SBOMs, Documents, or remote TEA artifacts)."""

    class Meta:
        db_table = "core_release_artifacts"
        # Ensure an artifact can only be included once per release
        unique_together = [
            ("release", "sbom"),  # An SBOM can only be in a release once
            ("release", "document"),  # A document can only be in a release once
            ("release", "remote_artifact"),  # A remote artifact revision can only be in a release once
        ]
        indexes = [
            models.Index(fields=["release", "-created_at"], name="core_art_rel_created_idx"),
            models.Index(fields=["sbom"], name="core_art_sbom_idx"),
            models.Index(fields=["document"], name="core_art_document_idx"),
            models.Index(fields=["release", "sbom"], name="core_art_rel_sbom_idx"),
            models.Index(fields=["release", "document"], name="core_art_rel_doc_idx"),
        ]

    id = models.CharField(max_length=20, primary_key=True, default=generate_id)
    release = models.ForeignKey(Release, on_delete=models.CASCADE, related_name="artifacts")

    # Exactly one of sbom, document and remote_artifact is set
    sbom = models.ForeignKey(
        "sboms.SBOM",
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        help_text="SBOM artifact included in this release",
    )
    document = models.ForeignKey(
        "documents.Document",
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        help_text="Document artifact included in this release",
    )
    remote_artifact = models.ForeignKey(
        "tea.TeaRemoteArtifact",
        on_delete=models.CASCADE,
        null=True,
        blank=True,
        related_name="pins",
        help_text="Revision of an artifact published on another TEA server, as it was when pinned",
    )

    auto_pinned = models.BooleanField(
        default=False,
        help_text=(
            "Pinned automatically by sbomify (latest-release maintenance, or the "
            "VEX written for the version a release ships). Only auto-pinned VEX "
            "pins are ever re-pointed when a newer VEX for that version appears; "
            "a manually pinned artifact is never replaced automatically."
        ),
    )

    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        if self.sbom:
            return f"{self.release.name} - SBOM: {self.sbom.name}"
        elif self.document:
            return f"{self.release.name} - Document: {self.document.name}"
        elif self.remote_artifact:
            return f"{self.release.name} - Remote artifact: {self.remote_artifact}"
        return f"{self.release.name} - Invalid artifact"

    def clean(self) -> None:
        """Validate that exactly one of sbom, document and remote_artifact is set."""
        given = sum(value is not None for value in (self.sbom_id, self.document_id, self.remote_artifact_id))
        if given == 0:
            raise ValidationError("One of sbom, document and remote_artifact must be specified.")
        if given > 1:
            raise ValidationError("Specify only one of sbom, document and remote_artifact for an artifact.")

    def save(self, *args: Any, **kwargs: Any) -> None:
        self.clean()
        super().save(*args, **kwargs)

    @property
    def artifact_type(self) -> str:
        """Return the type of artifact ('sbom', 'document' or 'remote')."""
        if self.sbom:
            return "sbom"
        elif self.document:
            return "document"
        elif self.remote_artifact:
            return "remote"
        return "unknown"

    @property
    def artifact_name(self) -> str:
        """Return the name of the artifact."""
        if self.sbom:
            return self.sbom.name
        elif self.document:
            return self.document.name
        elif self.remote_artifact:
            return self.remote_artifact.name or self.remote_artifact.uuid
        return "Unknown"

    @property
    def component(self) -> Any | None:
        """Return the component that this artifact belongs to."""
        if self.sbom:
            return self.sbom.component
        elif self.document:
            return self.document.component
        elif self.remote_artifact:
            return self.remote_artifact.release.subscription.component
        return None


class ReleaseLink(models.Model):
    """A release that includes another product's release.

    A product built on another product, such as an application and the toolchain
    it downloads at run time, cannot list that product's components as its own:
    a release only holds artifacts. A link records the dependency at the release
    level instead, so the release shows what it ships with and its aggregate SBOM
    carries the linked release's SBOMs.
    """

    class Meta:
        db_table = "core_release_links"
        ordering = ["created_at"]
        constraints = [
            models.UniqueConstraint(fields=["release", "linked_release"], name="unique_release_link"),
            models.CheckConstraint(
                condition=~models.Q(release=models.F("linked_release")),
                name="release_link_not_self",
            ),
        ]

    id = models.CharField(max_length=20, primary_key=True, default=generate_id, editable=False)
    release = models.ForeignKey(Release, on_delete=models.CASCADE, related_name="links")
    linked_release = models.ForeignKey(Release, on_delete=models.CASCADE, related_name="linked_from")
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        return f"{self.release_id} -> {self.linked_release_id}"


class ReleaseSupersessionQuerySet(models.QuerySet["ReleaseSupersession"]):
    def live(self) -> ReleaseSupersessionQuerySet:
        return self.filter(withdrawn_at__isnull=True)


class ReleaseSupersession(models.Model):
    """One edge of a product's supersession graph: ``from_release`` is superseded by ``to_release``.

    A release can have many successors and many predecessors. 1.2.1 can be
    replaced by 1.2.2 on its own line while 2.0 starts a new one, and two
    releases can be replaced by one. Each successor is its own row, and
    ``drop_in`` says whether it replaces the release (which then retires) or
    starts a new line (both stay monitored).

    sbomify never infers an edge: a person or an API caller asserts each one.
    ``successor_label`` is what they named, so a successor outside sbomify, or
    one deleted later, stays readable. Each edge is published as the
    predecessor's ``supersededBy`` CLE event; withdrawing that event withdraws
    the edge. Rows are never deleted while their predecessor exists.
    """

    class Meta:
        db_table = "core_release_supersessions"
        ordering = ["created_at"]
        constraints = [
            models.CheckConstraint(
                condition=~models.Q(from_release=models.F("to_release")),
                name="release_supersession_not_self",
            ),
            models.UniqueConstraint(
                fields=["from_release", "successor_label"],
                condition=models.Q(withdrawn_at__isnull=True),
                name="unique_live_release_supersession",
            ),
        ]

    id = models.CharField(max_length=20, primary_key=True, default=generate_id, editable=False)
    from_release = models.ForeignKey(Release, on_delete=models.CASCADE, related_name="successor_edges")
    to_release = models.ForeignKey(
        Release,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="predecessor_edges",
        help_text="The successor in the same product, if sbomify has it",
    )
    successor_label = models.CharField(max_length=255, help_text="The successor's version as asserted")
    drop_in = models.BooleanField(
        default=False,
        help_text="Whether the successor replaces this release, so this release stops being monitored",
    )
    reason = models.TextField(blank=True, default="")
    effective = models.DateTimeField(help_text="When the successor takes over")
    actor = models.ForeignKey("core.User", on_delete=models.SET_NULL, null=True, blank=True, related_name="+")
    cle_event = models.OneToOneField(
        "sboms.ReleaseCLEEvent",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="supersession",
        help_text="The supersededBy CLE event this edge is published as",
    )
    withdrawn_at = models.DateTimeField(
        null=True, blank=True, help_text="When the edge was withdrawn; empty while live"
    )
    created_at = models.DateTimeField(auto_now_add=True)

    objects = ReleaseSupersessionQuerySet.as_manager()

    def __str__(self) -> str:
        return f"{self.from_release_id} -> {self.to_release_id or self.successor_label}"


class Installation(models.Model):
    """The one row identifying this sbomify installation.

    Generated by migration so every deployment carries its own id from the
    start. Support asks for it, and every PostHog event carries it so events
    from one self-hosted instance can be told apart from another's.
    """

    SINGLETON_ID = 1

    id = models.PositiveSmallIntegerField(primary_key=True, default=SINGLETON_ID, editable=False)
    installation_id = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        db_table = "core_installation"
        constraints = [
            models.CheckConstraint(condition=Q(id=1), name="core_installation_singleton"),
        ]

    def __str__(self) -> str:
        return str(self.installation_id)

    @classmethod
    def get(cls) -> Installation:
        """Return the installation row, creating it if the migration's row is gone."""
        installation, _ = cls.objects.get_or_create(id=cls.SINGLETON_ID)
        return installation
