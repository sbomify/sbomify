from __future__ import annotations

import uuid
from typing import Any

from django.apps import apps
from django.contrib.postgres.fields import ArrayField
from django.contrib.postgres.indexes import OpClass
from django.core.exceptions import ValidationError
from django.core.validators import URLValidator
from django.db import models
from django.db.models import F
from django.utils.text import slugify

from sbomify.apps.core.utils import generate_id, humanize_token
from sbomify.apps.teams.models import Workspace

# LEGACY MODELS - kept here primarily for data persistence.
# Note: While the goal is to move logic to the core app, some domain properties
# (e.g., visibility, access control) currently reside here during migration.
# Exercise caution when adding new business logic.


def check_identifier_collision(
    team: Workspace, identifier_type: str, value: str, exclude_model: str, exclude_pk: str | None = None
) -> None:
    """Check if an identifier would collide with existing product identifiers.

    Only checks the OTHER model for cross-model collisions. Same-model uniqueness
    is enforced by database unique_together constraints.

    Args:
        team: The team to check within
        identifier_type: The type of identifier (e.g., 'sku', 'purl')
        value: The identifier value
        exclude_model: The model being saved (skipped from collision check)
        exclude_pk: Reserved for future use (not applied in cross-model checks)

    Raises:
        ValidationError: If a collision is detected with the other model
    """
    if exclude_model != "product":
        # Check ProductIdentifier for cross-model collision
        if ProductIdentifier.objects.filter(
            team=team,
            identifier_type=identifier_type,
            value=value,
        ).exists():
            raise ValidationError(
                f"An identifier of type '{identifier_type}' with value '{value}' "
                "already exists for a product in this workspace."
            )


class Product(models.Model):
    """Legacy Product model for data persistence only."""

    class Meta:
        db_table = apps.get_app_config("sboms").label + "_products"
        unique_together = ("team", "name")
        ordering = ["name"]
        indexes = [
            models.Index(fields=["is_public"]),
            models.Index(fields=["team", "created_at"]),
            models.Index(fields=["team", "is_public"]),
        ]

    id = models.CharField(max_length=20, primary_key=True, default=generate_id)
    uuid = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    team = models.ForeignKey(Workspace, on_delete=models.CASCADE, db_column="workspace_id")
    name = models.CharField(max_length=255, blank=False)
    description = models.TextField(blank=True, help_text="Optional product description")
    created_at = models.DateTimeField(auto_now_add=True)
    is_public = models.BooleanField(default=False)

    # Lifecycle event fields (aligned with Common Lifecycle Enumeration)
    release_date = models.DateField(blank=True, null=True, help_text="Release date of the product")
    end_of_support = models.DateField(
        blank=True, null=True, help_text="Date when bugfixes stop (security-only after this)"
    )
    end_of_life = models.DateField(blank=True, null=True, help_text="Date when all support ends")

    # Workspace-defined string key/value pairs (see core/custom_metadata.py)
    custom_metadata = models.JSONField(
        default=dict, blank=True, help_text="Free-form string key/value pairs defined by the workspace"
    )

    def __str__(self) -> str:
        return f"{self.name}(Team ID: {self.team_id})"

    @property
    def slug(self) -> str:
        """Generate a URL-safe slug from the product name.

        Note: This is computed on each access rather than cached because:
        1. Caching could return stale values if name changes
        2. slugify() overhead is minimal for typical usage
        3. For high-traffic scenarios, consider adding a database slug field

        Returns:
            URL-safe slug string derived from the product name.
        """
        return slugify(self.name, allow_unicode=True)


# =============================================================================
# CLE (Common Lifecycle Enumeration) — ECMA-428
#
# CLE provides a standardized event stream for lifecycle events. Per the TEA
# spec, CLE is optional and can be applied at 4 levels: Product, Component,
# Product Release (Release), and Component Release.
#
# Each level has its own SupportDefinition + Event model pair to keep FKs
# explicit and avoid nullable FK confusion.
# =============================================================================


class CLEEventType(models.TextChoices):
    """Shared event types across all CLE levels (ECMA-428 §5)."""

    RELEASED = "released", "Released"
    END_OF_DEVELOPMENT = "endOfDevelopment", "End of Development"
    END_OF_SUPPORT = "endOfSupport", "End of Support"
    END_OF_LIFE = "endOfLife", "End of Life"
    END_OF_DISTRIBUTION = "endOfDistribution", "End of Distribution"
    END_OF_MARKETING = "endOfMarketing", "End of Marketing"
    SUPERSEDED_BY = "supersededBy", "Superseded By"
    COMPONENT_RENAMED = "componentRenamed", "Component Renamed"
    WITHDRAWN = "withdrawn", "Withdrawn"


class BaseCLESupportDefinition(models.Model):
    """Abstract base for CLE support definitions (ECMA-428 §6)."""

    class Meta:
        abstract = True

    support_id = models.CharField(max_length=255)
    description = models.TextField()
    url = models.URLField(max_length=500, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)


class BaseCLEEvent(models.Model):
    """Abstract base for CLE events (ECMA-428 §5).

    All event fields from the spec are included. Subclasses add the FK
    to the specific entity (product, component, release, component release).
    """

    class Meta:
        abstract = True

    event_id = models.PositiveIntegerField()
    event_type = models.CharField(max_length=30, choices=CLEEventType.choices)
    effective = models.DateTimeField()
    published = models.DateTimeField(auto_now_add=True)
    version = models.CharField(max_length=255, blank=True, default="")
    versions = models.JSONField(default=list, blank=True)
    support_id = models.CharField(max_length=255, blank=True, default="")
    license = models.CharField(max_length=255, blank=True, default="")
    superseded_by_version = models.CharField(max_length=255, blank=True, default="")
    identifiers = models.JSONField(default=list, blank=True)
    withdrawn_event_id = models.PositiveIntegerField(null=True, blank=True)
    reason = models.TextField(blank=True, default="")
    description = models.TextField(blank=True, default="")
    references = models.JSONField(default=list, blank=True)


# --- Product-level CLE ---


class ProductCLESupportDefinition(BaseCLESupportDefinition):
    """Support definitions for a product."""

    class Meta:
        db_table = apps.get_app_config("sboms").label + "_product_cle_support_definitions"
        unique_together = ("product", "support_id")

    product = models.ForeignKey(Product, on_delete=models.CASCADE, related_name="cle_support_definitions")

    def __str__(self) -> str:
        return f"{self.support_id} ({self.product.name})"


class ProductCLEEvent(BaseCLEEvent):
    """Lifecycle events for a product."""

    # Keep EventType as alias for backward compatibility with existing code
    EventType = CLEEventType

    class Meta:
        db_table = apps.get_app_config("sboms").label + "_product_cle_events"
        unique_together = ("product", "event_id")
        ordering = ["-event_id"]

    product = models.ForeignKey(Product, on_delete=models.CASCADE, related_name="cle_events")

    def __str__(self) -> str:
        return f"Event {self.event_id}: {self.get_event_type_display()} ({self.product.name})"


# --- Component-level CLE ---


class ComponentCLESupportDefinition(BaseCLESupportDefinition):
    """Support definitions for a component."""

    class Meta:
        db_table = apps.get_app_config("sboms").label + "_component_cle_support_definitions"
        unique_together = ("component", "support_id")

    component = models.ForeignKey("Component", on_delete=models.CASCADE, related_name="cle_support_definitions")

    def __str__(self) -> str:
        return f"{self.support_id} ({self.component.name})"


class ComponentCLEEvent(BaseCLEEvent):
    """Lifecycle events for a component."""

    EventType = CLEEventType

    class Meta:
        db_table = apps.get_app_config("sboms").label + "_component_cle_events"
        unique_together = ("component", "event_id")
        ordering = ["-event_id"]

    component = models.ForeignKey("Component", on_delete=models.CASCADE, related_name="cle_events")

    def __str__(self) -> str:
        return f"Event {self.event_id}: {self.get_event_type_display()} ({self.component.name})"


# --- Release-level CLE (Product Release) ---


class ReleaseCLESupportDefinition(BaseCLESupportDefinition):
    """Support definitions for a product release."""

    class Meta:
        db_table = apps.get_app_config("sboms").label + "_release_cle_support_definitions"
        unique_together = ("release", "support_id")

    release = models.ForeignKey("core.Release", on_delete=models.CASCADE, related_name="cle_support_definitions")

    def __str__(self) -> str:
        return f"{self.support_id} ({self.release.name})"


class ReleaseCLEEvent(BaseCLEEvent):
    """Lifecycle events for a product release."""

    EventType = CLEEventType

    class Meta:
        db_table = apps.get_app_config("sboms").label + "_release_cle_events"
        unique_together = ("release", "event_id")
        ordering = ["-event_id"]

    release = models.ForeignKey("core.Release", on_delete=models.CASCADE, related_name="cle_events")

    def __str__(self) -> str:
        return f"Event {self.event_id}: {self.get_event_type_display()} ({self.release.name})"


# --- ComponentRelease-level CLE ---


class ComponentReleaseCLESupportDefinition(BaseCLESupportDefinition):
    """Support definitions for a component release."""

    class Meta:
        db_table = apps.get_app_config("sboms").label + "_component_release_cle_support_definitions"
        unique_together = ("component_release", "support_id")

    component_release = models.ForeignKey(
        "core.ComponentRelease", on_delete=models.CASCADE, related_name="cle_support_definitions"
    )

    def __str__(self) -> str:
        return f"{self.support_id} ({self.component_release})"


class ComponentReleaseCLEEvent(BaseCLEEvent):
    """Lifecycle events for a component release."""

    EventType = CLEEventType

    class Meta:
        db_table = apps.get_app_config("sboms").label + "_component_release_cle_events"
        unique_together = ("component_release", "event_id")
        ordering = ["-event_id"]

    component_release = models.ForeignKey("core.ComponentRelease", on_delete=models.CASCADE, related_name="cle_events")

    def __str__(self) -> str:
        return f"Event {self.event_id}: {self.get_event_type_display()} ({self.component_release})"


class ProductIdentifier(models.Model):
    """Model to store various product identifiers like GTIN, SKU, MPN, etc."""

    class IdentifierType(models.TextChoices):
        """Types of product identifiers."""

        GTIN_12 = "gtin_12", "GTIN-12 (UPC-A)"
        GTIN_13 = "gtin_13", "GTIN-13 (EAN-13)"
        GTIN_14 = "gtin_14", "GTIN-14 / ITF-14"
        GTIN_8 = "gtin_8", "GTIN-8"
        SKU = "sku", "SKU"
        MPN = "mpn", "MPN"
        ASIN = "asin", "ASIN"
        GS1_GPC_BRICK = "gs1_gpc_brick", "GS1 GPC Brick code"
        CPE = "cpe", "CPE"
        PURL = "purl", "PURL"

    class Meta:
        db_table = apps.get_app_config("sboms").label + "_product_identifiers"
        unique_together = ("team", "identifier_type", "value")
        ordering = ["identifier_type", "value"]

    id = models.CharField(max_length=20, primary_key=True, default=generate_id)
    product = models.ForeignKey(Product, on_delete=models.CASCADE, related_name="identifiers")
    team = models.ForeignKey(Workspace, on_delete=models.CASCADE, db_column="workspace_id")
    identifier_type = models.CharField(
        max_length=20, choices=IdentifierType.choices, help_text="Type of product identifier"
    )
    value = models.CharField(max_length=255, help_text="The identifier value")
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        return f"{self.get_identifier_type_display()}: {self.value}"

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Override save to ensure team consistency with product and check for collisions."""
        if self.product_id:
            self.team = self.product.team
        # Check for cross-model identifier collisions
        check_identifier_collision(
            team=self.team,
            identifier_type=self.identifier_type,
            value=self.value,
            exclude_model="product",
            exclude_pk=self.pk,
        )
        super().save(*args, **kwargs)


class ProductLink(models.Model):
    """Model to store various product links like website, support, documentation, etc."""

    class LinkType(models.TextChoices):
        """Types of product links."""

        WEBSITE = "website", "Website"
        SUPPORT = "support", "Support"
        DOCUMENTATION = "documentation", "Documentation"
        REPOSITORY = "repository", "Repository"
        CHANGELOG = "changelog", "Changelog"
        RELEASE_NOTES = "release_notes", "Release Notes"
        SECURITY = "security", "Security"
        ISSUE_TRACKER = "issue_tracker", "Issue Tracker"
        DOWNLOAD = "download", "Download"
        CHAT = "chat", "Chat/Community"
        SOCIAL = "social", "Social Media"
        OTHER = "other", "Other"

    class Meta:
        db_table = apps.get_app_config("sboms").label + "_product_links"
        ordering = ["link_type", "title"]

    id = models.CharField(max_length=20, primary_key=True, default=generate_id)
    product = models.ForeignKey(Product, on_delete=models.CASCADE, related_name="links")
    team = models.ForeignKey(Workspace, on_delete=models.CASCADE, db_column="workspace_id")
    link_type = models.CharField(max_length=20, choices=LinkType.choices, help_text="Type of product link")
    title = models.CharField(max_length=255, help_text="Display title for the link")
    url = models.URLField(max_length=500, help_text="The URL", validators=[URLValidator()])
    description = models.TextField(blank=True, help_text="Optional description of the link")
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        return f"{self.get_link_type_display()}: {self.title}"

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Override save to ensure team consistency with product."""
        if self.product_id:
            self.team = self.product.team
        super().save(*args, **kwargs)


class ComponentSupplierContact(models.Model):
    """Contact information for component suppliers."""

    class Meta:
        db_table = apps.get_app_config("sboms").label + "_component_supplier_contacts"
        unique_together = ("component", "name", "email")
        ordering = ["order", "name"]

    id = models.CharField(max_length=20, primary_key=True, default=generate_id)
    component = models.ForeignKey("Component", on_delete=models.CASCADE, related_name="supplier_contacts")
    name = models.CharField(max_length=255, help_text="The name of the contact")
    email = models.EmailField(blank=True, null=True, help_text="The email address of the contact")
    phone = models.CharField(max_length=50, blank=True, null=True, help_text="The phone number of the contact")
    bom_ref = models.CharField(
        max_length=255, blank=True, null=True, help_text="BOM reference identifier for CycloneDX"
    )
    order = models.PositiveIntegerField(default=0, help_text="Order of the contact in the list")
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        return f"{self.name} ({self.component.name})"


class ComponentAuthor(models.Model):
    """Author/contributor information for components."""

    class Meta:
        db_table = apps.get_app_config("sboms").label + "_component_authors"
        unique_together = ("component", "name", "email")
        ordering = ["order", "name"]

    id = models.CharField(max_length=20, primary_key=True, default=generate_id)
    component = models.ForeignKey("Component", on_delete=models.CASCADE, related_name="authors")
    name = models.CharField(max_length=255, help_text="The name of the author")
    email = models.EmailField(blank=True, null=True, help_text="The email address of the author")
    phone = models.CharField(max_length=50, blank=True, null=True, help_text="The phone number of the author")
    bom_ref = models.CharField(
        max_length=255, blank=True, null=True, help_text="BOM reference identifier for CycloneDX"
    )
    order = models.PositiveIntegerField(default=0, help_text="Order of the author in the list")
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        return f"{self.name} ({self.component.name})"


class ComponentLicense(models.Model):
    """License information for components."""

    class LicenseType(models.TextChoices):
        SPDX = "spdx", "SPDX License"
        CUSTOM = "custom", "Custom License"
        EXPRESSION = "expression", "License Expression"

    class Meta:
        db_table = apps.get_app_config("sboms").label + "_component_licenses"
        ordering = ["order", "license_id"]

    id = models.CharField(max_length=20, primary_key=True, default=generate_id)
    component = models.ForeignKey("Component", on_delete=models.CASCADE, related_name="licenses")
    license_type = models.CharField(max_length=10, choices=LicenseType.choices, help_text="Type of license")

    # For SPDX licenses and expressions
    license_id = models.CharField(max_length=255, blank=True, null=True, help_text="SPDX license ID or expression")

    # For custom licenses
    license_name = models.CharField(max_length=255, blank=True, null=True, help_text="Custom license name")
    license_url = models.URLField(blank=True, null=True, help_text="Custom license URL")
    license_text = models.TextField(blank=True, null=True, help_text="Custom license text")

    # Common fields
    bom_ref = models.CharField(
        max_length=255, blank=True, null=True, help_text="BOM reference identifier for CycloneDX"
    )
    order = models.PositiveIntegerField(default=0, help_text="Order of the license in the list")
    created_at = models.DateTimeField(auto_now_add=True)

    def __str__(self) -> str:
        if self.license_type == self.LicenseType.SPDX:
            return f"{self.license_id} ({self.component.name})"
        elif self.license_type == self.LicenseType.CUSTOM:
            return f"{self.license_name} ({self.component.name})"
        else:  # expression
            return f"{self.license_id} ({self.component.name})"

    def to_dict(self) -> str | dict[str, str | None]:
        """Convert license to dictionary format for API responses."""
        if self.license_type == self.LicenseType.SPDX:
            return self.license_id or ""
        elif self.license_type == self.LicenseType.EXPRESSION:
            return self.license_id or ""
        else:  # custom
            result: dict[str, str | None] = {"name": self.license_name}
            if self.license_url:
                result["url"] = self.license_url
            if self.license_text:
                result["text"] = self.license_text
            return result


class Component(models.Model):
    """Legacy Component model for data persistence only.

    Represents a component which can be of different types such as BOM or Document.
    All business logic has been moved to core app with proxy models.
    """

    class ComponentType(models.TextChoices):
        """Enumeration of available component types.

        BOM: Components containing BOM artifacts (SBOMs, VEX, CBOM, etc.).
             The bom_type field on the SBOM model distinguishes artifact types.
        DOCUMENT: Components containing document artifacts (NDAs, policies, etc.).
        TEA_SUBSCRIPTION: A component published on another TEA server. It holds no
             artifacts of its own; sbomify keeps that server's metadata and checks it.
        """

        BOM = "bom", "xBOM"
        DOCUMENT = "document", "Document"
        TEA_SUBSCRIPTION = "tea_subscription", "TEA subscription"

    class Visibility(models.TextChoices):
        """Component visibility levels."""

        PUBLIC = "public", "Public"
        PRIVATE = "private", "Private"
        GATED = "gated", "Gated"

    class GatingMode(models.TextChoices):
        """Gating mode for gated components."""

        APPROVAL_ONLY = "approval_only", "Approval Only"
        APPROVAL_PLUS_NDA = "approval_plus_nda", "Approval + NDA"

    class Meta:
        db_table = apps.get_app_config("sboms").label + "_components"
        unique_together = ("team", "name")
        ordering = ["name"]
        indexes = [
            models.Index(fields=["visibility"]),
            models.Index(fields=["team", "created_at"]),
            models.Index(fields=["team", "visibility"]),
            models.Index(fields=["component_type"]),
        ]

    id = models.CharField(max_length=20, primary_key=True, default=generate_id)
    uuid = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    team = models.ForeignKey(Workspace, on_delete=models.CASCADE, db_column="workspace_id")
    contact_profile = models.ForeignKey(
        "teams.ContactProfile",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="components",
        help_text="Workspace contact profile linked to this component",
    )
    name = models.CharField(max_length=255, blank=False)
    component_type = models.CharField(
        max_length=20,
        choices=ComponentType.choices,
        default=ComponentType.BOM,
        help_text="Type of component (xBOM, Document, TEA subscription)",
    )
    created_at = models.DateTimeField(auto_now_add=True)
    visibility = models.CharField(
        max_length=20,
        choices=Visibility.choices,
        default=Visibility.PRIVATE,
        help_text="Component visibility level",
    )
    gating_mode = models.CharField(
        max_length=20,
        choices=GatingMode.choices,
        null=True,
        blank=True,
        help_text="Gating mode for gated components (only applies when visibility=gated)",
    )
    sbom_freshness_days = models.PositiveIntegerField(
        null=True,
        blank=True,
        help_text=(
            "Overrides the workspace freshness window for this component. Empty inherits the workspace setting."
        ),
    )
    nda_document = models.ForeignKey(
        "documents.Document",
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name="component_ndas",
        help_text="Component-specific NDA document (if null and gating_mode=approval_plus_nda, uses company-wide NDA)",
    )
    is_global = models.BooleanField(
        default=False,
        help_text=(
            "Workspace-scoped component: not attached to any product. "
            "Only DOCUMENT components may be global; setting this clears "
            "any existing product attachments on save."
        ),
    )

    # Native fields for contact information (migrated from JSONField)
    supplier_name = models.CharField(max_length=255, blank=True, null=True, help_text="The name of the supplier")
    supplier_url = models.JSONField(default=list, blank=True, help_text="List of supplier URLs")
    supplier_address = models.TextField(blank=True, null=True, help_text="The address of the supplier")
    lifecycle_phase = models.CharField(
        max_length=20,
        choices=[
            ("design", "Design"),
            ("pre-build", "Pre-Build"),
            ("build", "Build"),
            ("post-build", "Post-Build"),
            ("operations", "Operations"),
            ("discovery", "Discovery"),
            ("decommission", "Decommission"),
        ],
        blank=True,
        null=True,
        help_text="The lifecycle phase of the component",
    )

    # Lifecycle event fields (aligned with Common Lifecycle Enumeration)
    release_date = models.DateField(blank=True, null=True, help_text="Release date of the component")
    end_of_support = models.DateField(
        blank=True, null=True, help_text="Date when bugfixes stop (security-only after this)"
    )
    end_of_life = models.DateField(blank=True, null=True, help_text="Date when all support ends")

    vcs_url = models.URLField(
        max_length=500,
        blank=True,
        default="",
        help_text="Source control repository the component is built from",
    )

    # Keep the original metadata field for backward compatibility and migration
    metadata = models.JSONField(default=dict, blank=True)
    # Workspace-defined string key/value pairs (see core/custom_metadata.py)
    custom_metadata = models.JSONField(
        default=dict, blank=True, help_text="Free-form string key/value pairs defined by the workspace"
    )
    products = models.ManyToManyField(Product, through="sboms.ProductComponent", related_name="components")

    def __str__(self) -> str:
        return f"{self.name}"

    def clean(self) -> None:
        """Validate model fields.

        This is called explicitly via full_clean() in forms/serializers.
        Not called automatically in save() to avoid breaking bulk operations and migrations.
        """
        super().clean()

        # gating_mode can only be set when visibility is gated
        if self.visibility != self.Visibility.GATED and self.gating_mode:
            raise ValidationError({"gating_mode": "gating_mode can only be set when visibility is gated"})

        # nda_document can only be set when gating_mode is approval_plus_nda
        if self.gating_mode != self.GatingMode.APPROVAL_PLUS_NDA and self.nda_document_id:
            raise ValidationError(
                {"nda_document": "nda_document can only be set when gating_mode is approval_plus_nda"}
            )

        # is_global is only meaningful for DOCUMENT components — BOM components must
        # attach to at least one product. The API layer enforces this too (see
        # core/apis.py create/patch handlers), but having it in clean() means any
        # form/serializer that calls full_clean() catches it without re-implementing
        # the rule.
        if self.is_global and self.component_type != self.ComponentType.DOCUMENT:
            raise ValidationError(
                {"is_global": "Only document components can be marked as workspace-wide (is_global=True)."}
            )

    def save(self, *args: Any, **kwargs: Any) -> None:
        """Override save to auto-clear invalid field combinations.

        Instead of raising validation errors, we auto-clear fields when parent
        conditions change. This provides better UX and prevents invalid states.

        Note: This does NOT call full_clean() to avoid:
        - Breaking bulk operations (update(), bulk_create(), bulk_update())
        - Breaking migrations that create Component objects
        - Causing N+1 queries from unique constraint validation
        - Breaking existing tests

        Validation should be done explicitly via full_clean() in forms/serializers/APIs.

        FOOT-GUN: ``Component.objects.filter(...).update(is_global=True)`` and
        ``Component.objects.bulk_update([c], ['is_global'])`` BYPASS this
        method entirely (this is Django's documented behaviour for the bulk
        operations listed above). If you flip ``is_global`` via either of
        those code paths you MUST also call ``component.products.clear()``
        explicitly, otherwise the workspace-scope invariant breaks
        silently. There are no such call sites in the codebase today;
        ``sboms/tests/test_product_component_tenancy.py::test_queryset_update_bypasses_save_invariant``
        pins the bypass so a future fix is flagged for review.
        """
        # Auto-clear gating_mode if visibility is not gated
        if self.visibility != self.Visibility.GATED:
            if self.gating_mode:
                self.gating_mode = None
            if self.nda_document_id:
                self.nda_document = None
        # Auto-clear nda_document if gating_mode is not approval_plus_nda
        elif self.gating_mode != self.GatingMode.APPROVAL_PLUS_NDA:
            if self.nda_document_id:
                self.nda_document = None

        # Track whether is_global flipped to True so we can detach products
        # AFTER the row is saved (M2M ops need a PK). Previously every
        # caller (API, view, scope toggle) had to remember to call
        # `component.products.clear()` themselves — the rule lived in four
        # places, and the audit found two of them lacked test coverage.
        # Centralising here means a future writer can't forget.
        should_clear_products = bool(self.is_global and self.pk)

        super().save(*args, **kwargs)

        if should_clear_products:
            self.products.clear()

    @property
    def slug(self) -> str:
        """Generate a URL-safe slug from the component name without database access."""
        return slugify(self.name, allow_unicode=True)

    @property
    def latest_sbom(self) -> "SBOM | None":
        """Get the latest SBOM (bom_type='sbom') for this component.

        Returns:
            The most recent SBOM object or None if no SBOMs exist.
            Only returns actual SBOMs, not VEX/CBOM/other BOM types.
        """
        return self.sbom_set.filter(bom_type=SBOM.BomType.SBOM).order_by("-created_at").first()

    @property
    def latest_bom_artifact(self) -> "SBOM | None":
        """Get the latest BOM artifact of any type for this component.

        Returns:
            The most recent BOM artifact (SBOM, VEX, CBOM, etc.) or None.
        """
        return self.sbom_set.order_by("-created_at").first()

    @property
    def public_access_allowed(self) -> bool:
        """Check if public access is allowed for this component.

        Gated components are publicly viewable (accessible via public URL)
        but downloads require access approval.

        Returns:
            True if the component visibility is public or gated, False otherwise.
        """
        return self.visibility in (self.Visibility.PUBLIC, self.Visibility.GATED)

    @property
    def is_gated(self) -> bool:
        """Check if component is gated.

        Returns:
            True if visibility is gated, False otherwise.
        """
        return self.visibility == self.Visibility.GATED

    @property
    def is_visible_to_guest_members(self) -> bool:
        """Check if component is visible to guest members.

        Guest members can see public and gated components, but not private.

        Returns:
            True if visible to guest members, False otherwise.
        """
        return self.visibility in (self.Visibility.PUBLIC, self.Visibility.GATED)

    def requires_nda(self) -> bool:
        """Check if component requires NDA signing.

        Returns:
            True if gating_mode is approval_plus_nda, False otherwise.
        """
        return self.gating_mode == self.GatingMode.APPROVAL_PLUS_NDA

    def get_nda_document(self) -> Any:
        """Get the NDA document for this component.

        Returns component-specific NDA if set, otherwise company-wide NDA from team.

        Returns:
            Document instance or None if no NDA exists.
        """
        if self.nda_document_id:
            return self.nda_document

        from sbomify.apps.documents.models import Document

        company_nda_id = self.team.branding_info.get("company_nda_document_id")
        if company_nda_id:
            try:
                return Document.objects.get(id=company_nda_id)
            except Document.DoesNotExist:
                # Document was deleted or ID is invalid, return None
                pass

        return None

    def get_company_nda_document(self) -> Any:
        """Get the company-wide NDA document from team.

        Returns:
            Document instance or None if no company-wide NDA exists.
        """
        from sbomify.apps.documents.models import Document

        company_nda_id = self.team.branding_info.get("company_nda_document_id")
        if company_nda_id:
            try:
                return Document.objects.get(id=company_nda_id)
            except Document.DoesNotExist:
                # Document was deleted or ID is invalid, return None
                pass

        return None

    def can_be_accessed_by(self, user: Any, team: Workspace | None = None) -> bool:
        """Check if component can be accessed by user.

        DEPRECATED: Use check_component_access() from core.services.access_control instead.
        This method is kept for backward compatibility but will be removed in a future version.

        Args:
            user: User instance to check access for
            team: Optional team instance (uses self.team if not provided)

        Returns:
            True if user can access, False otherwise.
        """
        if not team:
            team = self.team

        # Use centralized access control logic
        from sbomify.apps.core.services.access_control import _check_gated_access

        if self.visibility == self.Visibility.PUBLIC:
            return True

        if self.visibility == self.Visibility.GATED:
            if not user or not user.is_authenticated:
                return False
            has_access, _ = _check_gated_access(user, team)
            return bool(has_access)

        if self.visibility == self.Visibility.PRIVATE:
            if not user or not user.is_authenticated:
                return False
            # Private components are internal: any internal role may read them.
            # Bound to the tier rather than repeating ("owner", "admin"), which
            # is how this copy and check_component_access could have disagreed
            # about the same rule after a role was added.
            from sbomify.apps.core.authz import READ_INTERNAL
            from sbomify.apps.teams.models import Member

            try:
                member = Member.objects.get(team=team, user=user)
                return member.role in READ_INTERNAL
            except Member.DoesNotExist:
                return False

        return False

    def user_has_gated_access(self, user: Any, team: Workspace | None = None) -> bool:
        """Check if user has gated access to this component.

        DEPRECATED: Use check_component_access() from core.services.access_control instead.
        This method is kept for backward compatibility but will be removed in a future version.

        Args:
            user: User instance to check access for
            team: Optional team instance (uses self.team if not provided)

        Returns:
            True if user has gated access, False otherwise.
        """
        if not team:
            team = self.team

        if not user or not user.is_authenticated:
            return False

        # Use centralized access control logic
        from sbomify.apps.core.services.access_control import _check_gated_access

        has_access, _ = _check_gated_access(user, team)
        return bool(has_access)


class ProductComponent(models.Model):
    """Direct Product↔Component link replacing the Product → Project → Component chain."""

    class Meta:
        db_table = apps.get_app_config("sboms").label + "_products_components"
        constraints = [
            models.UniqueConstraint(fields=["product", "component"], name="sboms_productcomponent_unique"),
        ]

    id = models.CharField(max_length=20, primary_key=True, default=generate_id)
    product = models.ForeignKey(Product, on_delete=models.CASCADE)
    component = models.ForeignKey(Component, on_delete=models.CASCADE)
    created_at = models.DateTimeField(auto_now_add=True)

    def clean(self) -> None:
        """Reject any row that would link a Product and a Component owned by
        different teams. Complements the ``reject_cross_tenant_product_component_links``
        ``m2m_changed`` receiver in ``core/signals.py`` — that one fires for
        ``Component.products.add(...)`` / ``Product.components.add(...)``;
        this guards direct ``ProductComponent.objects.create(...)`` and
        ``.save()``.
        """
        super().clean()
        if self.product_id and self.component_id and self.product.team_id != self.component.team_id:
            raise ValidationError(
                {
                    "component": (
                        f"Cross-tenant ProductComponent rejected: product team="
                        f"{self.product.team_id}, component team={self.component.team_id}"
                    )
                }
            )

    def save(self, *args: Any, **kwargs: Any) -> None:
        # Run validation on every persistence path. ``objects.create()`` /
        # ``.save()`` do not call ``full_clean()`` automatically — without
        # this override a caller could insert a cross-tenant row directly
        # (the m2m_changed signal in core/signals.py only covers ``.add()``).
        self.full_clean()
        super().save(*args, **kwargs)

    def __str__(self) -> str:
        return f"{self.product_id} - {self.component_id}"


class SBOM(models.Model):
    """Represents a BOM artifact associated with a component (ADR-006).

    This is a generalized BOM artifact table that stores SBOMs, VEX documents, CBOMs,
    and other CycloneDX-supported BOM types. The ``bom_type`` field serves as the
    discriminator to distinguish between artifact types.

    BOMs are versioned artifacts that can be in various formats (SPDX, CycloneDX, etc.).

    License Data Handling Note (2025-05-29):
    Previously, this model included `licenses` (JSONField) and `packages_licenses` (JSONField)
    to store parsed and categorized license information. This approach had limitations,
    especially with complex SPDX license expressions and custom licenses, leading to
    potential inaccuracies.

    These fields have been removed as part of a transition towards a more robust system
    for license data management. The future direction is to accurately store and process
    standardized license expressions (e.g., SPDX license expressions like "MIT OR Apache-2.0")
    as directly declared in the SBOM, rather than attempting to parse and pre-categorize them.
    This change aims to improve accuracy and adherence to SBOM format specifications.
    The related statistics and detailed license breakdowns on the frontend have also been
    temporarily removed pending this new implementation.

    NTIA Compliance Note (2026-01):
    NTIA compliance checking has been migrated to the plugin-based assessment framework
    (ADR-003). Results are now stored in AssessmentRun records via the plugins app.
    Use the `assessment_runs` related manager to query NTIA compliance results.
    """

    class BomType(models.TextChoices):
        """Type of Bill of Materials. See ADR-006."""

        SBOM = "sbom", "SBOM"
        CBOM = "cbom", "CBOM"
        AIBOM = "aibom", "AI BOM"
        HBOM = "hbom", "HBOM"
        VEX = "vex", "VEX"
        SAASBOM = "saasbom", "SaaSBOM"
        OBOM = "obom", "OBOM"
        MBOM = "mbom", "MBOM"

    class Meta:
        db_table = apps.get_app_config("sboms").label + "_sboms"
        ordering = ["-created_at"]
        indexes = [
            models.Index(fields=["created_at"]),
            models.Index(fields=["component", "created_at"]),
            models.Index(fields=["bom_type", "created_at"]),
        ]
        constraints = [
            models.UniqueConstraint(
                fields=["component", "version", "format", "qualifiers", "bom_type"],
                name="sboms_sbom_unique_component_version_format_qualifiers_bom_type",
                # VEX is re-issued continuously against the same release and carries no meaningful
                # version (Dependency-Track does not persist BOMs, so it cannot version its exports).
                # Exempt it from uniqueness: multiple VEX rows coexist and the latest is by created_at.
                condition=~models.Q(bom_type="vex"),
            ),
        ]

    id = models.CharField(max_length=20, primary_key=True, default=generate_id)
    uuid = models.UUIDField(default=uuid.uuid4, unique=True, editable=False)
    name = models.CharField(max_length=255, blank=False)  # qualified sbom name like com.github.sbomify/backend
    version = models.CharField(max_length=255, default="")
    qualifiers = models.JSONField(
        default=dict,
        blank=True,
        help_text="PURL qualifiers distinguishing build variants (e.g., arch, distro). Canonicalized on save.",
    )
    format = models.CharField(max_length=255, default="spdx")  # spdx, cyclonedx, etc
    format_version = models.CharField(max_length=20, default="")
    sbom_filename = models.CharField(max_length=255, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    # Where the sbom came from (file-upload, api, github-action, etc)
    source = models.CharField(max_length=255, null=True)
    sha256_hash = models.CharField(
        max_length=64,
        blank=True,
        null=True,
        help_text="SHA-256 hash of the SBOM file content",
    )
    signature_url = models.URLField(
        max_length=500,
        blank=True,
        null=True,
        help_text="URL to a detached cryptographic signature for this SBOM",
    )
    signature_blob_key = models.CharField(
        max_length=255,
        blank=True,
        null=True,
        help_text="S3 object key for the stored cryptographic signature",
    )
    signature_type = models.CharField(
        max_length=50,
        blank=True,
        null=True,
        help_text="Signature format: cosign-bundle, pgp-detached, pkcs7",
    )
    provenance_blob_key = models.CharField(
        max_length=255,
        blank=True,
        null=True,
        help_text="S3 object key for the stored in-toto DSSE provenance envelope",
    )
    component = models.ForeignKey(Component, on_delete=models.CASCADE)
    bom_type = models.CharField(
        max_length=20,
        choices=BomType.choices,
        default=BomType.SBOM,
        help_text="Type of BOM artifact. See ADR-006.",
    )
    has_crypto_assets = models.BooleanField(
        null=True,
        default=None,
        help_text=(
            "Whether the document contains cryptographic-asset components, computed at upload. "
            "None means unknown (rows predating the field); crypto-gated assessments run for "
            "True and None, and skip dispatch for False."
        ),
    )
    packages_indexed = models.BooleanField(
        null=True,
        default=None,
        help_text="Package index state: None not indexed, True indexed, False could not be read.",
    )

    def save(self, *args: Any, **kwargs: Any) -> None:
        qualifiers = self.qualifiers
        if qualifiers is None:
            qualifiers = {}
        if not isinstance(qualifiers, dict):
            raise ValidationError("SBOM.qualifiers must be a JSON object (dict).")
        if qualifiers:
            from sbomify.apps.core.purl import canonicalize_qualifiers

            qualifiers = canonicalize_qualifiers(qualifiers)
        self.qualifiers = qualifiers
        super().save(*args, **kwargs)

    def __str__(self) -> str:
        return self.name

    @property
    def public_access_allowed(self) -> bool:
        """Check if public access is allowed for this SBOM.

        Returns:
            True if the component visibility is public, False otherwise.
        """
        return self.component.visibility == Component.Visibility.PUBLIC

    @property
    def source_display(self) -> str:
        """Return a user-friendly display name for the source.

        Returns:
            A human-readable string representing the SBOM source.
        """
        source_display_map = {
            "api": "API",
            "manual_upload": "Manual Upload",
            "sbomify-triage": "sbomify Triage",
            "dependency-track": "Dependency Track",
        }
        # An unmapped source is still written by some integration, so it is
        # worded rather than printed: "seed_demo_data" reads as a bug on a page.
        return source_display_map.get(self.source or "") or humanize_token(self.source, default="Unknown")


class ArtifactPackage(models.Model):
    """One package an SBOM declares, so a workspace can be searched by package.

    Derived, never the source of truth: the stored artifact is (ADR-004), and
    ``package_index`` writes these rows from it and can rebuild them. Rows exist
    only for the artifacts a search can return, each component's newest SBOM per
    format and every SBOM a release pins, so the table follows what ships rather
    than every upload.

    No database constraints on the two keys, as on the finding rows: creating
    one locks the table it points at against writes, which an install that is
    always receiving uploads may not grant a migration. Every delete of an SBOM
    or a workspace goes through the ORM, which cascades.
    """

    class Meta:
        db_table = apps.get_app_config("sboms").label + "_artifact_packages"
        indexes = [
            # Prefix search within one workspace. The database collation is not
            # C, so LIKE 'name%' can use a btree only through the pattern opclass.
            models.Index(
                F("workspace"),
                OpClass(F("match_name"), name="varchar_pattern_ops"),
                name="sboms_artpkg_ws_name_idx",
            ),
        ]

    sbom = models.ForeignKey(SBOM, on_delete=models.CASCADE, related_name="indexed_packages", db_constraint=False)
    # Copied from sbom.component.team so the search index can lead with it.
    # Searches still filter on the component's own workspace, the authority.
    workspace = models.ForeignKey(
        Workspace, on_delete=models.CASCADE, related_name="+", db_index=False, db_constraint=False
    )
    name = models.CharField(max_length=512)
    version = models.CharField(max_length=255, blank=True)
    purl = models.CharField(max_length=1024, blank=True)
    # The purl's type, namespace and name, lower case: the identity a search
    # matches on. match_name is the declared name when there is no purl.
    ecosystem = models.CharField(max_length=64, blank=True)
    namespace = models.CharField(max_length=255, blank=True)
    match_name = models.CharField(max_length=512)
    licenses = ArrayField(models.CharField(max_length=255), default=list, blank=True)

    def __str__(self) -> str:
        return f"{self.name} {self.version} in {self.sbom_id}"
