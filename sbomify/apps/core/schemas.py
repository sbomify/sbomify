from __future__ import annotations

from datetime import date, datetime
from enum import Enum
from typing import Annotated, Any, Literal, Optional

from pydantic import BaseModel, Field, StrictBool, StringConstraints, model_validator

from sbomify.apps.core.custom_metadata import CustomMetadata
from sbomify.apps.teams.schemas import ContactProfileSchema


class ErrorCode(str, Enum):
    """Structured error codes for API responses"""

    # Authentication errors
    UNAUTHORIZED = "UNAUTHORIZED"
    FORBIDDEN = "FORBIDDEN"
    # Frozen, code and prose alike. A v1 response is a contract down to its
    # strings: a client may branch on this value or match on the ``detail``
    # beside it, so both keep their team wording until a v2 serves the new
    # names. Same for TEAM_NOT_FOUND and TEAM_MISMATCH.
    NO_CURRENT_TEAM = "NO_CURRENT_TEAM"

    # Validation errors
    VALIDATION_ERROR = "VALIDATION_ERROR"
    DUPLICATE_NAME = "DUPLICATE_NAME"
    DUPLICATE_ARTIFACT = "DUPLICATE_ARTIFACT"
    INVALID_DATA = "INVALID_DATA"
    BAD_REQUEST = "BAD_REQUEST"

    # Billing errors
    BILLING_LIMIT_EXCEEDED = "BILLING_LIMIT_EXCEEDED"
    NO_BILLING_PLAN = "NO_BILLING_PLAN"
    INVALID_BILLING_PLAN = "INVALID_BILLING_PLAN"

    # Resource errors
    NOT_FOUND = "NOT_FOUND"
    TEAM_NOT_FOUND = "TEAM_NOT_FOUND"
    ITEM_NOT_FOUND = "ITEM_NOT_FOUND"
    PRODUCT_NOT_FOUND = "PRODUCT_NOT_FOUND"
    COMPONENT_NOT_FOUND = "COMPONENT_NOT_FOUND"
    RELEASE_NOT_FOUND = "RELEASE_NOT_FOUND"
    COMPONENT_RELEASE_NOT_FOUND = "COMPONENT_RELEASE_NOT_FOUND"

    # Permission errors
    TEAM_MISMATCH = "TEAM_MISMATCH"
    RELEASE_MODIFICATION_NOT_ALLOWED = "RELEASE_MODIFICATION_NOT_ALLOWED"
    RELEASE_DELETION_NOT_ALLOWED = "RELEASE_DELETION_NOT_ALLOWED"

    # Conflict errors
    CONFLICT = "CONFLICT"

    # Rate limiting
    TOO_MANY_REQUESTS = "TOO_MANY_REQUESTS"

    # General errors
    INTERNAL_ERROR = "INTERNAL_ERROR"
    SERVICE_UNAVAILABLE = "SERVICE_UNAVAILABLE"
    UNKNOWN_ERROR = "UNKNOWN_ERROR"


# The code a client reads when a view returns an error without naming one.
# Keyed on status because that is the one thing every error response carries,
# and applied by ``UTCZRenderer`` so a view that names its own code still wins.
DEFAULT_ERROR_CODE_BY_STATUS: dict[int, ErrorCode] = {
    400: ErrorCode.BAD_REQUEST,
    401: ErrorCode.UNAUTHORIZED,
    403: ErrorCode.FORBIDDEN,
    404: ErrorCode.NOT_FOUND,
    409: ErrorCode.CONFLICT,
    422: ErrorCode.VALIDATION_ERROR,
    429: ErrorCode.TOO_MANY_REQUESTS,
    500: ErrorCode.INTERNAL_ERROR,
    503: ErrorCode.SERVICE_UNAVAILABLE,
}


class ErrorResponse(BaseModel):
    detail: str
    error_code: Optional[ErrorCode] = None
    # Optional per-field validation errors. Shape matches Django's
    # `ValidationError.message_dict`: `{"<field-name>": ["<msg1>", "<msg2>"]}`.
    # Without declaring this here, django-ninja silently strips the `errors`
    # key from the response body (it serializes against the OpenAPI schema),
    # so clients can't tell whether a 400 was a missing field, duplicate
    # name, invalid choice, etc. See issue #952 for the full rationale.
    errors: Optional[dict[str, list[str]]] = None

    class Config:
        use_enum_values = True


# Component type choices matching the model
class ComponentType(str, Enum):
    """Available component types."""

    DOCUMENT = "document"
    BOM = "bom"
    TEA_SUBSCRIPTION = "tea_subscription"


# Product identifier types matching the model
class ProductIdentifierType(str, Enum):
    """Types of product identifiers."""

    GTIN_12 = "gtin_12"
    GTIN_13 = "gtin_13"
    GTIN_14 = "gtin_14"
    GTIN_8 = "gtin_8"
    SKU = "sku"
    MPN = "mpn"
    ASIN = "asin"
    GS1_GPC_BRICK = "gs1_gpc_brick"
    CPE = "cpe"
    PURL = "purl"


class ProductIdentifierSchema(BaseModel):
    """Schema for product identifier responses."""

    id: str
    identifier_type: ProductIdentifierType
    value: str
    created_at: datetime


class _PURLNormalizationMixin(BaseModel):
    """Normalises PURL identifiers and rejects malformed CPEs.

    Without the CPE branch a typo persists as a free string, and the assessment
    plugins only check that an identifier is present, so nothing downstream ever
    catches it.
    """

    identifier_type: ProductIdentifierType
    value: str

    @model_validator(mode="after")
    def validate_purl(self) -> _PURLNormalizationMixin:
        if self.identifier_type == "purl":
            from sbomify.apps.core.purl import strip_purl_version

            self.value = strip_purl_version(self.value)
        elif self.identifier_type == "cpe":
            from sbomify.apps.core.cpe import CPEValidationError, validate_cpe

            try:
                self.value = validate_cpe(self.value)
            except CPEValidationError as exc:
                raise ValueError(str(exc)) from exc
        return self


class ProductIdentifierCreateSchema(_PURLNormalizationMixin):
    """Schema for creating a new product identifier."""

    identifier_type: ProductIdentifierType
    value: str = Field(..., max_length=255, min_length=1)


class ProductIdentifierUpdateSchema(_PURLNormalizationMixin):
    """Schema for updating a product identifier."""

    identifier_type: ProductIdentifierType
    value: str = Field(..., max_length=255, min_length=1)


class ProductIdentifierBulkUpdateSchema(BaseModel):
    """Schema for bulk updating product identifiers."""

    identifiers: list[ProductIdentifierCreateSchema]


# Product link types matching the model
class ProductLinkType(str, Enum):
    """Types of product links."""

    WEBSITE = "website"
    SUPPORT = "support"
    DOCUMENTATION = "documentation"
    REPOSITORY = "repository"
    CHANGELOG = "changelog"
    RELEASE_NOTES = "release_notes"
    SECURITY = "security"
    ISSUE_TRACKER = "issue_tracker"
    DOWNLOAD = "download"
    CHAT = "chat"
    SOCIAL = "social"
    OTHER = "other"


class ProductLinkSchema(BaseModel):
    """Schema for product link responses."""

    id: str
    link_type: ProductLinkType
    title: str
    url: str
    description: str
    created_at: datetime


class ProductLinkCreateSchema(BaseModel):
    """Schema for creating a new product link."""

    link_type: ProductLinkType
    title: str = Field(..., max_length=255, min_length=1)
    url: str = Field(..., max_length=500, min_length=1)
    description: str = Field(default="", max_length=1000)


class ProductLinkUpdateSchema(BaseModel):
    """Schema for updating a product link."""

    link_type: ProductLinkType
    title: str = Field(..., max_length=255, min_length=1)
    url: str = Field(..., max_length=500, min_length=1)
    description: str = Field(default="", max_length=1000)


class ProductLinkBulkUpdateSchema(BaseModel):
    """Schema for bulk updating product links."""

    links: list[ProductLinkCreateSchema]


# Product/Component schemas moved from sboms
class ProductCreateSchema(BaseModel):
    """Schema for creating a new Product."""

    name: str = Field(..., max_length=255, min_length=1)
    description: str = Field(default="", max_length=1000)


class ProductUpdateSchema(BaseModel):
    """Schema for updating a Product."""

    name: str = Field(..., max_length=255, min_length=1)
    description: str = Field(default="", max_length=1000)
    is_public: bool

    # Lifecycle event fields (aligned with Common Lifecycle Enumeration)
    release_date: date | None = None
    end_of_support: date | None = None
    end_of_life: date | None = None

    # Omitted means "leave as is", so clients predating the field keep their pairs.
    custom_metadata: CustomMetadata | None = Field(
        default=None, description="String key/value pairs. Replaces the whole set when sent."
    )


class ProductPatchSchema(BaseModel):
    """Schema for partially updating a Product using PATCH."""

    name: str | None = Field(None, max_length=255, min_length=1)
    description: str | None = Field(None, max_length=1000)
    is_public: bool | None = None
    component_ids: list[str] | None = None

    # Lifecycle event fields (aligned with Common Lifecycle Enumeration)
    release_date: date | None = None
    end_of_support: date | None = None
    end_of_life: date | None = None

    custom_metadata: CustomMetadata | None = Field(
        default=None, description="String key/value pairs. Replaces the whole set when sent."
    )


class ProductResponseSchema(BaseModel):
    """Schema for Product API responses."""

    id: str
    name: str
    description: str
    team_id: str
    created_at: datetime
    is_public: bool
    component_count: int | None = None
    components: list["ComponentSummarySchema"] | None = None
    identifiers: list[ProductIdentifierSchema] | None = None
    links: list[ProductLinkSchema] | None = None

    # Lifecycle event fields (aligned with Common Lifecycle Enumeration)
    release_date: date | None = None
    end_of_support: date | None = None
    end_of_life: date | None = None

    custom_metadata: dict[str, str] = Field(default_factory=dict, description="String key/value pairs")


class ComponentSummarySchema(BaseModel):
    """Summary schema for components when included in other responses."""

    id: str
    name: str
    visibility: str  # Required field - replaces is_public
    is_global: bool
    component_type: ComponentType
    component_type_display: str


class ComponentCreateSchema(BaseModel):
    """Schema for creating a new Component."""

    name: str = Field(..., max_length=255, min_length=1)
    component_type: ComponentType = ComponentType.BOM
    metadata: dict[str, Any] = Field(default_factory=dict)
    is_global: bool = False


class ComponentUpdateSchema(BaseModel):
    """Schema for updating a Component using PUT (full update)."""

    name: str = Field(..., max_length=255, min_length=1)
    component_type: ComponentType = ComponentType.BOM
    is_public: bool | None = None  # Legacy field - will be migrated to visibility
    visibility: ComponentVisibility | None = None  # New field
    gating_mode: ComponentGatingMode | None = None
    nda_document_id: str | None = None
    # is_global defaults to None so existing clients that omit it do not overwrite scope
    is_global: bool
    metadata: dict[str, Any] = Field(default_factory=dict)
    # Omitted means "leave as is", so clients predating the field keep their pairs.
    custom_metadata: CustomMetadata | None = Field(
        default=None, description="String key/value pairs. Replaces the whole set when sent."
    )


class ComponentVisibility(str, Enum):
    """Component visibility levels."""

    PUBLIC = "public"
    PRIVATE = "private"
    GATED = "gated"


class ComponentGatingMode(str, Enum):
    """Gating mode for gated components."""

    APPROVAL_ONLY = "approval_only"
    APPROVAL_PLUS_NDA = "approval_plus_nda"


class ComponentPatchSchema(BaseModel):
    """Schema for partially updating a Component using PATCH."""

    name: str | None = Field(None, max_length=255, min_length=1)
    component_type: ComponentType | None = None
    is_public: bool | None = None  # Legacy field - will be migrated to visibility
    visibility: ComponentVisibility | None = None
    gating_mode: ComponentGatingMode | None = None
    nda_document_id: str | None = None
    is_global: bool | None = None
    metadata: dict[str, Any] | None = None
    custom_metadata: CustomMetadata | None = Field(
        default=None, description="String key/value pairs. Replaces the whole set when sent."
    )


class ComponentResponseSchema(BaseModel):
    """Schema for Component API responses."""

    id: str
    name: str
    team_id: str
    created_at: datetime
    visibility: str  # Required field - replaces is_public
    gating_mode: str | None = None
    nda_document_id: str | None = None
    is_global: bool
    component_type: ComponentType
    component_type_display: str | None = None
    metadata: dict[str, Any]
    custom_metadata: dict[str, str] = Field(default_factory=dict, description="String key/value pairs")
    sbom_count: int | None = None
    document_count: int | None = None
    # Always None: freshness was removed and the field stays for the frozen response contract.
    freshness: dict[str, Any] | None = None


class ProductComponentLinkSchema(BaseModel):
    """Schema for linking/unlinking components to/from products."""

    component_ids: list[str]


# Additional schemas for core functionality
class DashboardSBOMUploadInfo(BaseModel):
    component_name: str
    sbom_name: str
    sbom_version: str | None = None
    created_at: datetime


class DashboardStatsResponse(BaseModel):
    total_products: int
    total_components: int
    latest_uploads: list[DashboardSBOMUploadInfo]


class UserItemsResponse(BaseModel):
    team_key: str
    team_name: str
    item_key: str
    item_name: str


class ItemTypes(str, Enum):
    """Types of items in the system."""

    component = "component"
    product = "product"


class PaginationMeta(BaseModel):
    """Pagination metadata for list responses."""

    total: int = Field(..., description="Total number of items")
    page: int = Field(..., description="Current page number (1-based)")
    page_size: int = Field(..., description="Number of items per page")
    total_pages: int = Field(..., description="Total number of pages")
    has_previous: bool = Field(..., description="Whether there is a previous page")
    has_next: bool = Field(..., description="Whether there is a next page")


class PaginatedProductsResponse(BaseModel):
    """Paginated response for products list."""

    items: list[ProductResponseSchema]
    pagination: PaginationMeta


class PaginatedProductIdentifiersResponse(BaseModel):
    """Paginated response for product identifiers list."""

    items: list[ProductIdentifierSchema]
    pagination: PaginationMeta


class PaginatedProductLinksResponse(BaseModel):
    """Paginated response for product links list."""

    items: list[ProductLinkSchema]
    pagination: PaginationMeta


class PaginatedComponentsResponse(BaseModel):
    """Paginated response for components list."""

    items: list[ComponentResponseSchema]
    pagination: PaginationMeta


class SBOMWithReleasesSchema(BaseModel):
    """Schema for SBOM with releases information."""

    sbom: dict[str, Any] = Field(..., description="SBOM information")
    has_vulnerabilities_report: bool
    releases: list[ReleaseReferenceSchema]


class PaginatedSBOMsResponse(BaseModel):
    """Paginated response for component SBOMs list."""

    items: list[SBOMWithReleasesSchema]
    pagination: PaginationMeta


class PaginatedReleasesResponse(BaseModel):
    """Paginated response for releases list."""

    items: list[ReleaseResponseSchema]
    pagination: PaginationMeta


class ReleaseArtifactSchema(BaseModel):
    """Schema for release artifact responses."""

    id: str
    artifact_type: str = Field(..., description="Type of artifact: 'sbom' or 'document'")
    artifact_name: str = Field(..., description="Name of the artifact")
    component_id: str
    component_name: str
    created_at: str
    sbom_id: str | None = Field(None, description="ID of the SBOM artifact (only for sbom type)")
    document_id: str | None = Field(None, description="ID of the Document artifact (only for document type)")
    sbom_format: str | None = None
    sbom_format_version: str | None = None
    sbom_version: str | None = None
    bom_type: str | None = Field(None, description="BOM type of an sbom artifact: 'sbom', 'vex', 'cbom', ...")
    document_type: str | None = None
    document_version: str | None = None
    component_slug: str | None = None


class AvailableArtifactSchema(BaseModel):
    """Schema for available artifact responses."""

    id: str
    artifact_type: str = Field(..., description="Type of artifact: 'sbom' or 'document'")
    name: str
    component: dict[str, str] = Field(..., description="Component information with id and name")
    format: str | None = None
    format_version: str | None = None
    version: str | None = None
    bom_type: str | None = Field(None, description="BOM type of an sbom artifact: 'sbom', 'vex', 'cbom', ...")
    document_type: str | None = None
    created_at: str


class PaginatedReleaseArtifactsResponse(BaseModel):
    """Paginated response for release artifacts list."""

    items: list[ReleaseArtifactSchema | AvailableArtifactSchema]
    pagination: PaginationMeta


class ReleaseReferenceSchema(BaseModel):
    """Schema for release references in document/SBOM responses."""

    id: str
    name: str
    description: str | None = None
    is_prerelease: bool
    is_latest: bool
    product_id: str
    product_name: str
    is_public: bool


class PaginatedDocumentReleasesResponse(BaseModel):
    """Paginated response for document releases list."""

    items: list[ReleaseReferenceSchema]
    pagination: PaginationMeta


class PaginatedSBOMReleasesResponse(BaseModel):
    """Paginated response for SBOM releases list."""

    items: list[ReleaseReferenceSchema]
    pagination: PaginationMeta


class DocumentWithReleasesSchema(BaseModel):
    """Schema for document with releases information."""

    document: dict[str, Any] = Field(..., description="Document information")
    releases: list[ReleaseReferenceSchema]


class PaginatedDocumentsResponse(BaseModel):
    """Paginated response for component documents list."""

    items: list[DocumentWithReleasesSchema]
    pagination: PaginationMeta


class CopyComponentMetadataRequest(BaseModel):
    """Schema for copying metadata from one component to another."""

    source_component_id: str
    target_component_id: str


class ContactInfo(BaseModel):
    """Basic contact information schema."""

    name: str | None = None
    email: str | None = None
    phone: str | None = None


class SupplierInfo(BaseModel):
    """Supplier information schema."""

    name: str | None = None
    url: list[str] | None = None
    address: str | None = None
    contacts: list[ContactInfo] = Field(default_factory=list)


class ComponentMetadataCore(BaseModel):
    """Core component metadata schema without SBOM-specific dependencies."""

    id: str
    name: str
    supplier: SupplierInfo = Field(default_factory=SupplierInfo)
    manufacturer: SupplierInfo = Field(default_factory=SupplierInfo)
    authors: list[ContactInfo] = Field(default_factory=list)
    licenses: list[str] = Field(default_factory=list)
    lifecycle_phase: str | None = None
    contact_profile_id: str | None = None
    contact_profile: ContactProfileSchema | None = None
    uses_custom_contact: bool = True


class ComponentMetadataUpdateCore(BaseModel):
    """Core schema for updating component metadata."""

    contact_profile_id: str | None = None
    supplier: SupplierInfo | None = None
    authors: list[ContactInfo] | None = None
    licenses: list[str] | None = None
    lifecycle_phase: str | None = None


class ComponentMetadataPatchCore(BaseModel):
    """Core schema for partially updating component metadata using PATCH."""

    contact_profile_id: str | None = None
    supplier: SupplierInfo | None = None
    authors: list[ContactInfo] | None = None
    licenses: list[str] | None = None
    lifecycle_phase: str | None = None


# Release schemas
class ArtifactSBOMSchema(BaseModel):
    """Schema for SBOM artifacts in release responses."""

    id: str
    name: str
    format: str
    format_version: str
    version: str | None
    created_at: datetime
    component: dict[str, str]  # {"id": str, "name": str}


class ArtifactDocumentSchema(BaseModel):
    """Schema for Document artifacts in release responses."""

    id: str
    name: str
    document_type: str
    version: str | None
    created_at: datetime
    component: dict[str, str]  # {"id": str, "name": str}


class ReleaseArtifactDetailSchema(BaseModel):
    """Schema for release artifacts in detailed responses."""

    id: str
    sbom: ArtifactSBOMSchema | None = None
    document: ArtifactDocumentSchema | None = None


class SupersedesItem(BaseModel):
    """A release of the same product that the new release supersedes, named by ID or by version."""

    release_id: str | None = None
    version: str | None = Field(
        default=None, max_length=255, description="The superseded release's version, or its name if it has none"
    )
    drop_in: bool = Field(
        default=True,
        description=(
            "The new release replaces this one, which stops being monitored. "
            "False records an upgrade path to a new line and keeps this release monitored."
        ),
    )

    @model_validator(mode="after")
    def names_one_release(self) -> SupersedesItem:
        if bool(self.release_id) == bool(self.version):
            raise ValueError("Name the superseded release by release_id or by version, not both")
        return self


class ReleaseCreateSchema(BaseModel):
    """Schema for creating a new Release via top-level API endpoint."""

    name: str = Field(..., max_length=255, min_length=1)
    version: str | None = Field(default=None, max_length=255, description="Version string (e.g., 'v1.0.0')")
    description: str | None = Field(default="", max_length=1000)
    is_prerelease: bool = Field(default=False)
    product_id: str = Field(..., description="ID of the product this release belongs to")
    created_at: datetime | None = None
    released_at: datetime | None = None
    supersedes: list[SupersedesItem] = Field(
        default_factory=list,
        max_length=8,
        description="Releases of the same product this release supersedes. Recorded with the release, or not at all.",
    )


class ReleaseLifecycleSchema(BaseModel):
    """Withdraw, archive or reactivate a release."""

    action: Literal["withdraw", "archive", "reactivate"]
    reason: str = Field(
        default="",
        max_length=30,
        description="Why the release is withdrawn: defective, compromised or published_in_error. Withdraw only.",
    )


class ReleaseUpdateSchema(BaseModel):
    """Schema for updating a Release."""

    name: str = Field(..., max_length=255, min_length=1)
    version: str | None = Field(default=None, max_length=255, description="Version string (e.g., 'v1.0.0')")
    description: str | None = Field(default="", max_length=1000)
    is_prerelease: bool = Field(default=False)
    created_at: datetime | None = None
    released_at: datetime | None = None


class ReleasePatchSchema(BaseModel):
    """Schema for partially updating a Release using PATCH."""

    name: str | None = Field(None, max_length=255, min_length=1)
    version: str | None = Field(None, max_length=255, description="Version string (e.g., 'v1.0.0')")
    description: str | None = None
    is_prerelease: bool | None = None
    created_at: datetime | None = None
    released_at: datetime | None = None
    supersedes: list[SupersedesItem] | None = Field(
        default=None,
        max_length=8,
        description=(
            "Every release of the same product this release supersedes. Links left out are removed, "
            "so an empty list removes them all. Leave it out to keep them as they are."
        ),
    )


class ReleaseEdgeSchema(BaseModel):
    """One supersession edge, described by the release at its other end."""

    release_id: str | None = Field(description="The other release, or null for a successor outside sbomify")
    name: str
    version: str | None = None
    drop_in: bool = Field(description="True on the same line, where the later release replaces the earlier one")
    effective: datetime


class ReleaseResponseSchema(BaseModel):
    """Schema for Release API responses."""

    id: str
    name: str
    version: str | None = None
    description: str
    product_id: str
    product_name: str
    is_latest: bool
    is_prerelease: bool
    is_public: bool
    created_at: datetime
    released_at: datetime | None = None
    artifacts_count: int | None = None
    artifacts: list[ReleaseArtifactDetailSchema] | None = None
    lifecycle_state: str = Field(
        description="active, superseded, end_of_support, end_of_life, withdrawn or archived. Only active is monitored."
    )
    is_tracked: bool = Field(
        description=(
            "Whether the release itself is still monitored: lifecycle_state is active. Its SBOMs can still be "
            "scanned while a monitored release ships them too or links to it."
        )
    )
    superseded_at: datetime | None = None
    end_of_support: date | None = Field(default=None, description="The release's own end of support, if it has one")
    end_of_life: date | None = Field(default=None, description="The release's own end of life, if it has one")
    effective_end_of_support: date | None = Field(
        default=None,
        description="The end of support that applies: the release's own, else the product's for every version",
    )
    effective_end_of_life: date | None = Field(
        default=None,
        description="The end of life that applies: the release's own, else the product's for every version",
    )
    withdrawn_at: datetime | None = None
    withdrawn_reason: str | None = Field(
        default=None, description="Why the release was withdrawn. Null for readers outside the workspace."
    )
    archived_at: datetime | None = None
    predecessors: list[ReleaseEdgeSchema] | None = Field(
        default=None, description="Every release this one follows. On a single release only, not in lists."
    )
    successors: list[ReleaseEdgeSchema] | None = Field(
        default=None, description="Every release that follows this one. On a single release only, not in lists."
    )


class ReleaseArtifactCreateSchema(BaseModel):
    """Schema for adding artifacts to a release."""

    sbom_id: str | None = None
    document_id: str | None = None
    replace: StrictBool = Field(
        False,
        description=(
            "Explicitly replace an artifact of the same kind from the same component that is already "
            "in the release. By default such an add is refused, so a release is never overwritten "
            "unless the caller asks for it."
        ),
    )

    def __init__(self, **data: Any) -> None:
        super().__init__(**data)
        # Validate that exactly one of sbom_id or document_id is provided
        if not self.sbom_id and not self.document_id:
            raise ValueError("Either sbom_id or document_id must be provided")
        if self.sbom_id and self.document_id:
            raise ValueError("Cannot provide both sbom_id and document_id")


#: Each artifact takes its own row lock and checks, so this many is a few seconds of work.
MAX_ARTIFACTS_PER_REQUEST = 100

ArtifactId = Annotated[str, StringConstraints(min_length=1)]


class ReleaseArtifactsAddSchema(BaseModel):
    """The artifacts to add to a release in one request, by id."""

    sbom_ids: list[ArtifactId] = []
    document_ids: list[ArtifactId] = []
    remote_artifact_ids: list[ArtifactId] = []

    @model_validator(mode="after")
    def some_but_not_too_many(self) -> ReleaseArtifactsAddSchema:
        total = len(self.sbom_ids) + len(self.document_ids) + len(self.remote_artifact_ids)
        if not 1 <= total <= MAX_ARTIFACTS_PER_REQUEST:
            raise ValueError(f"Send between 1 and {MAX_ARTIFACTS_PER_REQUEST} artifacts")
        return self


class ReleaseArtifactNotAddedSchema(BaseModel):
    """An artifact a release did not take, and why."""

    id: str
    detail: str
    error_code: ErrorCode | None = None


class ReleaseArtifactsAddResponseSchema(BaseModel):
    """What became of each artifact in the request."""

    added: list[str]
    errors: list[ReleaseArtifactNotAddedSchema]


class ReleaseLinkCreateSchema(BaseModel):
    """The release to link: by ``release_id``, or by ``product_id`` and ``version``."""

    release_id: str | None = None
    product_id: str | None = None
    version: str | None = None

    @model_validator(mode="after")
    def one_way_to_name_it(self) -> ReleaseLinkCreateSchema:
        by_pair = bool(self.product_id and self.version)
        if bool(self.release_id) == by_pair:
            raise ValueError("Provide either release_id, or product_id and version")
        return self


class ReleaseLinkSchema(BaseModel):
    """A release linked from another release."""

    id: str
    name: str
    version: str
    product_id: str
    product_name: str
    is_prerelease: bool
    linked_at: datetime


class ReleaseArtifactsUpdateSchema(BaseModel):
    """Schema for bulk updating artifacts in a release."""

    artifacts: list[ReleaseArtifactCreateSchema]


class SBOMReleaseTaggingSchema(BaseModel):
    """Schema for tagging SBOMs to releases."""

    release_ids: list[str] = Field(..., min_length=1, description="List of release IDs to tag the SBOM to")


class SBOMReleaseTaggingArtifactSchema(BaseModel):
    """Schema for individual artifacts in SBOM tagging response."""

    artifact_id: str
    release_id: str
    release_name: str
    product_id: str
    product_name: str
    created_at: datetime
    replaced_sbom: str | None = None  # Only present if this was a replacement


class SBOMReleaseTaggingResponseSchema(BaseModel):
    """Schema for SBOM tagging operation response."""

    created_artifacts: list[SBOMReleaseTaggingArtifactSchema]
    replaced_artifacts: list[SBOMReleaseTaggingArtifactSchema]
    errors: list[str]


class DocumentReleaseTaggingSchema(BaseModel):
    """Schema for tagging documents to releases."""

    release_ids: list[str] = Field(..., min_length=1, description="List of release IDs to tag the document to")


class DocumentReleaseTaggingArtifactSchema(BaseModel):
    """Schema for individual artifacts in document tagging response."""

    artifact_id: str
    release_id: str
    release_name: str
    product_id: str
    product_name: str
    created_at: datetime
    replaced_document: str | None = None  # Only present if this was a replacement


class DocumentReleaseTaggingResponseSchema(BaseModel):
    """Schema for document tagging operation response."""

    created_artifacts: list[DocumentReleaseTaggingArtifactSchema]
    replaced_artifacts: list[DocumentReleaseTaggingArtifactSchema]
    errors: list[str]


class ReleaseArtifactAddResponseSchema(BaseModel):
    """Schema for the response when adding an artifact to a release."""

    id: str
    artifact_type: str  # "sbom" or "document"
    artifact_name: str
    component_id: str
    component_name: str
    created_at: str
    sbom_format: str | None = None
    sbom_version: str | None = None
    document_type: str | None = None
    document_version: str | None = None
    component_slug: str | None = None
    replaced: bool = Field(
        False,
        description=(
            "True when the add superseded an artifact of the same kind from the same component that "
            "was already in the release (only possible with replace=True)."
        ),
    )
    replaced_artifact_name: str | None = Field(None, description="Name of the artifact that was superseded.")
