"""Request/response schemas for the CRA Compliance API."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal

from ninja import Schema
from pydantic import AwareDatetime, ConfigDict, Field


class CRAAssessmentSchema(Schema):
    id: str
    product_id: str
    product_name: str
    # ``stale`` is a valid read-side value (issue #921) — the schema must
    # admit it so ``GET /cra/{id}`` on a stale assessment serialises
    # without tripping Pydantic validation and 500-ing the response.
    status: Literal["draft", "in_progress", "complete", "stale"]
    current_step: int
    completed_steps: list[int]
    product_category: str
    is_open_source_steward: bool
    conformity_assessment_procedure: str | None
    created_at: datetime
    updated_at: datetime


class FindingSchema(Schema):
    id: str
    control_id: str
    control_title: str
    group_id: str
    group_title: str
    status: Literal["satisfied", "not-satisfied", "not-applicable", "unanswered"]
    notes: str
    justification: str
    is_mandatory: bool
    annex_part: str
    annex_reference: str
    annex_url: str
    updated_at: datetime


class FindingUpdateSchema(Schema):
    # ``unanswered`` is allowed so the Alpine Step 3 UI can save notes
    # on a finding before the operator picks a terminal status. Without
    # it, the debounced ``persistFinding`` PUT 422s on any finding
    # whose status is still ``unanswered`` and notes silently drop.
    status: Literal["satisfied", "not-satisfied", "not-applicable", "unanswered"]
    notes: str = ""
    justification: str = ""


class ObservationCreateSchema(Schema):
    description: str
    method: Literal["EXAMINE", "INTERVIEW", "TEST"]
    evidence_document_id: str | None = None


class ObservationSchema(Schema):
    id: str
    description: str
    method: str
    evidence_document_id: str | None
    collected_at: datetime


class DocumentSchema(Schema):
    id: str
    document_kind: str
    version: int
    is_stale: bool
    content_hash: str
    generated_at: datetime


class ExportPackageSchema(Schema):
    id: str
    content_hash: str
    manifest: dict[str, Any]
    created_at: datetime
    signed: bool = False
    signed_by: str = ""
    signed_by_issuer: str = ""
    signed_at: datetime | None = None


class ExportSignatureUploadSchema(Schema):
    """Who the bundle says signed. The bundle itself arrives as a file part beside these fields."""

    identity: str = Field(min_length=1, max_length=512)
    issuer: str = Field(min_length=1, max_length=255)


class ExportSignatureSchema(Schema):
    signed_by: str
    issuer: str
    signed_at: datetime


class SBOMStatusSchema(Schema):
    components: list[dict[str, Any]]
    summary: dict[str, Any]


class StalenessSchema(Schema):
    stale_documents: list[str]
    stale_steps: list[int]
    has_new_sbom: bool


class StepDataSchema(Schema):
    """Flexible schema — fields vary by step."""

    data: dict[str, Any]


class StepContextSchema(Schema):
    """Step context — shape varies by step number."""

    step: int
    data: dict[str, Any]
    is_complete: bool
    validation_errors: list[str] = []


class ErrorResponse(Schema):
    error: str
    error_code: str = "error"


class SignatureSchema(Schema):
    """Manufacturer signature block for the Declaration of Conformity.

    ``signature_image`` is a ``data:image/png;base64,...`` URL produced by
    the front-end signature pad. Field-level size and format checks live
    on the API side (see ``save_doc_signature``); the schema simply types
    the wire payload.
    """

    place: str
    name: str
    function: str
    image: str


class SignatureResponseSchema(Schema):
    """Read-side view of the signature block."""

    place: str
    name: str
    function: str
    image: str
    signed_at: str | None = None
    is_signed: bool


# The deadlines are counted from these times, so one without a zone is refused
# rather than guessed: it cannot be compared with the deadlines at all.
class CRAReportCreateSchema(Schema):
    model_config = ConfigDict(extra="forbid")

    kind: str
    product_id: str
    aware_at: AwareDatetime
    advisory_id: str | None = None
    occurred_at: AwareDatetime | None = None
    measure_available_at: AwareDatetime | None = None


class CRAReportUpdateSchema(Schema):
    """Only what is sent changes. A value sent empty is cleared."""

    model_config = ConfigDict(extra="forbid")

    values: dict[str, Any] | None = None
    aware_at: AwareDatetime | None = None
    occurred_at: AwareDatetime | None = None
    measure_available_at: AwareDatetime | None = None
    # The report's ``revision`` from the read this edit is based on. If the
    # report changed since, the edit is refused with 409 instead of undoing it.
    revision: str = Field(min_length=1, max_length=64)


class CRAFilingCreateSchema(Schema):
    model_config = ConfigDict(extra="forbid")

    stage: str
    srp_reference: str = Field("", max_length=100)
    filed_at: AwareDatetime | None = None
    # The report's ``revision`` when its values were copied into the portal.
    revision: str = Field(min_length=1, max_length=64)


class CRAFilingSchema(Schema):
    id: str
    stage: str
    srp_reference: str
    filed_at: datetime
    filed_by: str


class CRAFilingDetailSchema(CRAFilingSchema):
    """A filing with the report as it stood when the filing was recorded."""

    snapshot: dict[str, Any]


class CRANextDueSchema(Schema):
    stage: str
    label: str
    due: datetime | None
    overdue: bool


class CRAReportSchema(Schema):
    id: str
    kind: str
    product_id: str
    product_name: str
    advisory_id: str | None
    aware_at: datetime
    occurred_at: datetime | None
    measure_available_at: datetime | None
    values: dict[str, Any]
    filings: list[CRAFilingSchema]
    next_due: CRANextDueSchema | None
    # Opaque: send it back unchanged when recording a filing.
    revision: str


class SRPFieldSchema(Schema):
    id: str
    label: str
    value: str
    max_length: int | None
    # False when the portal does not show it at this stage.
    on_form: bool
    required: bool
    missing: bool


class SRPLayoutSchema(Schema):
    stage: str
    fields: list[SRPFieldSchema]
    # The report's ``revision`` these fields come from: send it when recording
    # the filing, so a draft edited after copying is not recorded as filed.
    revision: str
