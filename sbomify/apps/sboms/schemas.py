from __future__ import annotations

import logging
import re
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import date, datetime
from enum import Enum
from functools import cache, partial
from types import ModuleType
from typing import TYPE_CHECKING, Annotated, Any

from ninja import Schema
from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
    model_serializer,
    model_validator,
)
from pydantic_core import InitErrorDetails, PydanticCustomError, SchemaValidator, core_schema

from sbomify.apps.core.custom_metadata import CustomMetadata
from sbomify.apps.core.utils import set_values_if_not_empty
from sbomify.apps.teams.schemas import ContactProfileSchema

from .sbom_format_schemas import cyclonedx_1_3 as cdx13
from .sbom_format_schemas import cyclonedx_1_4 as cdx14
from .sbom_format_schemas import cyclonedx_1_5 as cdx15
from .sbom_format_schemas import cyclonedx_1_6 as cdx16
from .sbom_format_schemas import cyclonedx_1_7 as cdx17
from .sbom_format_schemas import spdx_2_3 as spdx23
from .sbom_format_schemas.spdx import Schema as LicenseSchema

__all__ = [
    "BaseLicenseSchema",
    "ComponentAuthorSchema",
    "ComponentMetaData",
    "ComponentMetaDataUpdate",
    "ComponentSupplierContactSchema",
    "CryptoAssetSchema",
    "CryptoInventorySchema",
    "CustomLicenseSchema",
    "CycloneDXSupportedVersion",
    "LicenseSchema",
    "PublicStatusSchema",
    "SBOMFormat",
    "SBOMResponseSchema",
    "SpdxLicenseSchema",
    "SBOMUploadRequest",
    "SPDX3Package",
    "SPDX3Schema",
    "SPDXPackage",
    "SPDXSchema",
    "SPDXSupportedVersion",
    "SupplierSchema",
    "cdx13",
    "cdx14",
    "cdx15",
    "cdx16",
    "cdx17",
    "get_cyclonedx_module",
    "get_supported_cyclonedx_versions",
    "get_supported_spdx_versions",
    "spdx23",
    "validate_cyclonedx_sbom",
    "validate_spdx_sbom",
    "validation_summary",
]

if TYPE_CHECKING:
    from pydantic_core import ErrorDetails

logger = logging.getLogger(__name__)


class PublicStatusSchema(Schema):
    is_public: bool


class SBOMUploadRequest(Schema):
    id: str


class SBOMResponseSchema(BaseModel):
    """Schema for SBOM API responses.

    Note: NTIA compliance data is now available via the AssessmentRun model
    in the plugins app. Query assessment_runs with plugin_name="ntia-minimum-elements-2021".
    """

    id: str
    name: str
    version: str
    format: str
    format_version: str
    sbom_filename: str
    created_at: datetime
    source: str | None
    component_id: str
    component_name: str
    source_display: str
    sha256_hash: str | None = None
    bom_type: str
    signature_blob_key: str | None = None
    signature_type: str | None = None
    provenance_blob_key: str | None = None


class CryptoAssetSchema(Schema):
    """One ``cryptographic-asset`` component, projected for the CBOM inventory."""

    name: str | None = None
    bom_ref: str | None = None
    oid: str | None = None
    asset_type: str | None = None
    primitive: str | None = None
    algorithm_family: str | None = None
    parameter_set: str | None = None
    curve: str | None = None
    nist_quantum_security_level: int | None = None
    classical_security_level: int | None = None
    crypto_functions: list[str] = Field(default_factory=list)
    mode: str | None = None
    padding: str | None = None
    execution_environment: str | None = None
    implementation_platform: str | None = None
    certification_level: list[str] = Field(default_factory=list)
    normalized_family: str | None = None
    normalized_curve: str | None = None
    registry_unrecognized: bool = False
    certificate: dict[str, Any] | None = None
    protocol: dict[str, Any] | None = None
    related_material: dict[str, Any] | None = None
    certificate_view: dict[str, Any] | None = None
    protocol_view: dict[str, Any] | None = None
    pqc_status: str | None = None
    pqc_reason: str | None = None
    pqc_data_quality_flag: str | None = None
    pqc_replacement: str | None = None


class CryptoEdgeSchema(Schema):
    """A cross-reference between two crypto assets, resolved against the inventory."""

    source: str
    relation: str
    target: str
    resolved: bool


class CryptoInventorySchema(Schema):
    """Derived cryptographic-asset inventory (CBOM) for a single SBOM."""

    sbom_id: str
    component_id: str
    count: int
    by_asset_type: dict[str, int]
    edges: list[CryptoEdgeSchema] = Field(default_factory=list)
    pqc_overall: str
    pqc_counts: dict[str, int]
    assets: list[CryptoAssetSchema]


class DashboardSBOMUploadInfo(Schema):
    component_name: str
    sbom_name: str
    sbom_version: str | None = None
    created_at: datetime
    bom_type: str


class DashboardStatsResponse(Schema):
    total_products: int
    total_components: int
    latest_uploads: list[DashboardSBOMUploadInfo]


# Import core schemas to avoid duplication


class CycloneDXSupportedVersion(str, Enum):
    """
    Supported CycloneDX specification versions.

    To add support for a new CycloneDX version (e.g., 2.0):
    1. Add the version here: v2_0 = "2.0"
    2. Import the schema module at the top of this file: from sbomify.apps.sboms.sbom_format_schemas import cdx20
    3. Add it to the module_map in get_cyclonedx_module() below
    4. That's it! The API will automatically support the new version.
    """

    v1_3 = "1.3"
    v1_4 = "1.4"
    v1_5 = "1.5"
    v1_6 = "1.6"
    v1_7 = "1.7"


def get_cyclonedx_module(spec_version: CycloneDXSupportedVersion) -> ModuleType:
    """
    Get the appropriate CycloneDX schema module for a given version.

    When adding a new version, add it to this mapping.
    """
    module_map: dict[CycloneDXSupportedVersion, ModuleType] = {
        CycloneDXSupportedVersion.v1_3: cdx13,
        CycloneDXSupportedVersion.v1_4: cdx14,
        CycloneDXSupportedVersion.v1_5: cdx15,
        CycloneDXSupportedVersion.v1_6: cdx16,
        CycloneDXSupportedVersion.v1_7: cdx17,
        # Add new versions here:
        # CycloneDXSupportedVersion.v2_0: cdx20,
    }
    return module_map[spec_version]


def get_supported_cyclonedx_versions() -> list[str]:
    """Get list of supported CycloneDX version strings."""
    return [v.value for v in CycloneDXSupportedVersion]


_ERRORS_SHOWN = 5
_ERRORS_LISTED_UP_TO = 1000
_SUMMARY_MAX_CHARS = 2000


@dataclass(frozen=True, slots=True)
class _LeftOut:
    """The input of an error that stands for ``count`` errors nobody kept. See ``_check_list``."""

    count: int


def _tally(error: ValidationError) -> tuple[int, list[ErrorDetails]]:
    """How many errors ``error`` stands for, and the first few of them."""
    count = 0
    first: list[ErrorDetails] = []
    for entry in error.errors(include_url=False, include_context=False):
        if isinstance(entry["input"], _LeftOut):
            count += entry["input"].count
            continue
        count += 1
        if len(first) < _ERRORS_SHOWN:
            first.append(entry)
    return count, first


def validation_summary(error: ValueError) -> str:
    """How many errors a rejected document has and what the first few are, in bounded space.

    ``str()`` of a pydantic error renders every error together with the input
    it refused. A 60 KB document of invalid values came back as 4.2 MB of text,
    built in memory and then sent to the caller. ``errors()`` builds a dict per
    error as well, so past ``_ERRORS_LISTED_UP_TO`` only the count is reported.
    The final clamp is for a location or a message that quotes the document.
    """
    if not isinstance(error, ValidationError):
        return str(error)[:_SUMMARY_MAX_CHARS]
    count = error.error_count()
    shown: list[ErrorDetails] = []
    if count <= _ERRORS_LISTED_UP_TO:
        count, shown = _tally(error)
    summary = f"{count} validation error{'' if count == 1 else 's'}"
    if count <= _ERRORS_LISTED_UP_TO:
        summary += ": " + "; ".join(": ".join(filter(None, (".".join(map(str, e["loc"])), e["msg"]))) for e in shown)
        if count > len(shown):
            summary += f"; and {count - len(shown)} more"
    return summary[:_SUMMARY_MAX_CHARS]


def _short_error(title: str, count: int, first: list[ErrorDetails]) -> ValidationError:
    """An error that lists ``first`` and stands for ``count``, so that ``_tally`` reads the same two from it."""
    entries = [
        InitErrorDetails(type=PydanticCustomError(entry["type"], entry["msg"]), loc=entry["loc"], input=None)
        for entry in first
    ]
    if count > len(first):
        others = PydanticCustomError("errors_left_out", "More errors")
        entries.append(InitErrorDetails(type=others, input=_LeftOut(count - len(first))))
    return ValidationError.from_exception_data(title, entries)


_ITEMS_AT_A_TIME = 100


def _check_list(items: Any, check: core_schema.ValidatorFunctionWrapHandler) -> Any:
    """Check a list a few items at a time, and hand it on as it was sent.

    pydantic holds an object for every item it accepts, and an error of about
    400 bytes for every value it refuses, until the whole document is checked.
    Of the errors this keeps the first few and the number of the others, which
    is all that ``validation_summary`` says of them.
    """
    if not isinstance(items, list) or not items:
        return check(items)
    count = 0
    first: list[ErrorDetails] = []
    for start in range(0, len(items), _ITEMS_AT_A_TIME):
        try:
            check(items[start : start + _ITEMS_AT_A_TIME])
        except ValidationError as error:
            refused, shown = _tally(error)
            count += refused
            for entry in shown[: _ERRORS_SHOWN - len(first)]:
                index, *rest = entry["loc"]
                first.append({**entry, "loc": (start + int(index), *rest)})
    if count:
        raise _short_error("list", count, first)
    return items


def _few_names(known: frozenset[str | None], value: Any) -> Any:
    """An object with very many properties its model does not allow, as one with a single such property.

    Each of them is an error of its own, so the one left stands for them all.
    """
    if not isinstance(value, dict) or len(value) <= _ERRORS_LISTED_UP_TO + len(known):
        return value
    kept = {name: value[name] for name in known if name in value}
    unknown = next(name for name in value if name not in known)
    return {**kept, unknown: _LeftOut(len(value) - len(kept))}


def _bounded(schema: Any, definitions: list[Any]) -> Any:
    """A copy of a pydantic core schema whose lists are checked by ``_check_list`` and names by ``_few_names``."""
    if isinstance(schema, list | tuple):
        return type(schema)(_bounded(item, definitions) for item in schema)
    if not isinstance(schema, dict):
        return schema
    copied = {key: _bounded(value, definitions) for key, value in schema.items()}
    kind = copied.get("type")
    if kind == "list":
        return core_schema.no_info_wrap_validator_function(_check_list, copied)
    if kind == "model" and copied.get("config", {}).get("extra_fields_behavior") == "forbid":
        fields = copied["cls"].model_fields
        known = frozenset(fields) | {field.validation_alias for field in fields.values()}
        copied["schema"] = core_schema.no_info_before_validator_function(partial(_few_names, known), copied["schema"])
    elif kind == "union":
        # An error inside a union names the branch it came from, and the name of
        # a list spells out its items. Keep the name the model gives it.
        copied["choices"] = [
            (bounded, SchemaValidator(core_schema.definitions_schema(choice, definitions)).title)
            if isinstance(choice, dict) and choice["type"] == "list"
            else bounded
            for choice, bounded in zip(schema["choices"], copied["choices"], strict=True)
        ]
    return copied


@cache
def _validator(model: type[BaseModel]) -> SchemaValidator:
    """``model`` as a check that needs little more memory than the document it is given.

    The rules are the model's own core schema, so it accepts, refuses and
    reports what the model does. It differs in what it holds on to: the model
    keeps an object for every component, hash and licence, about nine times
    the document's size, and an error for every value it refuses. See
    ``_check_list``.
    """
    schema = model.__pydantic_core_schema__
    # Without the flag a nested model's own finished validator is used in place
    # of the copied schema, and keeps its lists.
    return SchemaValidator(_bounded(schema, schema.get("definitions", [])), _use_prebuilt=False)


def _validated(model: type[BaseModel], document: dict[str, Any]) -> Any:
    """``document`` as ``model`` reads it, its lists left as they were sent, or an error for ``validation_summary``."""
    try:
        return _validator(model).validate_python(document)
    except ValidationError as error:
        short = _short_error(error.title, *_tally(error))
    raise short


def validate_cyclonedx_sbom(
    sbom_data: dict[str, Any],
) -> tuple[
    cdx13.CyclonedxSoftwareBillOfMaterialsStandard
    | cdx14.CyclonedxSoftwareBillOfMaterialsStandard
    | cdx15.CyclonedxSoftwareBillOfMaterialsStandard
    | cdx16.CyclonedxSoftwareBillOfMaterialsStandard
    | cdx17.CyclonedxSoftwareBillOfMaterialsStandard,
    str,
]:
    """
    Validate a CycloneDX SBOM and return the validated payload and spec version.

    The payload is for the fields that describe the document, such as
    ``metadata.component``. Its lists hold plain dicts, checked and left as
    they were sent (see ``_check_list``).

    Args:
        sbom_data: Dictionary containing the SBOM data

    Returns:
        Tuple of (validated_payload, spec_version)

    Raises:
        ValueError: If the spec version is unsupported
        ValidationError: If the SBOM data is invalid for the detected version
    """
    spec_version = sbom_data.get("specVersion", "1.5")

    # Check if version is supported
    try:
        version_enum = CycloneDXSupportedVersion(spec_version)
    except ValueError:
        supported = ", ".join(get_supported_cyclonedx_versions())
        raise ValueError(f"Unsupported CycloneDX specVersion: {spec_version}. Supported versions: {supported}")

    model = get_cyclonedx_module(version_enum).CyclonedxSoftwareBillOfMaterialsStandard
    return _validated(model, sbom_data), spec_version


class BaseLicenseSchema(BaseModel):
    pass


class SpdxLicenseSchema(BaseLicenseSchema):
    id: str


class CustomLicenseSchema(BaseLicenseSchema):
    name: str
    url: str | None = None
    text: str | None = None

    def to_cyclonedx(
        self, spec_version: CycloneDXSupportedVersion
    ) -> cdx13.License2 | cdx14.License2 | cdx15.License2 | cdx16.License2 | cdx17.License2:
        CycloneDx = get_cyclonedx_module(spec_version)
        result = CycloneDx.License2(name=self.name)
        set_values_if_not_empty(result, url=self.url)

        # License acknowledgement added in 1.6
        if spec_version in [CycloneDXSupportedVersion.v1_6, CycloneDXSupportedVersion.v1_7]:
            if hasattr(CycloneDx, "LicenseAcknowledgementEnumeration"):
                result.acknowledgement = CycloneDx.LicenseAcknowledgementEnumeration.declared

        if self.text:
            result.text = CycloneDx.Attachment(content=self.text)
        return result


class ComponentSupplierContactSchema(BaseModel):
    """Schema for component supplier contact information."""

    model_config = ConfigDict(extra="ignore")
    name: str
    email: str | None = None
    phone: str | None = None
    bom_ref: str | None = None

    @model_serializer
    def serialize_model(self) -> dict[str, Any]:
        data: dict[str, Any] = {"name": self.name}
        if self.email is not None:
            data["email"] = self.email
        if self.phone is not None:
            data["phone"] = self.phone
        if self.bom_ref is not None:
            data["bom_ref"] = self.bom_ref
        return data


class ComponentAuthorSchema(BaseModel):
    """Schema for component author information."""

    model_config = ConfigDict(extra="ignore")
    name: str
    email: str | None = None
    phone: str | None = None
    bom_ref: str | None = None

    @model_serializer
    def serialize_model(self) -> dict[str, Any]:
        data: dict[str, Any] = {"name": self.name}
        if self.email is not None:
            data["email"] = self.email
        if self.phone is not None:
            data["phone"] = self.phone
        if self.bom_ref is not None:
            data["bom_ref"] = self.bom_ref
        return data


class SupplierSchema(BaseModel):
    model_config = ConfigDict(extra="ignore")
    name: str | None = Field(default=None)
    url: list[str] | None = Field(default=None)
    address: str | None = Field(default=None)
    contacts: list[ComponentSupplierContactSchema] = Field(default_factory=list)

    @field_validator("url", mode="before")
    @classmethod
    def convert_url_to_list(cls, v: Any) -> Any:
        """
        Convert string URL to list format for compatibility with frontend.

        This validator automatically handles both input formats:
        - String input: "https://example.com" → ["https://example.com"]
        - List input: ["https://example.com"] → ["https://example.com"] (unchanged)

        This ensures backward compatibility while supporting multiple URLs.
        """
        if isinstance(v, str):
            return [v]
        return v

    @model_serializer
    def serialize_model(self) -> dict[str, Any]:
        data: dict[str, Any] = {}
        if self.name is not None:
            data["name"] = self.name
        if self.url:
            data["url"] = self.url
        if self.address is not None:
            data["address"] = self.address
        if self.contacts:
            data["contacts"] = [contact.model_dump() for contact in self.contacts]
        else:
            data["contacts"] = []
        return data

    @field_validator("contacts", mode="before")
    @classmethod
    def clean_supplier_contacts(cls, v: Any) -> Any:
        """Clean supplier contact information by converting empty strings to None."""
        if isinstance(v, list):
            cleaned_contacts = []
            for contact in v:
                if isinstance(contact, dict):
                    # Convert empty strings to None for email validation
                    cleaned_contact = contact.copy()
                    if cleaned_contact.get("email") == "":
                        cleaned_contact["email"] = None
                    cleaned_contacts.append(cleaned_contact)
                else:
                    cleaned_contacts.append(contact)
            return cleaned_contacts
        return v


def clean_vcs_url(value: Any) -> str | None:
    """A repository URL a browser can open, or ``None`` to clear it.

    Only http(s) URLs with a host are accepted: the value is rendered as a link
    and handed to the fix prompt, so ``javascript:`` or a bare path must not get in.
    """
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("Source control URL must be a string")
    url: str = value.strip()
    if not url:
        return None
    if len(url) > 500:
        raise ValueError("Source control URL must be at most 500 characters")
    if not re.fullmatch(r"https?://[^\s/?#@]+(?:[/?#]\S*)?", url, flags=re.IGNORECASE):
        raise ValueError("Source control URL must be an http:// or https:// URL")
    return url


class ComponentMetaData(BaseModel):
    model_config = ConfigDict(extra="ignore")

    id: str
    name: str
    supplier: SupplierSchema = Field(default_factory=SupplierSchema)
    manufacturer: SupplierSchema = Field(default_factory=SupplierSchema)
    authors: list[ComponentAuthorSchema] = Field(default_factory=list)
    licenses: list[LicenseSchema | CustomLicenseSchema | str] = Field(default_factory=list)
    lifecycle_phase: str | None = Field(default=None)
    contact_profile_id: str | None = Field(default=None)
    contact_profile: ContactProfileSchema | None = Field(default=None)
    uses_custom_contact: bool = True

    # Lifecycle event fields (aligned with Common Lifecycle Enumeration)
    release_date: date | None = Field(default=None, description="Release date of the component")
    end_of_support: date | None = Field(default=None, description="Date when bugfixes stop (security-only after this)")
    end_of_life: date | None = Field(default=None, description="Date when all support ends")

    vcs_url: str | None = Field(default=None, description="Source control repository the component is built from")

    custom_metadata: dict[str, str] = Field(default_factory=dict, description="String key/value pairs")

    @field_validator("authors", mode="before")
    @classmethod
    def clean_authors_contacts(cls, v: Any) -> Any:
        """Clean author contact information by converting empty strings to None."""
        if isinstance(v, list):
            cleaned_authors = []
            for author in v:
                if isinstance(author, dict):
                    # Convert empty strings to None for email validation
                    cleaned_author = author.copy()
                    if cleaned_author.get("email") == "":
                        cleaned_author["email"] = None
                    cleaned_authors.append(cleaned_author)
                else:
                    cleaned_authors.append(author)
            return cleaned_authors
        return v

    def to_cyclonedx(
        self, spec_version: CycloneDXSupportedVersion
    ) -> cdx13.Metadata | cdx14.Metadata | cdx15.Metadata | cdx16.Metadata | cdx17.Metadata:
        CycloneDx = get_cyclonedx_module(spec_version)
        result = CycloneDx.Metadata()

        if self.supplier and (
            self.supplier.name or self.supplier.url or self.supplier.address or self.supplier.contacts
        ):
            result.supplier = CycloneDx.OrganizationalEntity()
            set_values_if_not_empty(result.supplier, name=self.supplier.name)

            # PostalAddress added in 1.6
            if (
                spec_version in [CycloneDXSupportedVersion.v1_6, CycloneDXSupportedVersion.v1_7]
                and self.supplier.address
            ):
                result.supplier.address = CycloneDx.PostalAddress(streetAddress=self.supplier.address)

            if self.supplier.url:
                result.supplier.url = self.supplier.url

            if self.supplier.contacts:
                result.supplier.contact = []
                for contact_data in self.supplier.contacts:
                    c = CycloneDx.OrganizationalContact()
                    set_values_if_not_empty(
                        c, name=contact_data.name, email=contact_data.email, phone=contact_data.phone
                    )
                    result.supplier.contact.append(c)

        # Component Manufacturer handling:
        # - 1.3-1.5: use metadata.manufacture (canonical field for component manufacturer)
        # - 1.6-1.7: use metadata.manufacturer (forward-looking, with PostalAddress support)
        if self.manufacturer and (
            self.manufacturer.name or self.manufacturer.url or self.manufacturer.address or self.manufacturer.contacts
        ):
            mfg_entity = CycloneDx.OrganizationalEntity()
            set_values_if_not_empty(mfg_entity, name=self.manufacturer.name)

            if self.manufacturer.url:
                mfg_entity.url = self.manufacturer.url

            if self.manufacturer.contacts:
                mfg_entity.contact = []
                for contact_data in self.manufacturer.contacts:
                    c = CycloneDx.OrganizationalContact()
                    set_values_if_not_empty(
                        c, name=contact_data.name, email=contact_data.email, phone=contact_data.phone
                    )
                    mfg_entity.contact.append(c)

            # Version-specific field assignment
            if spec_version in [
                CycloneDXSupportedVersion.v1_3,
                CycloneDXSupportedVersion.v1_4,
                CycloneDXSupportedVersion.v1_5,
            ]:
                # Use metadata.manufacture for 1.3-1.5
                result.manufacture = mfg_entity
            else:
                # Use metadata.manufacturer for 1.6+ (with PostalAddress support)
                if self.manufacturer.address:
                    mfg_entity.address = CycloneDx.PostalAddress(streetAddress=self.manufacturer.address)
                result.manufacturer = mfg_entity

        if self.authors:
            result.authors = []
            for author_data in self.authors:
                c = CycloneDx.OrganizationalContact()
                set_values_if_not_empty(c, name=author_data.name, email=author_data.email, phone=author_data.phone)
                result.authors.append(c)

        if self.licenses:
            licenses_list = []
            for component_license in self.licenses:
                cdx_lic: Any = None

                if isinstance(component_license, CustomLicenseSchema):
                    cdx_lic = component_license.to_cyclonedx(spec_version)
                elif isinstance(component_license, (str, LicenseSchema)):
                    if isinstance(component_license, Enum):
                        license_identifier = component_license.value
                    else:
                        license_identifier = str(component_license)

                    # Check if this is a license expression (contains operators)
                    from sbomify.apps.core.licensing_utils import is_license_expression

                    if is_license_expression(license_identifier):
                        # License expressions should be stored as name, not id
                        cdx_lic = CycloneDx.License(name=license_identifier)
                    else:
                        try:
                            # Individual SPDX IDs should be stored as id
                            cdx_lic = CycloneDx.License(id=license_identifier)
                        except Exception:  # Broad catch, consider pydantic.ValidationError if possible
                            # Fallback for non-SPDX IDs or other cases
                            cdx_lic = CycloneDx.License(name=license_identifier)
                else:
                    # Log warning for unexpected license types that are being skipped
                    logger.warning(
                        "Skipping unknown license type %s during CycloneDX conversion",
                        type(component_license).__name__,
                    )

                # Skip if no license was created (unknown type)
                if cdx_lic is None:
                    continue

                # CycloneDX 1.7+ requires licenses to be wrapped in LicenseChoice1/2
                if spec_version == CycloneDXSupportedVersion.v1_7:
                    # Wrap License in LicenseChoice1
                    licenses_list.append(CycloneDx.LicenseChoice1(license=cdx_lic))
                else:
                    licenses_list.append(cdx_lic)

            if licenses_list:
                result.licenses = CycloneDx.LicenseChoice(licenses_list)

        # Lifecycles added in 1.5
        if self.lifecycle_phase and spec_version not in [
            CycloneDXSupportedVersion.v1_3,
            CycloneDXSupportedVersion.v1_4,
        ]:
            result.lifecycles = [CycloneDx.Lifecycles(phase=self.lifecycle_phase)]
        return result


# How many authors, licences, supplier contacts or supplier URLs a metadata
# request may carry. Without a length every item is validated, and an item
# that fails leaves an error behind for each thing it could have been. Past
# the length pydantic reports one error and reads no further.
MAX_METADATA_LIST_ITEMS = 500


def _supplier_lists_within_length(supplier: Any) -> Any:
    """Refuse a request's supplier whose contacts or URLs are over the length, before any is validated.

    On the request models and not on ``SupplierSchema``, which is also what a
    response is built from: a length there fails the read of anything stored
    longer, and a contact profile's entity may hold more.
    """
    if isinstance(supplier, dict):
        for name in ("contacts", "url"):
            items = supplier.get(name)
            if isinstance(items, list) and len(items) > MAX_METADATA_LIST_ITEMS:
                raise ValueError(f"{name} should have at most {MAX_METADATA_LIST_ITEMS} items, not {len(items)}")
    return supplier


_RequestSupplier = Annotated[SupplierSchema, BeforeValidator(_supplier_lists_within_length)]


class ComponentMetaDataUpdate(BaseModel):
    """Schema for updating component metadata (excludes read-only fields like id and name)."""

    model_config = ConfigDict(extra="ignore")

    contact_profile_id: str | None = None
    supplier: _RequestSupplier = Field(default_factory=SupplierSchema)
    authors: list[ComponentAuthorSchema] = Field(default_factory=list, max_length=MAX_METADATA_LIST_ITEMS)
    licenses: list[LicenseSchema | CustomLicenseSchema | str] = Field(
        default_factory=list, max_length=MAX_METADATA_LIST_ITEMS
    )
    lifecycle_phase: str | None = None

    # Lifecycle event fields (aligned with Common Lifecycle Enumeration)
    release_date: date | None = None
    end_of_support: date | None = None
    end_of_life: date | None = None

    vcs_url: str | None = None

    custom_metadata: CustomMetadata = Field(default_factory=dict)

    @field_validator("vcs_url", mode="before")
    @classmethod
    def validate_vcs_url(cls, v: Any) -> str | None:
        return clean_vcs_url(v)

    @field_validator("authors", mode="before")
    @classmethod
    def clean_authors_contacts(cls, v: Any) -> Any:
        """Clean author contact information by converting empty strings to None."""
        if isinstance(v, list):
            cleaned_authors = []
            for author in v:
                if isinstance(author, dict):
                    # Convert empty strings to None for email validation
                    cleaned_author = author.copy()
                    if cleaned_author.get("email") == "":
                        cleaned_author["email"] = None
                    cleaned_authors.append(cleaned_author)
                else:
                    cleaned_authors.append(author)
            return cleaned_authors
        return v


class ComponentMetaDataPatch(BaseModel):
    """Schema for partially updating component metadata using PATCH (all fields optional)."""

    model_config = ConfigDict(extra="ignore")

    contact_profile_id: str | None = None
    supplier: _RequestSupplier | None = None
    authors: list[ComponentAuthorSchema] | None = Field(default=None, max_length=MAX_METADATA_LIST_ITEMS)
    licenses: list[LicenseSchema | CustomLicenseSchema | str] | None = Field(
        default=None, max_length=MAX_METADATA_LIST_ITEMS
    )
    lifecycle_phase: str | None = None

    # Lifecycle event fields (aligned with Common Lifecycle Enumeration)
    release_date: date | None = None
    end_of_support: date | None = None
    end_of_life: date | None = None

    vcs_url: str | None = None

    custom_metadata: CustomMetadata | None = Field(
        default=None, description="String key/value pairs. Replaces the whole set when sent."
    )

    @field_validator("vcs_url", mode="before")
    @classmethod
    def validate_vcs_url(cls, v: Any) -> str | None:
        return clean_vcs_url(v)

    @field_validator("authors", mode="before")
    @classmethod
    def clean_authors_contacts(cls, v: Any) -> Any:
        """Clean author contact information by converting empty strings to None."""
        if isinstance(v, list):
            cleaned_authors = []
            for author in v:
                if isinstance(author, dict):
                    # Convert empty strings to None for email validation
                    cleaned_author = author.copy()
                    if cleaned_author.get("email") == "":
                        cleaned_author["email"] = None
                    cleaned_authors.append(cleaned_author)
                else:
                    cleaned_authors.append(author)
            return cleaned_authors
        return v


class ComponentMetadataRequest(BaseModel):
    version: str


class SBOMFormat(str, Enum):
    spdx = "spdx"
    cyclonedx = "cyclonedx"


class SPDXSupportedVersion(str, Enum):
    """
    Supported SPDX specification versions, as accepted by validate_spdx_sbom.

    SPDX 2.x parses through the lenient SPDXSchema; SPDX 3.0.x parses through
    SPDX3Schema, with documents claiming 3.0.0 or 3.0.1+ additionally validated
    against the vendored official schema for that version (see
    _spdx3_schema_version and spdx3_validation).
    """

    v2_2 = "2.2"
    v2_3 = "2.3"
    v3_0 = "3.0"


def get_supported_spdx_versions() -> list[str]:
    """Get list of supported SPDX version strings."""
    return [v.value for v in SPDXSupportedVersion]


def _detect_spdx3_context(sbom_data: dict[str, Any]) -> bool:
    """Whether the document is in NATIVE SPDX 3 form (an @context naming any
    3.x line).

    Deliberately narrower than the shared ``is_spdx3`` detector: this gate
    decides which documents claim spec conformance and are held to a
    vendored schema. Legacy ``spdxVersion``/``elements`` documents are
    SPDX 3 too, but they declare themselves non-conformant by shape and keep
    the lenient path — routing them through ``is_spdx3`` here would strict-
    validate them and reject stored producers' output.

    Matching ``3.`` rather than ``3.0`` is deliberate: a 3.1 document must
    land in the SPDX 3 branch to be rejected with an error that names the
    supported version.
    """
    context = sbom_data.get("@context", "")
    if isinstance(context, str):
        return "spdx.org/rdf/3." in context
    if isinstance(context, list):
        return any("spdx.org/rdf/3." in str(c) for c in context)
    if isinstance(context, dict):
        return "spdx.org/rdf/3." in str(context)
    return False


def _spdx3_version_tuple(version: str | None) -> tuple[int, ...] | None:
    """``"3.0.1"`` → ``(3, 0, 1)``; tolerant of a bare ``"3.0"`` and of
    semver prerelease/build suffixes; None when unparseable."""
    if not version:
        return None
    # Anchored to the whole string, with only a -prerelease or +build tail
    # allowed past the numbers: "3.0.beta" must not read as a valid 3.0.
    match = re.match(r"^(\d+)\.(\d+)(?:\.(\d+))?(?:[-+].*)?$", version)
    if not match:
        return None
    return tuple(int(part) for part in match.groups() if part is not None)


_SPDX31_REJECTION = (
    "SPDX {version} is not supported. sbomify accepts SPDX 2.2, 2.3 and "
    "3.0.x; send 3.0.1 to also satisfy the BSI TR-03183-2 floor."
)

# The 3.0 line's alias with no patch number. spdx.org serves a context there,
# but which release it meant depends on when the document was written.
_UNVERSIONED_SPDX3_CONTEXT = "spdx.org/rdf/3.0/"


def _names_unversioned_spdx3_context(context: Any) -> bool:
    """Whether the ``@context``, in any of its shapes, points at the unversioned alias."""
    if isinstance(context, list):
        return any(_UNVERSIONED_SPDX3_CONTEXT in str(entry) for entry in context)
    return isinstance(context, str | dict) and _UNVERSIONED_SPDX3_CONTEXT in str(context)


def _spdx3_schema_version(version: tuple[int, ...] | None, context: Any) -> str | None:
    """Which vendored schema a native SPDX 3 document is held to, or None.

    The claim decides: 3.0.1 and any later 3.0 patch go to the 3.0.1 schema,
    3.0.0 to its own. The two cannot stand in for each other, since 3.0.1
    renamed properties 3.0.0 defines (see spdx3_validation).

    None, the lenient path, where the claim names no schema. A bare "3.0",
    which Microsoft sbom-tool writes, names no release. A 3.0.0 claim under the
    unversioned alias keeps the leniency every 3.0.0 claim had before 3.0.0
    was checked, until someone decides how strict to be with the alias. A
    3.0.1 claim under the alias was already held to the 3.0.1 schema, whose
    pinned ``@context`` refuses it, and still is.
    """
    if version is None or len(version) < 3:
        return None
    if version >= (3, 0, 1):
        return "3.0.1"
    if version == (3, 0, 0) and not _names_unversioned_spdx3_context(context):
        return "3.0.0"
    return None


def validate_spdx_sbom(sbom_data: dict[str, Any]) -> tuple[SPDXSchema | SPDX3Schema, str]:
    """
    Validate an SPDX SBOM and return the validated payload and spec version.

    For SPDX 2.x, uses the lenient SPDXSchema (allows extra fields, provides
    aliased properties like .version for versionInfo).
    For SPDX 3.x, uses SPDX3Schema which parses the graph-based element structure.

    Detects SPDX 3.0 by either:
    - `@context` containing "spdx.org/rdf/3.0" (spec-compliant)
    - `spdxVersion` starting with "SPDX-3." (legacy format)

    Args:
        sbom_data: Dictionary containing the SBOM data

    Returns:
        Tuple of (validated_payload, spdx_version)

    Raises:
        ValueError: If the SPDX version is unsupported
        ValidationError: If the SBOM data is invalid for the detected version
    """
    # Detect SPDX 3.x via @context (spec-compliant format has no spdxVersion at root)
    if _detect_spdx3_context(sbom_data):
        spdx3_payload: SPDX3Schema = _validated(SPDX3Schema, sbom_data)
        payload: SPDXSchema | SPDX3Schema = spdx3_payload
        # Extract version from CreationInfo.specVersion in the graph
        full_version = spdx3_payload.spec_version

        version_tuple = _spdx3_version_tuple(full_version)
        if version_tuple and version_tuple[:2] > (3, 0):
            raise ValueError(_SPDX31_REJECTION.format(version=full_version))

        # Normalize SPDX 3.0.x patch versions to "3.0" for enum lookup
        if full_version and (full_version == "3.0" or full_version.startswith("3.0.")):
            normalized_version = "3.0"
        else:
            normalized_version = full_version

        try:
            SPDXSupportedVersion(normalized_version)
        except ValueError:
            supported = ", ".join(get_supported_spdx_versions())
            raise ValueError(f"Unsupported SPDX version: {full_version}. Supported versions: {supported}")

        # A document is held to the vendored official schema for the version
        # it claims. The legacy spdxVersion/elements branch below never
        # reaches this check.
        if schema_version := _spdx3_schema_version(version_tuple, sbom_data.get("@context")):
            from sbomify.apps.sboms.spdx3_validation import spdx3_schema_errors

            errors = spdx3_schema_errors(sbom_data, schema_version)
            if errors:
                raise ValueError(
                    f"SPDX {full_version} document failed {schema_version} schema validation: " + "; ".join(errors)
                )

        return payload, full_version

    # Fall back to spdxVersion-based detection
    spdx_version_str = sbom_data.get("spdxVersion", "")
    if not spdx_version_str.startswith("SPDX-"):
        raise ValueError(f"Invalid spdxVersion format: {spdx_version_str}. Expected format: SPDX-X.X")

    full_version = spdx_version_str.removeprefix("SPDX-")

    legacy_version_tuple = _spdx3_version_tuple(full_version)
    if legacy_version_tuple and (3, 0) < legacy_version_tuple[:2] < (4, 0):
        raise ValueError(_SPDX31_REJECTION.format(version=full_version))

    # Normalize SPDX 3.0.x patch versions to "3.0" for enum lookup
    if full_version == "3.0" or full_version.startswith("3.0."):
        normalized_version = "3.0"
    else:
        normalized_version = full_version

    # Check if version is supported
    try:
        SPDXSupportedVersion(normalized_version)
    except ValueError:
        supported = ", ".join(get_supported_spdx_versions())
        raise ValueError(f"Unsupported SPDX version: {full_version}. Supported versions: {supported}")

    # Branch on major version for parsing
    if normalized_version == "3.0":
        payload = _validated(SPDX3Schema, sbom_data)
    else:
        payload = spdx2_payload = _validated(SPDXSchema, sbom_data)
        spdx2_payload.packages = _ReadAsAsked(SPDXPackage, spdx2_payload.packages)

    # Return the full version string (e.g., "3.0.1") for DB storage fidelity
    return payload, full_version


class _ReadAsAsked[M: BaseModel]:
    """The packages of a document that was checked, each made a model when it is asked for.

    An upload looks for the one package the document is about. A model for all
    of them at once takes up to forty times the document's size.
    """

    def __init__(self, model: type[M], packages: list[dict[str, Any]]) -> None:
        self._model = model
        self._packages = packages

    def __len__(self) -> int:
        return len(self._packages)

    def __getitem__(self, index: int) -> M:
        return self._model.model_validate(self._packages[index])

    def __iter__(self) -> Iterator[M]:
        return map(self._model.model_validate, self._packages)


class SPDXPackage(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str
    version: str = Field("", alias="versionInfo")
    license_concluded: str = Field("", alias="licenseConcluded")
    license_declared: str = Field("", alias="licenseDeclared")

    @property
    def license(self) -> str:
        if self.license_declared and self.license_declared != "NOASSERTION":
            return self.license_declared
        return self.license_concluded

    @property
    def purl(self) -> str:
        """
        Create package url id from given package data.
        Works with SPDX format for now but will get support for CycloneDX in the future.
        """
        for external_ref in getattr(self, "externalRefs", []):
            if external_ref["referenceType"] == "purl":
                return str(external_ref["referenceLocator"])
        return f"pkg:/{self.name}@{self.version}"


class SPDXSchema(BaseModel):
    model_config = ConfigDict(extra="allow")

    spdx_id: str = Field(..., alias="SPDXID")
    creation_info: dict[str, Any] = Field(..., alias="creationInfo")
    data_license: str = Field(..., alias="dataLicense")
    name: str
    spdx_version: str = Field(..., alias="spdxVersion")
    packages: list[SPDXPackage] = Field(default_factory=list)


class SPDX3Package(BaseModel):
    """Lenient parser for SPDX 3.0 software_Package elements."""

    model_config = ConfigDict(extra="allow")

    name: str = ""
    version: str = Field("", alias="software_packageVersion")
    spdx_id: str = Field("", alias="spdxId")
    type: str = ""

    @field_validator("name", "version", "spdx_id", "type", mode="before")
    @classmethod
    def read_non_string_as_absent(cls, value: Any) -> Any:
        """A value of the wrong type is read the same way a missing one is.

        This parser is the lenient one, and on most SPDX 3 documents it is the
        only one: ``spdx3_validation`` holds a document to the vendored
        official schema only where it claims a version that has one, so a
        legacy ``spdxVersion``/``elements`` document, or a bare "3.0" claim,
        reaches here unchecked. Every field above already defaults to "", so a
        package element carrying a number or an object where the spec wants a
        string has nothing a reader can use, exactly as if it had omitted the
        field.

        Strict typing here raised instead, out of ``SPDX3Schema.packages`` --
        a property, evaluated well past the upload handler's
        ``except ValidationError`` guard. The upload answered an unusable
        document with 400 "Invalid request", naming nothing the uploader could
        act on, and reported itself to Sentry as a server fault.
        """
        return value if isinstance(value, str) else ""

    @property
    def purl(self) -> str:
        # Deferred so this parsing module carries no import-time edge into the
        # plugins app; the helper is a pure function over the raw dict.
        from sbomify.apps.plugins.builtins._spdx3_helpers import spdx3_package_purl

        raw = self.model_dump(by_alias=False)
        raw.update(self.model_extra or {})
        return spdx3_package_purl(raw) or f"pkg:/{self.name}@{self.version}"


class SPDX3Schema(BaseModel):
    """Lenient parser for SPDX 3.0 documents.

    Accepts both spec-compliant (@context/@graph) and legacy (spdxVersion/elements)
    formats. A model_validator normalizes legacy → graph format so all downstream
    code only deals with the graph format.

    This class provides properties to extract typed elements from the graph and
    find the SpdxDocument element for document-level metadata (name, version, etc.).
    """

    model_config = ConfigDict(extra="allow", populate_by_name=True)

    context: str | list[Any] | dict[str, Any] = Field(alias="@context")
    graph: list[dict[str, Any]] = Field(alias="@graph")

    @model_validator(mode="before")
    @classmethod
    def normalize_legacy_format(cls, data: Any) -> Any:
        """Normalize legacy spdxVersion/elements format to @context/@graph."""
        if not isinstance(data, dict):
            return data

        # Already in spec-compliant format
        if "@context" in data and "@graph" in data:
            return data

        # Legacy format: has spdxVersion and elements
        if "spdxVersion" in data and "elements" in data:
            from .sbom_format_schemas.spdx_3_0 import _normalize_legacy_to_graph

            return _normalize_legacy_to_graph(data)

        raise ValueError(
            "Unsupported SPDX 3.0 document format: expected '@context'/'@graph' or "
            "legacy 'spdxVersion'/'elements' structure."
        )

    @property
    def _spdx_document(self) -> dict[str, Any] | None:
        """Find the SpdxDocument element in the graph."""
        for elem in self.graph:
            if elem.get("type") == "SpdxDocument":
                return elem
        return None

    @property
    def name(self) -> str:
        """Get document name from the SpdxDocument element."""
        doc = self._spdx_document
        if doc:
            return str(doc.get("name", ""))
        return ""

    @property
    def spec_version(self) -> str:
        """Get the spec version from CreationInfo in the graph, or legacy field."""
        # Check for legacy version stored during normalization
        legacy = getattr(self, "_legacy_specVersion", None)
        if legacy:
            return str(legacy)

        # Look for CreationInfo element in graph
        for elem in self.graph:
            if elem.get("type") == "CreationInfo":
                return str(elem.get("specVersion", "3.0.1"))

        # Look for creationInfo on any element
        for elem in self.graph:
            ci = elem.get("creationInfo")
            if isinstance(ci, dict) and "specVersion" in ci:
                return str(ci["specVersion"])

        return "3.0.1"

    @property
    def spdx_version(self) -> str:
        """Compatibility property: return SPDX-prefixed version string."""
        return f"SPDX-{self.spec_version}"

    @property
    def packages(self) -> _ReadAsAsked[SPDX3Package]:
        """Extract software_Package elements from the graph."""
        return _ReadAsAsked(SPDX3Package, [elem for elem in self.graph if elem.get("type") == "software_Package"])

    @property
    def relationships(self) -> list[dict[str, Any]]:
        """Extract Relationship elements from the graph."""
        return [elem for elem in self.graph if elem.get("type") == "Relationship"]


# Patch OrganizationalContact to ignore extra fields
cdx13.OrganizationalContact.model_config = ConfigDict(extra="ignore")
cdx14.OrganizationalContact.model_config = ConfigDict(extra="ignore")
cdx15.OrganizationalContact.model_config = ConfigDict(extra="ignore")
cdx16.OrganizationalContact.model_config = ConfigDict(extra="ignore")


# Product/Component CRUD schemas moved to core/schemas.py
