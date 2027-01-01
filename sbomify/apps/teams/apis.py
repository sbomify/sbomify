from __future__ import annotations

import re
import uuid
from collections.abc import Sequence
from pathlib import Path
from typing import Any, cast

from defusedxml.ElementTree import DefusedXMLParser, ParseError
from django.conf import settings
from django.core.cache import cache
from django.core.exceptions import ValidationError as DjangoValidationError
from django.core.files.uploadedfile import UploadedFile as DjangoUploadedFile
from django.db import IntegrityError, transaction
from django.db.models import QuerySet
from django.http import HttpRequest
from ninja import File, Router
from ninja.files import UploadedFile
from ninja.security import django_auth
from pydantic import BaseModel

from sbomify.apps.access_tokens.auth import PersonalAccessTokenAuth
from sbomify.apps.access_tokens.throttling import OnDemandTLSRateThrottle
from sbomify.apps.core.authz import ROLE_OWNER, can
from sbomify.apps.core.models import User
from sbomify.apps.core.object_store import StorageClient
from sbomify.apps.core.posthog_service import capture_for_request
from sbomify.apps.core.schemas import ErrorCode, ErrorResponse
from sbomify.apps.core.services.validation_response import validation_error_response
from sbomify.apps.core.utils import token_to_number
from sbomify.apps.teams.models import (
    ContactEntity,
    ContactProfile,
    ContactProfileContact,
    Invitation,
    Member,
    Workspace,
)
from sbomify.apps.teams.schemas import (
    AuthorContactSchema,
    BrandingInfo,
    BrandingInfoWithUrls,
    ContactEntityCreateSchema,
    ContactEntitySchema,
    ContactEntityUpdateSchema,
    ContactProfileContactSchema,
    ContactProfileCreateSchema,
    ContactProfileSchema,
    ContactProfileUpdateSchema,
    InvitationCreateSchema,
    InvitationSchema,
    MemberRoleSchema,
    MemberRoleUpdateSchema,
    MemberSchema,
    PendingInvitationSchema,
    SupplierCreateSchema,
    SupplierSchema,
    SupplierUpdateSchema,
    TeamDomainSchema,
    TeamPatchSchema,
    TeamSchema,
    TeamUpdateSchema,
    UpdateTeamBrandingSchema,
    UserSchema,
)
from sbomify.apps.teams.services.invitations import invite_member, list_invitations, revoke_invitation
from sbomify.apps.teams.services.members import change_member_role
from sbomify.apps.teams.services.suppliers import (
    create_supplier,
    delete_supplier,
    list_suppliers,
    update_supplier,
)
from sbomify.apps.teams.utils import (
    domain_names_workspace,
    domain_proof_required,
    on_demand_tls_cache_key,
    refresh_current_team_session,
    update_user_teams_session,
)
from sbomify.logging import getLogger

logger = getLogger(__name__)

_SLUG_PATTERN = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$")

router = Router(tags=["Workspaces"], auth=(PersonalAccessTokenAuth(), django_auth))


class FieldValue(BaseModel):
    value: str | bool | None


def _build_team_response(request: HttpRequest, team: Workspace) -> TeamSchema:
    current_user_id = getattr(getattr(request, "user", None), "id", None)
    # The settings pages show members and billing to admins and owners only, so
    # the API does too. Everyone keeps their own row and both counts, which the
    # workspaces page reads.
    sees_members = bool(can(request, "member:manage", team))
    sees_billing = bool(can(request, "billing:manage", team))

    members_data = [
        MemberSchema(
            id=member.id,
            user=(
                UserSchema(
                    id=member.user.id,
                    first_name=member.user.first_name,
                    last_name=member.user.last_name,
                    email=member.user.email,
                )
                if sees_members or member.user.id == current_user_id
                else UserSchema(id=member.user.id, first_name="", last_name="", email="")
            ),
            role=member.role,
            # One value, two names, while clients migrate off the old one.
            is_default_team=member.is_default_team,
            is_default_workspace=member.is_default_team,
            is_me=(current_user_id == member.user.id),
        )
        # Bots are excluded alongside guests: a role="bot" membership is the
        # synthetic identity behind an OIDC trusted-publisher binding, not a
        # person with access, and one appears per binding — six bindings filled
        # the workspace's member list with six "OIDC Bot" rows and counted them
        # towards the member total. Bindings are managed on their own settings
        # page, which is where removing that access belongs; the remove control
        # on a member row would have deleted the membership and left the binding
        # pointing at nothing. active_member_count and get_user_teams already
        # exclude them.
        for member in team.member_set.select_related("user").exclude(role__in=("guest", "bot")).all()
    ]

    invitations_data = [
        InvitationSchema(
            id=invitation.id,
            token=str(invitation.token) if sees_members else "",
            email=invitation.email if sees_members else "",
            role=invitation.granted_role,
            created_at=invitation.created_at,
            expires_at=invitation.expires_at,
        )
        for invitation in team.invitation_set.select_related("invited_by").all()
    ]

    return TeamSchema(
        key=team.key or "",
        name=team.name,
        slug=team.slug,
        is_public=team.is_public,
        created_at=team.created_at,
        billing_plan=team.billing_plan,
        billing_plan_limits=team.billing_plan_limits if sees_billing else None,
        has_completed_wizard=team.has_completed_wizard,
        custom_domain=team.custom_domain,
        custom_domain_validated=team.custom_domain_validated,
        custom_domain_verification_failures=team.custom_domain_verification_failures,
        custom_domain_last_checked_at=team.custom_domain_last_checked_at,
        can_set_private=team.can_be_private(),
        members=members_data,
        invitations=invitations_data,
    )


def _private_workspace_allowed(team: Workspace) -> bool:
    return team.can_be_private()


def _normalize_branding_payload(branding: dict[str, Any] | None) -> dict[str, Any]:
    """Normalize branding payload and apply default colors for empty values."""
    from sbomify.apps.teams.branding import DEFAULT_ACCENT_COLOR, DEFAULT_BRAND_COLOR

    data = (branding or {}).copy()
    # Strip None values so Pydantic schema defaults apply
    data = {k: v for k, v in data.items() if v is not None}
    # Apply defaults for empty or invalid color values
    # Empty strings or legacy #000000 values should use platform defaults
    if not data.get("brand_color"):
        data["brand_color"] = DEFAULT_BRAND_COLOR
    if not data.get("accent_color"):
        data["accent_color"] = DEFAULT_ACCENT_COLOR
    return data


@router.get(
    "/{team_key}/branding",
    response={200: BrandingInfoWithUrls, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse},
)
def get_team_branding(request: HttpRequest, team_key: str) -> tuple[int, Any]:
    """Get workspace branding information.

    Note: 'team_key' parameter name is kept for backward compatibility and represents the workspace key.
    """
    try:
        team_id = token_to_number(team_key)
    except ValueError:
        return 404, {"detail": "Workspace not found"}

    try:
        team = Workspace.objects.get(pk=team_id)
    except Workspace.DoesNotExist:
        return 404, {"detail": "Workspace not found"}

    user = cast(User, request.user)
    if not Member.objects.filter(user=user, team=team).exists():
        logger.warning(f"User {user.username} is not a member of team {team_key}")
        return 403, {"detail": "Forbidden"}

    if not can(request, "workspace:read", team):
        return 403, {"detail": "Forbidden", "error_code": ErrorCode.FORBIDDEN}

    branding_data = _normalize_branding_payload(team.branding_info)
    branding_info = BrandingInfo(**branding_data)
    response_data = {
        **branding_data,
        "icon_url": branding_info.brand_icon_url,
        "logo_url": branding_info.brand_logo_url,
    }
    return 200, BrandingInfoWithUrls(**response_data)


@router.patch(
    "/{team_key}/branding/{field}",
    response={200: BrandingInfoWithUrls, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse},
)
def update_team_branding_field(
    request: HttpRequest,
    team_key: str,
    field: str,
    data: FieldValue,
) -> tuple[int, Any]:
    """Update a single workspace branding field.

    Note: 'team_key' parameter name is kept for backward compatibility and represents the workspace key.
    """

    # Validate field name
    valid_fields = {"brand_color", "accent_color", "prefer_logo_over_icon", "icon", "logo"}
    if field not in valid_fields:
        return 400, {"detail": f"Invalid field. Must be one of: {', '.join(valid_fields)}"}

    try:
        team = Workspace.objects.get(pk=token_to_number(team_key))
    except (ValueError, Workspace.DoesNotExist):
        logger.warning(f"Workspace not found: {team_key}")
        return 404, {"detail": "Workspace not found"}

    if not can(request, "workspace:administer", team):
        return 403, {"detail": "Forbidden", "error_code": ErrorCode.FORBIDDEN}

    branding_data = _normalize_branding_payload(team.branding_info)
    current_branding = BrandingInfo(**branding_data)
    update_data = current_branding.model_dump()

    if field in ["icon", "logo"]:
        # A file key only ever comes from an upload; this endpoint can only clear it.
        if data.value is not None:
            return 400, {"detail": f"Upload a file to set the {field}. Send null to clear it."}
        if old_filename := update_data.get(field):
            try:
                delete_from_s3(team, field, old_filename)
            except Exception as e:
                logger.warning(f"Failed to delete old {field} file {old_filename}: {e}")
        update_data[field] = ""
    else:
        update_data[field] = data.value

    team.branding_info = update_data
    team.save()

    # Create a new BrandingInfo object with the updated data to get correct URLs
    updated_branding_data = _normalize_branding_payload(team.branding_info)
    updated_branding = BrandingInfo(**updated_branding_data)
    response_data = {
        **updated_branding_data,
        "icon_url": updated_branding.brand_icon_url,
        "logo_url": updated_branding.brand_logo_url,
    }
    return 200, BrandingInfoWithUrls(**response_data)


# Branding files are served straight from the public media bucket, so whether
# one is stored, and its extension and ContentType, follow from its bytes and
# never from the filename or type the client sent.
_INVALID_BRANDING_IMAGE = "Upload a PNG, JPEG or WebP image, or a plain SVG under 1 MB."
# Checking an SVG runs Python for every element and attribute, so SVGs get a size cap of their own.
_MAX_SVG_BYTES = 1024 * 1024

_SVG_ROOT = "{http://www.w3.org/2000/svg}svg"
# Elements a browser runs as HTML or MathML even inside an SVG document.
_LIVE_NAMESPACES = ("{http://www.w3.org/1999/xhtml}", "{http://www.w3.org/1998/Math/MathML}")
# An in-document reference or an embedded PNG, JPEG or WebP image, in an href or a CSS url().
# Anything else loads or runs something the check never saw.
_INERT_HREF = re.compile(r"#|data:image/(png|jpe?g|webp)[;,]")
# CSS that fetches from a plain string, or the start of a url() whose target _INERT_HREF checks.
_CSS_FETCH = re.compile(r"@import|image-set\(|url\(\s*['\"]?\s*")
_CSS_ESCAPE = re.compile(r"\\(?:([0-9a-f]{1,6})[ \t\n]?|(.))", re.IGNORECASE | re.DOTALL)


def _css_fetches(css: str) -> bool:
    """Whether ``css`` fetches anything but an in-document reference or an embedded raster image."""
    if "\\" in css:
        # Decode escapes as a browser does, where CRLF, CR and form feed each read as one line break.
        css = _CSS_ESCAPE.sub(
            lambda escape: chr(min(int(escape[1], 16), 0x10FFFF)) if escape[1] else escape[2],
            re.sub(r"\r\n?|\f", "\n", css),
        )
    css = css.lower()
    return any(
        not fetch[0].startswith("url(") or not _INERT_HREF.match(css, fetch.end()) for fetch in _CSS_FETCH.finditer(css)
    )


class _InertSvgTarget:
    """Parser target that raises at the first thing a browser could run or fetch.

    It keeps no element, so no tree builds up, only the text of a style sheet it is inside.
    """

    root_seen = False
    style_sheet: list[str] | None = None

    def start(self, tag: str, attrib: dict[str, str]) -> None:
        if not self.root_seen and tag != _SVG_ROOT:
            raise ValueError("not an SVG")
        self.root_seen = True
        # A browser drops an element inside a style sheet and joins the text on either side of it.
        if self.style_sheet is not None:
            raise ValueError("element inside a style sheet")
        element = tag.rpartition("}")[2]
        if element == "script" or tag.startswith(_LIVE_NAMESPACES):
            raise ValueError("script, HTML or MathML element")
        if element == "style":
            self.style_sheet = []
        for attribute, value in attrib.items():
            name = attribute.rpartition("}")[2].lower()
            animated = value.strip().rpartition(":")[2].lower() if name == "attributename" else ""
            if (
                name.startswith("on")
                or name in ("base", "ping")
                or animated in ("href", "base", "ping")
                or animated.startswith("on")
            ):
                raise ValueError("event handler, xml:base, ping or animated href")
            if name == "href" and not _INERT_HREF.match(value.strip().lower()):
                raise ValueError("href that leaves the document")
            # Presentation attributes, style and animation values are CSS, and none of them has a namespace.
            if "}" not in attribute and _css_fetches(value):
                raise ValueError("CSS that fetches")

    def data(self, text: str) -> None:
        if self.style_sheet is not None:
            self.style_sheet.append(text)

    def end(self, tag: str) -> None:
        if self.style_sheet is not None:
            if _css_fetches("".join(self.style_sheet)):
                raise ValueError("CSS that fetches")
            self.style_sheet = None

    def pi(self, target: str, data: str) -> None:
        raise ValueError("processing instruction")


def _is_inert_svg(data: bytes) -> bool:
    """Whether ``data`` is an SVG that runs nothing and fetches nothing when opened on its own.

    Checked, never cleaned: a file is stored exactly as uploaded or not at all.
    A DTD is refused because its entities and attribute defaults add content the
    markup does not show, xml:base because it re-points every in-document href,
    ping because following a link sends a request to it, and an animation of an
    href, an event handler, xml:base or ping because it swaps the checked value
    for another once the image loads. CSS gets the href rule:
    a url() stays in the document or holds a raster image, and @import and
    image-set(), which fetch from a plain string, are refused.
    """
    parser = DefusedXMLParser(target=_InertSvgTarget(), forbid_dtd=True)
    try:
        parser.feed(data)
        parser.close()
    except (ParseError, ValueError, LookupError):
        return False
    return True


def _branding_image_type(data: bytes) -> tuple[str, str] | None:
    """The extension and ContentType to store a branding image under, or None to reject it."""
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png", "image/png"
    if data.startswith(b"\xff\xd8\xff"):
        return ".jpg", "image/jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return ".webp", "image/webp"
    if len(data) <= _MAX_SVG_BYTES and _is_inert_svg(data):
        return ".svg", "image/svg+xml"
    return None


def generate_branding_filename(team: Workspace, field: str, extension: str) -> str:
    unique_id = str(uuid.uuid4())
    return f"team_{team.key}_{field}_{unique_id}{extension}"


def upload_to_s3(
    filename: str,
    data: bytes,
    content_type: str,
) -> None:
    s3_client = StorageClient("MEDIA")
    s3_client.upload_media(filename, data, content_type)


def _is_own_branding_key(team: Workspace, field: str, filename: str) -> bool:
    """True when the key is one this workspace's uploads generate, current or legacy."""
    if "/" in filename:
        return False
    if filename.startswith(f"team_{team.key}_{field}_"):
        return True
    suffix = Path(filename).suffix
    return bool(suffix) and filename == f"{team.key}_{field}{suffix}"


def delete_from_s3(team: Workspace, field: str, filename: str) -> None:
    """Delete a replaced or cleared branding file, only if this workspace uploaded it."""
    if not _is_own_branding_key(team, field, filename):
        logger.warning(f"Not deleting {field} key {filename!r}: not an upload of workspace {team.key}")
        return
    s3_client = StorageClient("MEDIA")
    s3_client.delete_object(settings.AWS_MEDIA_STORAGE_BUCKET_NAME, filename)


def _delete_branding_files(team: Workspace, files: Sequence[tuple[str, str]]) -> None:
    for field, filename in files:
        try:
            delete_from_s3(team, field, filename)
        except Exception as e:
            logger.warning(f"Failed to delete branding file {filename}: {e}")


def _refresh_workspace_list_session(request: HttpRequest) -> None:
    """Recompute the cached workspace list after a rename.

    Only for callers that already carry one. SessionMiddleware hands every
    request a lazy SessionStore, so writing to it unconditionally would mint a
    session row and a Set-Cookie for token clients that never asked for one.
    """
    session = getattr(request, "session", None)
    user = getattr(request, "user", None)
    if session is None or user is None or not user.is_authenticated:
        return

    # Refresh a workspace list only where one already exists. session_key alone
    # is the unloaded cookie value, so a token client sending a stale sessionid
    # would pass that check and then get a fresh session minted on write. Reading
    # a key loads the store, and a dead key loads as empty.
    if "user_workspaces" not in session:
        return

    update_user_teams_session(request, user)


@router.put(
    "/{team_key}/branding",
    response={200: BrandingInfoWithUrls, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse},
)
def update_team_branding(
    request: HttpRequest,
    team_key: str,
    payload: UpdateTeamBrandingSchema,
) -> tuple[int, Any]:
    # TODO: has to be in middleware or decorator or anything else
    try:
        team = Workspace.objects.get(pk=token_to_number(team_key))
    except (ValueError, Workspace.DoesNotExist):
        logger.warning(f"Workspace not found: {team_key}")
        return 404, {"detail": "Workspace not found"}

    if not can(request, "workspace:administer", team):
        return 403, {"detail": "Forbidden", "error_code": ErrorCode.FORBIDDEN}

    # Check every new file before storing any, so a rejected logo cannot leave a new icon half-applied.
    # Each file is read again for its upload, so only one sits in memory at a time.
    images: dict[str, tuple[DjangoUploadedFile, str, str]] = {}
    for field in ["icon", "logo"]:
        if (file := request.FILES.get(field)) and not getattr(payload, f"{field}_pending_deletion", False):
            file.seek(0)
            # A raster is typed by its signature and a longer SVG fails the cap, so one byte past it is enough.
            if not (image_type := _branding_image_type(file.read(_MAX_SVG_BYTES + 1))):
                return 400, {"detail": _INVALID_BRANDING_IMAGE, "error_code": ErrorCode.VALIDATION_ERROR}
            images[field] = (file, *image_type)

    # TODO: has to be a separate model
    branding_data = _normalize_branding_payload(team.branding_info)
    branding_info = BrandingInfo(**branding_data).model_dump()

    # Old files go only once the new keys are committed. A failed upload or save removes this request's uploads.
    uploaded: list[tuple[str, str]] = []
    replaced: list[tuple[str, str]] = []
    for field in ["icon", "logo"]:
        old_filename = branding_info.get(field)

        if getattr(payload, f"{field}_pending_deletion", False):
            branding_info[field] = ""
        elif field in images:
            file, extension, content_type = images[field]
            branding_info[field] = generate_branding_filename(team, field, extension)
            file.seek(0)

            try:
                upload_to_s3(branding_info[field], file.read(), content_type)
            except Exception:
                logger.exception(f"Failed to upload {field} file {branding_info[field]}")
                _delete_branding_files(team, [*uploaded, (field, branding_info[field])])
                raise
            uploaded.append((field, branding_info[field]))
        else:
            continue

        if old_filename:
            replaced.append((field, old_filename))

    branding_info["brand_color"] = payload.brand_color or branding_info.get("brand_color")
    branding_info["accent_color"] = payload.accent_color or branding_info.get("accent_color")
    if payload.prefer_logo_over_icon is not None:
        branding_info["prefer_logo_over_icon"] = payload.prefer_logo_over_icon
    if payload.branding_enabled is not None:
        branding_info["branding_enabled"] = payload.branding_enabled

    team.branding_info = branding_info
    try:
        team.save(update_fields=["branding_info"])
    except Exception:
        _delete_branding_files(team, uploaded)
        raise
    transaction.on_commit(lambda: _delete_branding_files(team, replaced))

    updated_branding_data = _normalize_branding_payload(team.branding_info)
    updated_branding = BrandingInfo(**updated_branding_data)
    response_data = {
        **updated_branding_data,
        "icon_url": updated_branding.brand_icon_url,
        "logo_url": updated_branding.brand_logo_url,
    }
    return 200, BrandingInfoWithUrls(**response_data)


@router.post(
    "/{team_key}/branding/upload/{file_type}",
    response={200: BrandingInfoWithUrls, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse},
)
def upload_branding_file(
    request: HttpRequest,
    team_key: str,
    file_type: str,
    file: File[UploadedFile],
) -> tuple[int, Any]:
    """Upload workspace branding files (icon or logo).

    Note: 'team_key' parameter name is kept for backward compatibility and represents the workspace key.
    """
    if file_type not in ["icon", "logo"]:
        return 400, {"detail": "Invalid file type. Must be 'icon' or 'logo'"}

    try:
        team = Workspace.objects.get(pk=token_to_number(team_key))
    except (ValueError, Workspace.DoesNotExist):
        return 404, {"detail": "Workspace not found"}

    if not can(request, "workspace:administer", team):
        return 403, {"detail": "Forbidden", "error_code": ErrorCode.FORBIDDEN}

    file.seek(0)
    # As in update_team_branding, one byte past the SVG cap is enough to type the file.
    if not (image_type := _branding_image_type(file.read(_MAX_SVG_BYTES + 1))):
        return 400, {"detail": _INVALID_BRANDING_IMAGE, "error_code": ErrorCode.VALIDATION_ERROR}

    branding_data = _normalize_branding_payload(team.branding_info)
    current_branding = BrandingInfo(**branding_data)
    update_data = current_branding.model_dump()
    s3_client = StorageClient("MEDIA")

    # Generate new filename first
    extension, content_type = image_type
    new_filename = generate_branding_filename(team, file_type, extension)
    old_filename = update_data.get(file_type)

    # Upload new file first
    file.seek(0)
    s3_client.upload_media(new_filename, file.read(), content_type)

    try:
        # Update database atomically
        with transaction.atomic():
            update_data[file_type] = new_filename
            team.branding_info = update_data
            team.save()

        # Only delete old file after successful database commit
        if old_filename:
            try:
                delete_from_s3(team, file_type, old_filename)
            except Exception as e:
                logger.warning(f"Failed to delete old {file_type} file {old_filename}: {e}")

    except Exception:
        # Database save failed, clean up the new file we just uploaded
        try:
            s3_client.delete_object(settings.AWS_MEDIA_STORAGE_BUCKET_NAME, new_filename)
        except Exception as cleanup_error:
            logger.error(f"Failed to cleanup uploaded file {new_filename} after database error: {cleanup_error}")
        raise

    # Create a new BrandingInfo object with the updated data to get correct URLs
    updated_branding_data = _normalize_branding_payload(team.branding_info)
    updated_branding = BrandingInfo(**updated_branding_data)
    response_data = {
        **updated_branding_data,
        "icon_url": updated_branding.brand_icon_url,
        "logo_url": updated_branding.brand_logo_url,
    }
    return 200, BrandingInfoWithUrls(**response_data)


def _get_team_and_membership_role(
    request: HttpRequest, workspace_key: str
) -> tuple[Workspace | None, str | None, tuple[int, dict[str, str]] | None]:
    user = cast(User, request.user)

    try:
        team_id = token_to_number(workspace_key)
    except ValueError:
        return None, None, (404, {"detail": "Workspace not found"})

    try:
        team = Workspace.objects.get(pk=team_id)
    except Workspace.DoesNotExist:
        return None, None, (404, {"detail": "Workspace not found"})

    membership = Member.objects.filter(user=user, team=team).first()
    if not membership:
        return None, None, (403, {"detail": "Forbidden"})
    if membership.role == "guest":
        return None, None, (403, {"detail": "Guest members can only access public pages"})

    return team, membership.role, None


def _user_can_manage_profiles(role: str | None) -> bool:
    return role in {"owner", "admin"}


def _clean_url_list(urls: list[str]) -> list[str]:
    unique = []
    for url in urls:
        if url and url not in unique:
            unique.append(url)
    return unique


def _get_team_owner_email(team: Workspace) -> str:
    """Get the team owner's email for fallback purposes."""
    owner = Member.objects.filter(team=team, role="owner").select_related("user").first()
    return owner.user.email if owner and owner.user and owner.user.email else "no-reply@sbomify.com"


def _upsert_entity_contacts(
    entity: ContactEntity, contacts: list[ContactProfileContactSchema] | None, fallback_email: str
) -> None:
    """Create or update contacts for an entity.

    For backward compatibility, this function allows empty contacts for legacy API.
    The new entity-based API enforces contacts in _upsert_entities().

    Contacts can have role flags (is_author, is_security_contact, is_technical_contact).
    """
    # Filter valid contacts
    valid_contacts = [c for c in (contacts or []) if c and c.name]

    # For backward compatibility, allow empty contacts (legacy API doesn't require them)
    if not valid_contacts:
        return

    entity.contacts.all().delete()

    for order, contact in enumerate(valid_contacts):
        # Email validation: schema validates contact.email format; fallback_email is either
        # a validated user email from DB or static 'no-reply@sbomify.com'
        entity.contacts.create(
            name=contact.name,
            email=contact.email or fallback_email,
            phone=contact.phone,
            order=order,
            is_author=contact.is_author,
            is_security_contact=contact.is_security_contact,
            is_technical_contact=contact.is_technical_contact,
        )


def _upsert_entities(
    profile: ContactProfile,
    entities: Sequence[ContactEntityCreateSchema | ContactEntityUpdateSchema] | None,
    fallback_email: str,
    is_update: bool = False,
) -> None:
    """Create or update entities and their contacts (CycloneDX aligned)."""
    # Early return if no entities provided (None = don't modify, [] = also skip to prevent accidental deletion)
    if not entities:
        return

    # Filter out None/invalid entities and validate we have at least one valid entity
    valid_entities = [e for e in entities if e]
    if not valid_entities:
        # All entities are None/invalid - skip to prevent accidental deletion
        return

    # Validate each entity has at least one contact (CycloneDX requirement for new API)
    # Note: This validation only applies to the new entity-based API (payload.entities).
    # The legacy flat-field API (company, supplier_name, etc.) doesn't require contacts
    # for backward compatibility - see _upsert_entity_contacts for that handling.
    for entity_data in valid_entities:
        contacts = getattr(entity_data, "contacts", None)
        if not contacts:
            entity_name = getattr(entity_data, "name", None) or "Entity"
            raise ValueError(f"Entity '{entity_name}' must have at least one contact")

    # Collect IDs of entities that are being updated (not new ones)
    existing_ids = [getattr(e, "id") for e in valid_entities if getattr(e, "id", None)]

    if is_update:
        # Reject IDs that are not part of this profile *before* deleting anything:
        # the delete below removes every entity not named in ``existing_ids``, so a
        # foreign or stale ID would wipe the profile and then be skipped by the
        # update loop, committing an empty profile.
        if existing_ids:
            known_ids = set(profile.entities.filter(id__in=existing_ids).values_list("id", flat=True))
            unknown_ids = [entity_id for entity_id in existing_ids if entity_id not in known_ids]
            if unknown_ids:
                raise ValueError(f"Entity '{unknown_ids[0]}' does not belong to this contact profile.")

        profile.entities.exclude(id__in=existing_ids).delete()

    for entity_data in valid_entities:
        entity_id = getattr(entity_data, "id", None) if is_update else None

        if entity_id:
            try:
                entity = profile.entities.get(id=entity_id)
                for field in ["name", "email", "phone", "address", "is_manufacturer", "is_supplier", "is_author"]:
                    value = getattr(entity_data, field, None)
                    if value is not None:
                        setattr(entity, field, value)
                if entity_data.website_urls is not None:
                    entity.website_urls = _clean_url_list(entity_data.website_urls)
                # For non-author-only entities, use fallback_email if empty
                if not entity.is_author_only and not entity.email:
                    entity.email = fallback_email
                # Model's save() calls full_clean() automatically
                entity.save()
            except ContactEntity.DoesNotExist:
                # IDs are validated above, so this is only reachable if a concurrent
                # write removed the row mid-transaction. Fail the update so it rolls
                # back instead of silently committing a profile with fewer entities.
                logger.warning(
                    "Entity %s vanished from profile %s during update",
                    entity_id,
                    profile.id,
                )
                raise ValueError(f"Entity '{entity_id}' does not belong to this contact profile.") from None
        else:
            # Check if this is an author-only entity
            is_author_only = (
                getattr(entity_data, "is_author", False)
                and not getattr(entity_data, "is_manufacturer", False)
                and not getattr(entity_data, "is_supplier", False)
            )

            # Create new entity - validation enforced by schema and model clean()
            entity = ContactEntity(
                profile=profile,
                name=entity_data.name or "",  # Can be empty for author-only
                email=entity_data.email or (fallback_email if not is_author_only else ""),
                phone=entity_data.phone or "",
                address=entity_data.address or "",
                website_urls=_clean_url_list(entity_data.website_urls or []),
                is_manufacturer=entity_data.is_manufacturer or False,
                is_supplier=entity_data.is_supplier or False,
                is_author=getattr(entity_data, "is_author", False),
            )
            # Model's save() calls full_clean() automatically
            entity.save()

        contacts = getattr(entity_data, "contacts", None)
        if contacts is not None:
            _upsert_entity_contacts(entity, contacts, fallback_email)


def _upsert_authors(
    profile: ContactProfile,
    authors: list[AuthorContactSchema] | None,
    fallback_email: str,
) -> None:
    """Create or update author contacts as ContactProfileContact with is_author=True.

    Authors are now stored as ContactProfileContact records within entities.
    This function maintains backward compatibility by accepting the authors array
    and creating contacts with is_author=True in the first entity of the profile.
    """
    if authors is None:
        return

    # Get or create an entity to hold the authors
    entity = profile.entities.first()
    if not entity:
        # Create a default entity if none exists
        from sbomify.apps.core.utils import generate_id

        first_author = authors[0] if authors else None
        entity = ContactEntity.objects.create(
            id=generate_id(),
            profile=profile,
            name=profile.name or "Default Entity",
            email=first_author.email if first_author and first_author.email else fallback_email,
            is_manufacturer=True,
            is_supplier=True,
        )

    # Clear existing author flags on contacts in this profile
    ContactProfileContact.objects.filter(entity__profile=profile, is_author=True).update(is_author=False)

    for order, author in enumerate(authors):
        if not author.name:
            continue

        # Check if contact already exists
        existing = ContactProfileContact.objects.filter(
            entity=entity, name=author.name, email=author.email or fallback_email
        ).first()

        if existing:
            existing.is_author = True
            existing.order = order
            existing.save(update_fields=["is_author", "order"])
        else:
            from sbomify.apps.core.utils import generate_id

            ContactProfileContact.objects.create(
                id=generate_id(),
                entity=entity,
                name=author.name,
                email=author.email or fallback_email,
                phone=author.phone,
                order=order,
                is_author=True,
            )


def serialize_contact_profile(profile: ContactProfile) -> ContactProfileSchema:
    """Serialize a contact profile with entities, authors, and legacy fields for backward compatibility.

    Note: For optimal performance, the profile should be prefetched with:
        .prefetch_related("entities", "entities__contacts")
    Without prefetching, this function will cause N+1 queries.

    Authors are computed from entity contacts with is_author=True.
    """
    entities = []
    first_entity = None
    first_entity_contacts = []
    all_authors = []  # Collect authors from all entities

    for entity in profile.entities.all():
        entity_contacts = []
        for c in entity.contacts.all():
            contact_schema = ContactProfileContactSchema(
                name=c.name,
                email=c.email,
                phone=c.phone,
                order=c.order,
                is_author=c.is_author,
                is_security_contact=c.is_security_contact,
                is_technical_contact=c.is_technical_contact,
            )
            entity_contacts.append(contact_schema)

            # Collect authors for backward-compatible authors field
            if c.is_author:
                all_authors.append(
                    AuthorContactSchema(
                        name=c.name,
                        email=c.email,
                        phone=c.phone,
                        order=c.order,
                    )
                )

        # Capture first entity for legacy fields (avoids extra .first() query)
        if first_entity is None:
            first_entity = entity
            first_entity_contacts = entity_contacts

        entities.append(
            ContactEntitySchema(
                id=entity.id,
                name=entity.name or None,
                email=entity.email or None,
                phone=entity.phone or None,
                address=entity.address or None,
                website_urls=_clean_url_list(entity.website_urls or []),
                is_manufacturer=entity.is_manufacturer,
                is_supplier=entity.is_supplier,
                is_author=entity.is_author,
                contacts=entity_contacts,
                created_at=entity.created_at.isoformat(),
                updated_at=entity.updated_at.isoformat(),
            )
        )

    # Use the first entity captured during iteration (avoids .first() query)
    legacy_contacts = first_entity_contacts

    return ContactProfileSchema(
        id=profile.id,
        name=profile.name,
        entities=entities,
        authors=all_authors,  # Computed from entity contacts with is_author=True
        company=first_entity.name if first_entity else None,
        supplier_name=first_entity.name if first_entity else None,
        vendor=first_entity.name if first_entity else None,
        email=first_entity.email if first_entity else None,
        phone=first_entity.phone if first_entity else None,
        address=first_entity.address if first_entity else None,
        website_urls=_clean_url_list(first_entity.website_urls or []) if first_entity else [],
        contacts=legacy_contacts,
        is_default=profile.is_default,
        is_component_private=profile.is_component_private,
        created_at=profile.created_at.isoformat(),
        updated_at=profile.updated_at.isoformat(),
    )


@router.get(
    "/{team_key}/contact-profiles",
    response={200: list[ContactProfileSchema], 403: ErrorResponse, 404: ErrorResponse},
)
def list_contact_profiles(request: HttpRequest, team_key: str) -> tuple[int, Any]:
    """List contact profiles for a workspace.

    All team members can view contact profiles, but only owners and admins can manage them.
    Component-private profiles (is_component_private=True) are excluded from the list
    as they are managed through component metadata, not at workspace level.
    """
    team, role, error = _get_team_and_membership_role(request, team_key)
    if error:
        return error

    assert team is not None  # guaranteed when error is None
    if not can(request, "workspace:read", team):
        return 403, {"detail": "Forbidden", "error_code": ErrorCode.FORBIDDEN}

    # Allow all team members to view contact profiles (for use in component metadata)
    # Exclude component-private profiles as they're managed through component metadata
    profiles = (
        ContactProfile.objects.filter(team=team, is_component_private=False)
        .prefetch_related("entities", "entities__contacts")
        .order_by("-is_default", "name")
    )
    return 200, [serialize_contact_profile(profile) for profile in profiles]


@router.get(
    "/{team_key}/contact-profiles/{profile_id}",
    response={200: ContactProfileSchema, 403: ErrorResponse, 404: ErrorResponse},
)
def get_contact_profile(
    request: HttpRequest, team_key: str, profile_id: str, return_instance: bool = False
) -> tuple[int, Any]:
    """Get a specific contact profile.

    All team members can view contact profiles, but only owners and admins can manage them.
    """
    team, role, error = _get_team_and_membership_role(request, team_key)
    if error:
        return error

    assert team is not None  # guaranteed when error is None
    if not can(request, "workspace:read", team):
        return 403, {"detail": "Forbidden", "error_code": ErrorCode.FORBIDDEN}

    # Allow all team members to view contact profiles (for use in component metadata)
    try:
        profile = ContactProfile.objects.prefetch_related("entities", "entities__contacts").get(
            team=team, pk=profile_id
        )
    except ContactProfile.DoesNotExist:
        return 404, {"detail": "Contact profile not found"}

    response = profile if return_instance else serialize_contact_profile(profile)
    return 200, response


@router.post(
    "/{team_key}/contact-profiles",
    response={201: ContactProfileSchema, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse},
)
def create_contact_profile(request: HttpRequest, team_key: str, payload: ContactProfileCreateSchema) -> tuple[int, Any]:
    """Create a new contact profile for the workspace."""
    team, role, error = _get_team_and_membership_role(request, team_key)
    if error:
        return error

    if not _user_can_manage_profiles(role):
        return 403, {"detail": "Only owners and admins can manage contact profiles"}

    assert team is not None  # guaranteed when error is None
    # can() also enforces token workspace/action scope — the membership role
    # check above alone would let a token scoped to another workspace write here.
    if not can(request, "workspace:manage", team):
        return 403, {"detail": "Forbidden", "error_code": ErrorCode.FORBIDDEN}

    try:
        with transaction.atomic():
            profile = ContactProfile.objects.create(
                team=team,
                name=payload.name,
                is_default=payload.is_default,
            )

            fallback_email = _get_team_owner_email(team)

            # Handle entity-based structure (new API)
            if payload.entities is not None:
                _upsert_entities(profile, payload.entities, fallback_email)
            elif any(
                [
                    payload.company,
                    payload.supplier_name,
                    payload.vendor,
                    payload.email,
                    payload.phone,
                    payload.address,
                    payload.website_urls,
                    payload.contacts,
                ]
            ):
                # Handle legacy flat fields (backward compatibility)
                # Derive roles from legacy fields:
                # - company/vendor => manufacturer
                # - supplier_name => supplier
                # If neither is supplied, default to manufacturer-only (legacy behavior)
                entity_name = payload.company or payload.supplier_name or payload.vendor or "Default Entity"
                entity_email = payload.email or fallback_email
                has_company_or_vendor = bool(payload.company or payload.vendor)
                has_supplier_name = bool(payload.supplier_name)
                is_manufacturer = has_company_or_vendor or not has_supplier_name
                is_supplier = has_supplier_name

                entity = profile.entities.create(
                    name=entity_name,
                    email=entity_email,
                    phone=payload.phone or "",
                    address=payload.address or "",
                    website_urls=_clean_url_list(payload.website_urls or []),
                    is_manufacturer=is_manufacturer,
                    is_supplier=is_supplier,
                )
                if payload.contacts:
                    _upsert_entity_contacts(entity, payload.contacts, fallback_email)

            # Handle authors (CycloneDX aligned - individuals, not organizations)
            if payload.authors:
                _upsert_authors(profile, payload.authors, fallback_email)

            if not profile.entities.exists():
                raise ValueError("Add at least one entity before creating a contact profile.")

        # Re-fetch with prefetch_related for efficient serialization
        profile = ContactProfile.objects.prefetch_related("entities", "entities__contacts").get(pk=profile.pk)
        return 201, serialize_contact_profile(profile)
    except ValueError as e:
        return 400, {"detail": str(e)}
    except DjangoValidationError as ve:
        return validation_error_response(ve, "contact entity", scope_label="contact profile")
    except IntegrityError as e:
        # The atomic block touches ContactProfile, ContactEntity, AND
        # ContactProfileContact — each with its own unique constraints
        # (profile name, entity name per profile, contact name+email per
        # entity). ``full_clean()`` covers all three at the model layer,
        # so this branch is a backstop for genuine concurrent-write races
        # where validate_unique() passed and a DB constraint then fired.
        # Log the underlying exception so operators can identify which
        # constraint tripped; return a non-specific 400 rather than
        # presuming the failure was the profile name.
        logger.warning("IntegrityError in contact-profile handler: %s", e)
        return 400, {
            "detail": "Could not save contact profile due to a database constraint (possibly a duplicate name)",
            "error_code": ErrorCode.DUPLICATE_NAME,
        }


@router.patch(
    "/{team_key}/contact-profiles/{profile_id}",
    response={200: ContactProfileSchema, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse},
)
def update_contact_profile(
    request: HttpRequest, team_key: str, profile_id: str, payload: ContactProfileUpdateSchema
) -> tuple[int, Any]:
    """Update an existing contact profile."""
    team, role, error = _get_team_and_membership_role(request, team_key)
    if error:
        return error

    if not _user_can_manage_profiles(role):
        return 403, {"detail": "Only owners and admins can manage contact profiles"}

    assert team is not None  # guaranteed when error is None
    if not can(request, "workspace:manage", team):
        return 403, {"detail": "Forbidden", "error_code": ErrorCode.FORBIDDEN}

    try:
        profile = ContactProfile.objects.prefetch_related("entities", "entities__contacts").get(
            team=team, pk=profile_id
        )
    except ContactProfile.DoesNotExist:
        return 404, {"detail": "Contact profile not found"}

    try:
        with transaction.atomic():
            # Update profile name if provided
            if payload.name is not None:
                profile.name = payload.name
            if payload.is_default is not None:
                profile.is_default = payload.is_default
            profile.save()

            fallback_email = _get_team_owner_email(team)

            # Handle entity-based structure (new API)
            if payload.entities is not None:
                _upsert_entities(profile, payload.entities, fallback_email, is_update=True)
            # Handle legacy flat fields (backward compatibility)
            elif any(
                [
                    payload.company,
                    payload.supplier_name,
                    payload.vendor,
                    payload.email,
                    payload.phone,
                    payload.address,
                    payload.website_urls is not None,
                    payload.contacts is not None,
                ]
            ):
                first_entity = profile.entities.first()
                if first_entity:
                    if payload.company is not None:
                        first_entity.name = payload.company or first_entity.name
                    if payload.email is not None:
                        first_entity.email = payload.email or fallback_email
                    if payload.phone is not None:
                        first_entity.phone = payload.phone
                    if payload.address is not None:
                        first_entity.address = payload.address
                    if payload.website_urls is not None:
                        first_entity.website_urls = _clean_url_list(payload.website_urls)
                    # Set manufacturer and supplier for backward compatibility
                    first_entity.is_manufacturer = True
                    first_entity.is_supplier = True
                    first_entity.full_clean()
                    first_entity.save()

                    if payload.contacts is not None:
                        _upsert_entity_contacts(first_entity, payload.contacts, fallback_email)
                else:
                    # No entity exists, create one from legacy fields
                    entity_name = payload.company or payload.supplier_name or payload.vendor or "Default Entity"
                    entity_email = payload.email or fallback_email
                    entity = profile.entities.create(
                        name=entity_name,
                        email=entity_email,
                        phone=payload.phone or "",
                        address=payload.address or "",
                        website_urls=_clean_url_list(payload.website_urls or []),
                        is_manufacturer=True,
                        is_supplier=False,
                    )
                    if payload.contacts:
                        _upsert_entity_contacts(entity, payload.contacts, fallback_email)

            # Handle authors (CycloneDX aligned - individuals, not organizations)
            if payload.authors is not None:
                _upsert_authors(profile, payload.authors, fallback_email)

            # Same postcondition as creation, enforced inside the transaction so an
            # update that would empty the profile rolls back entirely.
            if not profile.entities.exists():
                raise ValueError("Add at least one entity before saving a contact profile.")

        # Re-fetch with prefetch_related for efficient serialization
        profile = ContactProfile.objects.prefetch_related("entities", "entities__contacts").get(pk=profile.pk)
        return 200, serialize_contact_profile(profile)
    except ValueError as e:
        return 400, {"detail": str(e)}
    except DjangoValidationError as ve:
        return validation_error_response(ve, "contact entity", scope_label="contact profile")
    except IntegrityError as e:
        # The atomic block touches ContactProfile, ContactEntity, AND
        # ContactProfileContact — each with its own unique constraints
        # (profile name, entity name per profile, contact name+email per
        # entity). ``full_clean()`` covers all three at the model layer,
        # so this branch is a backstop for genuine concurrent-write races
        # where validate_unique() passed and a DB constraint then fired.
        # Log the underlying exception so operators can identify which
        # constraint tripped; return a non-specific 400 rather than
        # presuming the failure was the profile name.
        logger.warning("IntegrityError in contact-profile handler: %s", e)
        return 400, {
            "detail": "Could not save contact profile due to a database constraint (possibly a duplicate name)",
            "error_code": ErrorCode.DUPLICATE_NAME,
        }


@router.delete(
    "/{team_key}/contact-profiles/{profile_id}",
    response={204: None, 403: ErrorResponse, 404: ErrorResponse},
)
def delete_contact_profile(request: HttpRequest, team_key: str, profile_id: str) -> tuple[int, Any]:
    """Delete a workspace contact profile."""
    team, role, error = _get_team_and_membership_role(request, team_key)
    if error:
        return error

    if not _user_can_manage_profiles(role):
        return 403, {"detail": "Only owners and admins can manage contact profiles"}

    assert team is not None  # guaranteed when error is None
    if not can(request, "workspace:manage", team):
        return 403, {"detail": "Forbidden", "error_code": ErrorCode.FORBIDDEN}

    try:
        profile = ContactProfile.objects.get(team=team, pk=profile_id)
    except ContactProfile.DoesNotExist:
        return 404, {"detail": "Contact profile not found"}

    profile.delete()
    return 204, None


@router.put(
    "/{team_key}",
    response={200: TeamSchema, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse},
)
def update_team(request: HttpRequest, team_key: str, payload: TeamUpdateSchema) -> tuple[int, Any]:
    """Update workspace information.

    Note: 'team_key' parameter name is kept for backward compatibility and represents the workspace key.
    """
    try:
        team_id = token_to_number(team_key)
    except ValueError:
        return 404, {"detail": "Workspace not found"}

    try:
        team = Workspace.objects.get(pk=team_id)
    except Workspace.DoesNotExist:
        return 404, {"detail": "Workspace not found"}

    if not can(request, "workspace:administer", team):
        return 403, {"detail": "Forbidden", "error_code": ErrorCode.FORBIDDEN}

    try:
        with transaction.atomic():
            team.name = payload.name
            if payload.is_public is not None:
                if payload.is_public is False and not _private_workspace_allowed(team):
                    return 403, {"detail": "Disabling the Trust Center is available on Business or Enterprise plans."}
                team.is_public = payload.is_public
            team.save()

        # The navbar reads the session's current_team; without this the old
        # name survives every reload until the session cache expires. The
        # sidebar and header are also cached fragments keyed on
        # ``user_teams_version``, so the workspace list has to be recomputed
        # too or the switcher keeps the old name regardless.
        refresh_current_team_session(request, team)
        _refresh_workspace_list_session(request)

        return 200, _build_team_response(request, team)

    except IntegrityError:
        return 400, {"detail": "A team with this name already exists"}
    except ValueError as exc:
        logger.warning(f"Invalid billing plan for team {team_key}: {exc}")
        return 400, {"detail": str(exc)}
    except Exception as e:
        logger.error(f"Error updating team {team_key}: {e}")
        return 400, {"detail": "Invalid request"}


@router.patch(
    "/{team_key}",
    response={200: TeamSchema, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse},
)
def patch_team(request: HttpRequest, team_key: str, payload: TeamPatchSchema) -> tuple[int, Any]:
    """Partially update workspace information.

    Note: 'team_key' parameter name is retained for backward compatibility and represents the workspace key.
    """
    try:
        team_id = token_to_number(team_key)
    except ValueError:
        return 404, {"detail": "Workspace not found"}

    try:
        team = Workspace.objects.get(pk=team_id)
    except Workspace.DoesNotExist:
        return 404, {"detail": "Workspace not found"}

    if not can(request, "workspace:administer", team):
        return 403, {"detail": "Forbidden", "error_code": ErrorCode.FORBIDDEN}

    try:
        with transaction.atomic():
            # Only update fields that were provided
            update_data = payload.model_dump(exclude_unset=True)
            desired_visibility = update_data.get("is_public")
            if desired_visibility is False and not _private_workspace_allowed(team):
                return 403, {"detail": "Disabling the Trust Center is available on Business or Enterprise plans."}
            for field, value in update_data.items():
                setattr(team, field, value)
            team.save()

        refresh_current_team_session(request, team)
        _refresh_workspace_list_session(request)

        return 200, _build_team_response(request, team)

    except IntegrityError:
        return 400, {"detail": "A team with this name already exists"}
    except ValueError as exc:
        logger.warning(f"Invalid billing plan for team {team_key}: {exc}")
        return 400, {"detail": str(exc)}
    except Exception as e:
        logger.error(f"Error updating team {team_key}: {e}")
        return 400, {"detail": "Invalid request"}


def _release_domain(claims: QuerySet[Workspace]) -> None:
    """Take an unverified domain from the workspaces that claimed it, once its owner named another one."""
    from sbomify.apps.audit.signals import record_update
    from sbomify.apps.teams.broadcasts import broadcast_custom_domain_updated

    for claimant in claims.select_for_update():
        before = {"custom_domain": claimant.custom_domain}
        claimant.custom_domain = None
        claimant.custom_domain_verification_failures = 0
        claimant.custom_domain_last_checked_at = None
        Workspace.objects.filter(pk=claimant.pk).update(
            custom_domain=None, custom_domain_verification_failures=0, custom_domain_last_checked_at=None
        )
        # Recorded as sbomify's own change: this workspace must not learn who owns the domain.
        record_update(claimant, before, system={"reason": "The owner of the domain chose another workspace"})
        broadcast_custom_domain_updated(claimant.key, "failed")


class TeamDomainResponseSchema(BaseModel):
    domain: str
    validated: bool


@router.put(
    "/{team_key}/domain",
    response={200: TeamDomainResponseSchema, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse},
)
@router.patch(
    "/{team_key}/domain",
    response={200: TeamDomainResponseSchema, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse},
    # Both methods share the view, and Ninja names an operation after its view, so
    # without this the PATCH duplicates the PUT's operationId in the schema.
    operation_id="sbomify_apps_teams_apis_patch_team_domain",
)
def update_team_domain(request: HttpRequest, team_key: str, payload: TeamDomainSchema) -> tuple[int, Any]:
    """Set or update workspace custom domain."""
    from sbomify.apps.teams.tasks import check_custom_domain
    from sbomify.apps.teams.utils import invalidate_custom_domain_cache
    from sbomify.apps.teams.validators import validate_custom_domain

    try:
        team_id = token_to_number(team_key)
    except ValueError:
        return 404, {"detail": "Workspace not found"}

    try:
        team = Workspace.objects.get(pk=team_id)
    except Workspace.DoesNotExist:
        return 404, {"detail": "Workspace not found"}

    if not can(request, "workspace:administer", team):
        return 403, {"detail": "Forbidden", "error_code": ErrorCode.FORBIDDEN}

    # Feature gating: Check billing plan
    from sbomify.apps.billing.models import BillingPlan

    plan_key = team.billing_plan or "free"
    try:
        plan = BillingPlan.objects.get(key=plan_key)
        has_access = plan.has_custom_domain_access
    except BillingPlan.DoesNotExist:
        # Fallback for unknown plans
        has_access = plan_key in ["business", "enterprise"]

    if not has_access:
        return 403, {"detail": "Custom domains are available on Business and Enterprise plans only"}

    # Validate domain format using comprehensive FQDN validation
    is_valid, error_message = validate_custom_domain(payload.domain)
    if not is_valid:
        return 400, {"detail": error_message}

    try:
        # Normalize domain (validator already does this, but be explicit)
        normalized_domain = payload.domain.strip().lower()

        # A claim nobody verified holds the domain only until its owner names another workspace.
        pending_elsewhere = Workspace.objects.filter(
            custom_domain=normalized_domain, custom_domain_validated=False
        ).exclude(pk=team.pk)
        contested = domain_proof_required() and pending_elsewhere.exists()
        if contested and not domain_names_workspace(team.pk, normalized_domain):
            return 400, {
                "detail": "Another workspace added this domain but has not verified it. "
                "If you own the domain, add the TXT record first and save again."
            }

        # Read the pre-save domain inside the same row lock that performs the
        # write, so two concurrent first-time saves can't both observe an
        # empty value and both treat themselves as the "first" domain set.
        with transaction.atomic():
            locked_team = Workspace.objects.select_for_update().get(pk=team.pk)
            old_domain = locked_team.custom_domain
            if old_domain == normalized_domain and locked_team.custom_domain_validated:
                # Nothing changed, so a verified domain stays verified.
                return 200, {"domain": normalized_domain, "validated": True}
            if contested:
                _release_domain(pending_elsewhere)
            locked_team.custom_domain = normalized_domain
            locked_team.custom_domain_validated = False  # Reset validation on change
            # Start the backoff over: the check queued below claims the domain by this empty last check time.
            locked_team.custom_domain_verification_failures = 0
            locked_team.custom_domain_last_checked_at = None
            locked_team.save(
                update_fields=[
                    "custom_domain",
                    "custom_domain_validated",
                    "custom_domain_verification_failures",
                    "custom_domain_last_checked_at",
                ]
            )
            is_first_time_set = not old_domain
            transaction.on_commit(lambda: check_custom_domain.send(team.pk, normalized_domain))

        # Invalidate cache for both old and new domains
        invalidate_custom_domain_cache(old_domain)
        invalidate_custom_domain_cache(normalized_domain)

        # Only fire on first-time domain set (not domain changes or re-saves),
        # so the "added" semantics match the event name. Deferred via
        # ``on_commit`` so a rollback in the surrounding flow doesn't
        # ship a ghost event for a domain that wasn't actually persisted.
        if is_first_time_set:
            transaction.on_commit(
                lambda: capture_for_request(request, "team:custom_domain_added", workspace_key=team_key)
            )

        return 200, {"domain": normalized_domain, "validated": False}

    except IntegrityError:
        return 400, {"detail": "This domain is already in use by another workspace"}
    except Exception as e:
        logger.error(f"Error updating team domain {team_key}: {e}")
        return 400, {"detail": "Invalid request"}


@router.delete(
    "/{team_key}/domain",
    response={204: None, 403: ErrorResponse, 404: ErrorResponse},
)
def delete_team_domain(request: HttpRequest, team_key: str) -> tuple[int, Any]:
    """Remove workspace custom domain."""
    from sbomify.apps.teams.utils import invalidate_custom_domain_cache

    try:
        team_id = token_to_number(team_key)
    except ValueError:
        return 404, {"detail": "Workspace not found"}

    try:
        team = Workspace.objects.get(pk=team_id)
    except Workspace.DoesNotExist:
        return 404, {"detail": "Workspace not found"}

    if not can(request, "workspace:administer", team):
        return 403, {"detail": "Forbidden", "error_code": ErrorCode.FORBIDDEN}

    # Store domain for cache invalidation
    old_domain = team.custom_domain

    team.custom_domain = None
    team.custom_domain_validated = False
    team.save(update_fields=["custom_domain", "custom_domain_validated"])

    # Invalidate cache for removed domain
    invalidate_custom_domain_cache(old_domain)

    return 204, None


@router.get("/", response={200: list[TeamSchema], 403: ErrorResponse})
def list_teams(request: HttpRequest) -> tuple[int, Any]:
    """List all workspaces for the current user.

    Note: Returns workspace data. Internal identifiers retain legacy naming for compatibility.
    """
    user = cast(User, request.user)

    all_memberships = Member.objects.filter(user=user)

    # A workspace-scoped token must only see its bound workspace. Every other
    # endpoint resolves to the token's team (via can()/_get_user_team_id), so
    # listing all of the user's workspaces here lets scoped-token clients bind
    # to a workspace the token can't actually act on.
    token_team = getattr(request, "token_team", None)
    if token_team is not None:
        all_memberships = all_memberships.filter(team=token_team)

    if not all_memberships.exists():
        return 200, []

    memberships = list(
        all_memberships.exclude(role="guest").select_related("team").order_by("team__created_at", "team__id")
    )
    if not memberships:
        return 403, {"detail": "Guest members can only access public pages"}

    # Route token-authenticated listings through can() so a narrow
    # action-scoped token (e.g. publish-only) can't enumerate workspaces its
    # scopes don't grant it to read. One check covers the whole listing: the
    # token's action-scope gate is team-independent, workspace binding was
    # already applied to the queryset above, and workspace:read's role tier
    # admits every remaining membership. Sessions carry no token and skip this.
    if getattr(request, "access_token_record", None) is not None and not can(
        request, "workspace:read", memberships[0].team
    ):
        return 403, {"detail": "Forbidden", "error_code": ErrorCode.FORBIDDEN}

    return 200, [_build_team_response(request, membership.team) for membership in memberships]


@router.get("/{team_key}", response={200: TeamSchema, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse})
def get_team(request: HttpRequest, team_key: str) -> tuple[int, Any]:
    """Get workspace information by workspace key.

    Note: 'team_key' parameter name is kept for backward compatibility and represents the workspace key.
    """
    user = cast(User, request.user)

    try:
        team_id = token_to_number(team_key)
    except ValueError:
        return 404, {"detail": "Workspace not found"}

    try:
        team = Workspace.objects.get(pk=team_id)
    except Workspace.DoesNotExist:
        return 404, {"detail": "Workspace not found"}

    # Check if user is a member of this team
    membership = Member.objects.filter(user=user, team=team).only("role").first()
    if not membership:
        return 403, {"detail": "Access denied"}
    if membership.role == "guest":
        return 403, {"detail": "Guest members can only access public pages"}

    if not can(request, "workspace:read", team):
        return 403, {"detail": "Forbidden", "error_code": ErrorCode.FORBIDDEN}

    return 200, _build_team_response(request, team)


# Internal endpoints (no auth required - secured at proxy level)
internal_router = Router(tags=["Internal"], auth=None)

# How long an on-demand TLS decision is reused before the database is consulted
# again. Caddy asks once per TLS handshake against an unprovisioned hostname, so
# a client retrying in a loop turns into one query per handshake without this.
#
# The two directions carry different risk, hence different windows. A stale
# *allow* means a certificate is issued for a workspace that has just gone
# private, which the proxy layer still gates on; a stale *deny* means a
# newly-created trust center waits for its first certificate, which the user is
# sitting in front of. So denials expire quickly and approvals are held longer.
ON_DEMAND_TLS_ALLOW_CACHE_SECONDS = 300
ON_DEMAND_TLS_DENY_CACHE_SECONDS = 60


@internal_router.get(
    "/domains",
    response={200: None, 404: None},
    throttle=[OnDemandTLSRateThrottle()],
    # A per-operation throttle replaces the global list rather than adding to
    # it, so naming this one is what takes the ask out of the shared anonymous
    # budget. Declared here rather than relying on the cache below, because
    # ninja charges throttles in Operation._run_checks() before the view runs —
    # a cache inside the view cannot stop the budget being spent.
)
def check_domain_allowed(request: HttpRequest, domain: str) -> tuple[int, Any]:
    """
    Check if a domain is allowed for on-demand TLS certificate provisioning.

    This endpoint is used by Caddy's on-demand TLS feature. Caddy will call this
    endpoint with ?domain=example.com before issuing a certificate.

    Expected behavior (per Caddy docs):
    - Return 200 OK if the domain is recognized and should get a certificate
    - Return 404 (or any non-200) if the domain should NOT get a certificate

    Allowed domains:
    - Main application domain (APP_BASE_URL)
    - Trust center subdomains ({slug}.TRUST_CENTER_DOMAIN) for public teams
    - Custom domains from teams with Business or Enterprise plans

    Security: This endpoint MUST be blocked from external access at the proxy level.
    See Caddyfile configuration for access restrictions.

    Args:
        domain: The domain name to check (provided as query parameter by Caddy)

    Returns:
        200 OK if domain is allowed, 404 if not allowed
    """
    from urllib.parse import urlparse

    # Sanitize and normalize domain input using urlparse
    # This handles cases where input might include protocol, port, or path
    # Note: urlparse requires a scheme to identify hostname, so we add one if missing
    domain_input = domain.strip()
    if not domain_input.startswith(("http://", "https://")):
        domain_input = f"http://{domain_input}"

    try:
        parsed = urlparse(domain_input)
        # Extract just the hostname (strips port, path, query, etc.)
        domain_normalized = parsed.hostname
        if not domain_normalized:
            logger.warning(f"On-demand TLS denied: invalid domain format (no hostname extracted): {domain}")
            return 404, None
        domain_normalized = domain_normalized.lower()
    except (ValueError, AttributeError) as e:
        # Invalid domain format
        logger.warning(f"On-demand TLS denied: failed to parse domain '{domain}': {e}")
        return 404, None

    # Logged before the cache is consulted. Moving it behind the lookup removed
    # the only record of who asked: support tracing "my certificate never
    # issued" would find the failing handshake answered from cache with no line
    # for it at all, and an abusive prober could no longer be attributed to an
    # address. Debug rather than info, so the volume this endpoint sees stays
    # out of the default stream while remaining recoverable.
    logger.debug(f"On-demand TLS check: domain={domain} from {request.META.get('REMOTE_ADDR')}")

    # Answered from cache before the query: a hostname being probed in a loop is
    # the case this endpoint sees most, and repeating the lookup and the denial
    # warning for every handshake is what made it the single loudest source of
    # traffic and log volume in production.
    cache_key = on_demand_tls_cache_key(domain_normalized)
    cached = cache.get(cache_key)
    if cached is not None:
        return (200, None) if cached else (404, None)

    status = _resolve_on_demand_tls(domain_normalized)
    cache.set(
        cache_key,
        status == 200,
        timeout=(ON_DEMAND_TLS_ALLOW_CACHE_SECONDS if status == 200 else ON_DEMAND_TLS_DENY_CACHE_SECONDS),
    )
    return status, None


def _resolve_on_demand_tls(domain_normalized: str) -> int:
    """Decide whether ``domain_normalized`` may be issued a certificate.

    Split from the endpoint so the decision can be cached without the cache
    having to reproduce the branching. Returns the HTTP status Caddy reads:
    200 to issue, 404 to refuse.
    """
    from urllib.parse import urlparse

    # Check if domain is the main application domain
    if settings.APP_BASE_URL:
        try:
            app_base_url_input = settings.APP_BASE_URL.strip()
            if not app_base_url_input.startswith(("http://", "https://")):
                app_base_url_input = f"http://{app_base_url_input}"
            parsed_app = urlparse(app_base_url_input)
            app_domain = parsed_app.hostname
            if app_domain and domain_normalized == app_domain.lower():
                logger.info(f"On-demand TLS approved: {domain_normalized} (main application domain)")
                return 200
        except (ValueError, AttributeError):
            # Invalid APP_BASE_URL - continue to check custom domains
            logger.warning(f"Failed to parse APP_BASE_URL: {settings.APP_BASE_URL}")
            pass

    # Check if domain is a trust center subdomain (e.g., acme.trustcenters.io)
    trust_center_domain = getattr(settings, "TRUST_CENTER_DOMAIN", "")
    if trust_center_domain and domain_normalized.endswith(f".{trust_center_domain}"):
        slug = domain_normalized[: -(len(trust_center_domain) + 1)]
        # Validate slug format before DB query to reject random probing cheaply
        if slug and 3 <= len(slug) <= 63 and _SLUG_PATTERN.match(slug):
            if Workspace.objects.filter(slug=slug, is_public=True).exists():
                logger.info(f"On-demand TLS approved: {domain_normalized} (trust center subdomain)")
                return 200
        logger.warning(f"On-demand TLS denied: {domain_normalized} (unknown trust center slug)")
        return 404

    # Check if domain exists and belongs to Business/Enterprise team. The certificate comes before
    # the verification, which reads the domain over HTTPS, so a pending one needs its owner's record.
    claim = (
        Workspace.objects.filter(custom_domain=domain_normalized, billing_plan__in=["business", "enterprise"])
        .values_list("pk", "custom_domain_validated")
        .first()
    )

    if claim is not None and (claim[1] or domain_names_workspace(claim[0], domain_normalized)):
        logger.info(f"On-demand TLS approved: {domain_normalized} (custom domain)")
        return 200
    else:
        logger.warning(f"On-demand TLS denied: {domain_normalized} (not found in allowed domains)")
        return 404


def _supplier_team(request: HttpRequest, workspace_key: str, action: str) -> tuple[int, Any]:
    """Resolve the workspace for a supplier or invitation call, or the error to return.

    Every such endpoint needs the same three answers — does the workspace
    exist, is the caller a non-guest member, does the action clear ``can()`` —
    and getting one of them wrong on one endpoint is how a scoping hole opens.
    """
    try:
        team = Workspace.objects.get(pk=token_to_number(workspace_key))
    except (ValueError, Workspace.DoesNotExist):
        return 404, {"detail": "Workspace not found"}

    user = cast(User, request.user)
    membership = Member.objects.filter(user=user, team=team).only("role").first()
    if not membership or membership.role == "guest":
        return 403, {"detail": "Forbidden", "error_code": ErrorCode.FORBIDDEN}
    if not can(request, action, team):
        return 403, {"detail": "Forbidden", "error_code": ErrorCode.FORBIDDEN}
    return 200, team


def _supplier_payload(supplier: Any) -> dict[str, Any]:
    return {
        "id": supplier.id,
        "name": supplier.name,
        "contact_name": supplier.contact_name,
        "contact_email": supplier.contact_email,
        "website": supplier.website,
        "notes": supplier.notes,
        "created_at": supplier.created_at,
        "updated_at": supplier.updated_at,
    }


@router.get(
    "/{team_key}/suppliers",
    response={200: list[SupplierSchema], 403: ErrorResponse, 404: ErrorResponse},
)
def list_workspace_suppliers(request: HttpRequest, team_key: str, search: str = "") -> tuple[int, Any]:
    """List the vendors this workspace collects artifacts from."""
    status_code, team = _supplier_team(request, team_key, "workspace:read")
    if status_code != 200:
        return status_code, team

    result = list_suppliers(team, search)
    if not result.ok:
        return result.status_code or 400, {"detail": result.error}
    return 200, [_supplier_payload(s) for s in (result.value or [])]


@router.post(
    "/{team_key}/suppliers",
    response={201: SupplierSchema, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse, 409: ErrorResponse},
)
def create_workspace_supplier(request: HttpRequest, team_key: str, payload: SupplierCreateSchema) -> tuple[int, Any]:
    """Add a vendor to the workspace's supplier list."""
    status_code, team = _supplier_team(request, team_key, "workspace:manage")
    if status_code != 200:
        return status_code, team

    result = create_supplier(team, payload.model_dump())
    if not result.ok or result.value is None:
        return result.status_code or 400, {"detail": result.error}
    return 201, _supplier_payload(result.value)


@router.patch(
    "/{team_key}/suppliers/{supplier_id}",
    response={200: SupplierSchema, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse, 409: ErrorResponse},
)
def update_workspace_supplier(
    request: HttpRequest, team_key: str, supplier_id: str, payload: SupplierUpdateSchema
) -> tuple[int, Any]:
    """Change a vendor's details."""
    status_code, team = _supplier_team(request, team_key, "workspace:manage")
    if status_code != 200:
        return status_code, team

    # exclude_unset so an absent key means "leave alone" rather than "clear":
    # sending the whole object back would otherwise be the only safe edit.
    result = update_supplier(team, supplier_id, payload.model_dump(exclude_unset=True))
    if not result.ok or result.value is None:
        return result.status_code or 400, {"detail": result.error}
    return 200, _supplier_payload(result.value)


@router.delete(
    "/{team_key}/suppliers/{supplier_id}",
    response={204: None, 403: ErrorResponse, 404: ErrorResponse},
)
def delete_workspace_supplier(request: HttpRequest, team_key: str, supplier_id: str) -> tuple[int, Any]:
    """Remove a vendor from the workspace's supplier list."""
    status_code, team = _supplier_team(request, team_key, "workspace:manage")
    if status_code != 200:
        return status_code, team

    result = delete_supplier(team, supplier_id)
    if not result.ok:
        return result.status_code or 400, {"detail": result.error}
    return 204, None


@router.patch(
    "/{team_key}/members/{member_id}",
    response={200: MemberRoleSchema, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse},
)
def update_workspace_member_role(
    request: HttpRequest, team_key: str, member_id: int, payload: MemberRoleUpdateSchema
) -> tuple[int, Any]:
    """Change a member's role. Guests and trusted-publisher bots are not changed here."""
    status_code, team = _supplier_team(request, team_key, "member:manage")
    if status_code != 200:
        return status_code, team
    if payload.role == ROLE_OWNER and not can(request, "member:grant_owner", team):
        return 403, {"detail": "Only workspace owners can make someone an owner.", "error_code": ErrorCode.FORBIDDEN}

    result = change_member_role(request.user, team, member_id, payload.role)
    if not result.ok or result.value is None:
        error: dict[str, Any] = {"detail": result.error}
        if result.status_code == 403:
            error["error_code"] = ErrorCode.FORBIDDEN
        return result.status_code or 400, error
    return 200, {"id": result.value.id, "user_id": result.value.user_id, "role": result.value.role}


def _invitation_payload(invitation: Invitation) -> dict[str, Any]:
    return {
        "id": invitation.id,
        "email": invitation.email,
        "role": invitation.granted_role,
        "created_at": invitation.created_at,
        "expires_at": invitation.expires_at,
    }


@router.get(
    "/{team_key}/invitations",
    response={200: list[PendingInvitationSchema], 403: ErrorResponse, 404: ErrorResponse},
)
def list_workspace_invitations(request: HttpRequest, team_key: str) -> tuple[int, Any]:
    """List the invitations to this workspace that nobody has accepted yet."""
    status_code, team = _supplier_team(request, team_key, "member:manage")
    if status_code != 200:
        return status_code, team

    return 200, [_invitation_payload(invitation) for invitation in list_invitations(team).value or []]


@router.post(
    "/{team_key}/invitations",
    response={
        201: PendingInvitationSchema,
        400: ErrorResponse,
        403: ErrorResponse,
        404: ErrorResponse,
        409: ErrorResponse,
    },
)
def create_workspace_invitation(
    request: HttpRequest, team_key: str, payload: InvitationCreateSchema
) -> tuple[int, Any]:
    """Invite someone to this workspace by email. They join when they accept the invitation."""
    status_code, team = _supplier_team(request, team_key, "member:manage")
    if status_code != 200:
        return status_code, team
    if payload.role == ROLE_OWNER and not can(request, "member:grant_owner", team):
        return 403, {"detail": "Only an owner can invite someone as owner", "error_code": ErrorCode.FORBIDDEN}

    result = invite_member(request, team, payload.email, payload.role)
    if not result.ok or result.value is None:
        error: dict[str, Any] = {"detail": result.error}
        # The service refuses with 403 only when the plan has no seat left.
        if result.status_code == 403:
            error["error_code"] = ErrorCode.BILLING_LIMIT_EXCEEDED
        return result.status_code or 400, error
    return 201, _invitation_payload(result.value)


@router.delete(
    "/{team_key}/invitations/{invitation_id}",
    response={204: None, 403: ErrorResponse, 404: ErrorResponse},
)
def delete_workspace_invitation(request: HttpRequest, team_key: str, invitation_id: int) -> tuple[int, Any]:
    """Withdraw an invitation, so its link stops working."""
    status_code, team = _supplier_team(request, team_key, "member:manage")
    if status_code != 200:
        return status_code, team

    result = revoke_invitation(team, invitation_id)
    if not result.ok:
        return result.status_code or 400, {"detail": result.error}
    return 204, None
