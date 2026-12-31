"""
Utility code used by multiple apps.
"""

from __future__ import annotations

import collections.abc
import ipaddress
import logging
import re
import string
import uuid
from dataclasses import dataclass
from functools import lru_cache
from secrets import token_urlsafe
from typing import Any

from asgiref.sync import async_to_sync
from channels.layers import get_channel_layer
from django.conf import settings
from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import models, transaction
from django.http import HttpRequest

logger = logging.getLogger(__name__)


def broadcast_to_workspace(workspace_key: str, message_type: str, data: dict[str, Any] | None = None) -> bool:
    """
    Broadcast a message to all connected WebSocket clients in a workspace.

    This function is safe to call from synchronous code (e.g., Django views,
    Dramatiq tasks). It handles the async-to-sync conversion internally.

    Args:
        workspace_key: The workspace key (team.key) to broadcast to.
        message_type: The type of message (e.g., "sbom_uploaded", "scan_complete").
        data: Additional data to include in the message.

    Returns:
        bool: True if the message was sent successfully, False otherwise.

    Example:
        >>> broadcast_to_workspace(
        ...     workspace_key="abc123",
        ...     message_type="sbom_uploaded",
        ...     data={"sbom_id": "xyz789", "name": "my-sbom.json"}
        ... )
    """
    try:
        channel_layer = get_channel_layer()
        if channel_layer is None:
            logger.warning("Channel layer not configured, skipping WebSocket broadcast")
            return False

        group_name = f"workspace_{workspace_key}"
        message_data = {"type": message_type}
        if data:
            message_data.update(data)

        async_to_sync(channel_layer.group_send)(
            group_name,
            {
                "type": "workspace_message",
                "data": message_data,
            },
        )

        logger.debug(f"Broadcast to {group_name}: type={message_type}")
        return True

    except Exception as e:
        logger.exception(f"Failed to broadcast to workspace {workspace_key}: {e}")
        return False


def user_group_name(user_id: Any) -> str:
    """The channel group a signed-in user's own socket joins, whatever workspace they are in."""
    return f"user_{user_id}"


def broadcast_to_user(
    user_id: Any, message_type: str, data: dict[str, Any] | None = None, *, workspace_key: str | None = None
) -> bool:
    """Send a message to one user's own sockets rather than to a workspace.

    For news meant for a person who is not a member of the workspace it is
    about, such as a trust-center visitor whose access request was decided.
    The workspace feed would tell them everything else too, so they never get
    it. ``workspace_key`` names the workspace the news is about: a socket opened
    from a Trust Center hears its own workspace's only, so without it that page
    is not told. Safe to call from synchronous code. Returns whether it was sent.
    """
    try:
        channel_layer = get_channel_layer()
        if channel_layer is None:
            return False
        async_to_sync(channel_layer.group_send)(
            user_group_name(user_id),
            {
                "type": "workspace_message",
                "workspace_key": workspace_key,
                "data": {"type": message_type, **(data or {})},
            },
        )
        return True
    except Exception as e:
        logger.exception(f"Failed to broadcast to user {user_id}: {e}")
        return False


def push_notification(
    workspace_key: str,
    message: str,
    severity: str = "info",
    notification_type: str = "system",
    action_url: str | None = None,
    notification_id: str | None = None,
    title: str | None = None,
    action_label: str | None = None,
) -> bool:
    """
    Push a notification to all connected WebSocket clients in a workspace.

    This function sends a notification message that the frontend will display
    using the site notifications system (toast alerts or modal dialogs).

    Args:
        workspace_key: The workspace key (team.key) to broadcast to.
        message: The notification message to display.
        severity: The severity level ("info", "warning", "error"). Default: "info".
        notification_type: The type of notification (e.g., "system", "billing"). Default: "system".
        action_url: Optional URL for an action button. If provided, displays a modal with action.
        notification_id: Optional unique ID for the notification. Auto-generated if not provided.
        title: Optional heading for the modal. Defaults to the severity on the frontend.
        action_label: Optional label for the action button. Defaults to "Take Action" on the frontend.

    Returns:
        bool: True if the notification was sent successfully, False otherwise.

    Example:
        >>> push_notification(
        ...     workspace_key="abc123",
        ...     message="Your SBOM scan has completed.",
        ...     severity="info",
        ...     action_url="/dashboard/components/xyz/"
        ... )
    """
    from datetime import datetime, timezone

    notification_data = {
        "id": notification_id or f"ws-{uuid.uuid4().hex[:12]}",
        "notification_type": notification_type,
        "message": message,
        "severity": severity,
        "created_at": datetime.now(timezone.utc).isoformat(),
    }

    if action_url:
        notification_data["action_url"] = action_url
    if title:
        notification_data["title"] = title
    if action_label:
        notification_data["action_label"] = action_label

    return broadcast_to_workspace(
        workspace_key=workspace_key,
        message_type="notification",
        data=notification_data,
    )


TRANSLATION_STRING = "abcdefghij"


def sanitize_email_for_cache_key(email: str | None, user_id: str | int | None = None) -> str:
    """
    Sanitize email address for use in cache keys.

    This function normalizes email addresses to prevent cache key injection and
    ensures they don't exceed the maximum length per RFC 5321 (254 characters).

    Args:
        email: Email address to sanitize (can be None or empty)
        user_id: Optional user ID for logging context when truncation occurs

    Returns:
        Sanitized email string (lowercased, stripped, truncated to 254 chars if needed).
        Returns empty string if email is None or empty after sanitization.

    Example:
        >>> sanitize_email_for_cache_key("  User@Example.COM  ")
        'user@example.com'
        >>> sanitize_email_for_cache_key("a" * 300, user_id=123)
        # Logs warning and returns first 254 characters
    """
    if not email:
        return ""

    sanitized_email = email.lower().strip()

    if len(sanitized_email) > 254:
        logger.warning(
            "User email exceeds 254 characters; truncating for cache key. length=%d, user_id=%s, email_prefix=%s",
            len(sanitized_email),
            user_id,
            sanitized_email[:50],
        )
        sanitized_email = sanitized_email[:254]  # Max email length per RFC 5321

    return sanitized_email


_TOKEN_WORD_SEPARATORS = re.compile(r"[_\-\s]+")


def humanize_token(value: object, default: str = "") -> str:
    """A machine code as display text: ``on_upload`` becomes "On Upload".

    The last line of defence for a code that reaches a page without a label of
    its own — an enum member nobody added to a map, a value a published spec
    gained after we wrote the map, a string read straight out of a stored
    document. Underscore and hyphen both separate words, because the codes we
    render come from both conventions: our own enums spell ``on_upload``, the
    document types aligned with SPDX and CycloneDX spell ``release-notes``.

    An all-caps word is left alone, so ``nda-report`` keeps its acronym rather
    than reading as "Nda Report".

    Prefer a real label wherever one exists — ``get_FOO_display()``, or the
    app's own label map. This only guarantees that no user ever reads a raw
    code.
    """
    if not isinstance(value, str):
        return default
    words = [word for word in _TOKEN_WORD_SEPARATORS.split(value.strip()) if word]
    if not words:
        return default
    return " ".join(word if word.isupper() else word[:1].upper() + word[1:] for word in words)


def number_to_random_token(value: int) -> str:
    """
    Convert an integer to a random token.
    """
    tok_prefix = token_urlsafe(6)
    tok_suffix = "".join(TRANSLATION_STRING[int(c)] for c in str(value))

    return f"{tok_prefix}{tok_suffix}"


def token_to_number(token: str) -> int:
    """
    Convert a random token to an integer.

    Args:
        token: The token string to convert

    Returns:
        The integer value encoded in the token

    Raises:
        ValueError: If token is too short or contains invalid characters
    """
    if len(token) < 9:
        raise ValueError("Token is too short")

    try:
        return int("".join(str(TRANSLATION_STRING.index(c)) for c in token[8:]))
    except ValueError:
        raise ValueError("Invalid token format")


def get_current_team_id(request: HttpRequest) -> int | None:
    """
    Get the team ID for the current team from the request.

    Request contains team keys which can be translated into team IDs.

    If no current team is found in the request session, return None.
    """
    workspace_key = request.session.get("current_workspace", {}).get("key")
    if workspace_key is None:
        return None

    return token_to_number(workspace_key)


@lru_cache(maxsize=1)
def _trusted_proxy_networks(
    cidrs: tuple[str, ...],
) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    """Compile the configured trusted-proxy CIDRs, skipping invalid entries."""
    networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for index, cidr in enumerate(cidrs):
        try:
            networks.append(ipaddress.ip_network(cidr, strict=False))
        except ValueError:
            # Log the position, not the raw value, to avoid echoing config data.
            logger.warning("Ignoring invalid TRUSTED_PROXIES entry at index %d; check the CIDR syntax.", index)
    return tuple(networks)


def _is_trusted_proxy(ip: str | None) -> bool:
    """Return True if ``ip`` is within a configured trusted-proxy network."""
    if not ip:
        return False
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    cidrs = tuple(getattr(settings, "TRUSTED_PROXIES", ()) or ())
    return any(addr in net for net in _trusted_proxy_networks(cidrs))


def get_client_ip(request: HttpRequest) -> str | None:
    """
    Get the client IP address from the request.

    The application runs behind a trusted reverse proxy (Caddy) that sets the
    X-Real-IP header to the real client IP. That header is only honoured when the
    direct peer (REMOTE_ADDR) is a trusted proxy (settings.TRUSTED_PROXIES);
    otherwise a client reaching Django directly could spoof X-Real-IP and defeat
    per-IP rate limiting.

    X-Real-IP is the ONLY header consulted here, and deliberately so. Caddy
    resolves the origin address once, from its own ``client_ip_headers`` and
    only for a peer in its ``trusted_proxies`` list, then writes the answer into
    X-Real-IP with ``header_up`` — which replaces whatever the client sent. That
    makes the value arriving here one Caddy vouches for.

    Cf-Connecting-Ip in particular must NOT be read here, however tempting it is
    as "the header Cloudflare sets". Caddy forwards the client's raw
    Cf-Connecting-Ip upstream untouched, so anything that reaches the edge
    directly, bypassing Cloudflare, can set it to any value it likes. Trusting
    it here would hand every caller a rate-limit bucket and an audit-log entry
    of their choosing. Add new sources to Caddy's ``client_ip_headers``, never
    to this function.
    """
    remote_addr: str | None = request.META.get("REMOTE_ADDR")
    real_ip: str | None = request.META.get("HTTP_X_REAL_IP")
    if real_ip and _is_trusted_proxy(remote_addr):
        candidate = real_ip.split(",")[0].strip()
        # A trusted proxy shouldn't forward garbage, but validate anyway so a
        # misconfigured proxy can't propagate non-IP strings into rate limiting
        # or audit fields; fall back to the (trusted) peer address on failure.
        try:
            ipaddress.ip_address(candidate)
        except ValueError:
            return remote_addr
        return candidate
    return remote_addr


def get_by_uuid_or_pk(
    model_class: type[models.Model],
    identifier: str,
    select_related: tuple[str, ...] = (),
) -> models.Model:
    """Resolve a model instance by UUID if valid, otherwise fall back to PK.

    Raises model_class.DoesNotExist if not found by either method.
    """
    qs = (
        model_class.objects.select_related(*select_related) if select_related else model_class.objects  # type: ignore[attr-defined]
    )
    try:
        uuid_val = uuid.UUID(identifier)
    except ValueError:
        return qs.get(pk=identifier)  # type: ignore[no-any-return]
    try:
        return qs.get(uuid=uuid_val)  # type: ignore[no-any-return]
    except (model_class.DoesNotExist, DjangoValidationError):  # type: ignore[attr-defined]
        raise model_class.DoesNotExist  # type: ignore[attr-defined]


def dict_update(d: Any, u: Any) -> Any:
    for k, v in u.items():
        if isinstance(v, collections.abc.Mapping):
            d[k] = dict_update(d.get(k, {}), v)
        else:
            d[k] = v

    return d


def set_values_if_not_empty(object_in: Any, **kwargs: Any) -> Any:
    for attribute_name, attribute_value in kwargs.items():
        if attribute_value:
            setattr(object_in, attribute_name, attribute_value)


@dataclass
class ExtractSpec:
    field: str
    required: bool = True
    default: Any | None = None
    error_message: str | None = None
    rename_to: str | None = None


def obj_extract(obj_in: Any, fields: list[ExtractSpec]) -> dict[str, Any]:
    """
    Extract fields from an object.

    :param obj_in: The object to extract fields from.
    :param fields: A list of ExtractSpec objects.
    :return: A dictionary of extracted fields.
    """
    result = {}

    for field in fields:
        # if field.field contains a dot, it means we need to extract a nested field

        field_parts = field.field.split(".")
        value = obj_in

        for part in field_parts:
            value = getattr(value, part, None)

            if value is None:
                if field.required:
                    if field.error_message:
                        raise ValueError(field.error_message)
                    else:
                        raise ValueError(f"Field '{field.field}' is required.")

                elif field.default is not None:
                    if field.rename_to:
                        result[field.rename_to] = field.default
                    else:
                        result[field.field] = field.default

                    break

                else:
                    break

        if value is not None:
            if field.rename_to:
                result[field.rename_to] = value
            else:
                result[field.field] = value

    return result


def generate_id() -> str:
    """Generate a globally unique ID that is 12 characters long.

    The ID will:
    - Contain only alphanumeric characters (0-9, a-z, A-Z)
    - Always start with a letter
    - Be 12 characters long
    - Have sufficient entropy to avoid collisions (72 bits)

    Returns:
        str: A unique alphanumeric ID, 12 characters long.
    """
    # Characters for base62 encoding (0-9, a-z, A-Z)
    CHARS = string.ascii_letters + string.digits  # Letters first to bias towards letters

    while True:
        # Generate 9 random bytes (72 bits) of entropy
        # This gives us ~4.7e21 possible values - more than enough for uniqueness
        random_int = int.from_bytes(uuid.uuid4().bytes[:9], "big")

        # Convert to base62
        base62 = ""
        temp_int = random_int
        while temp_int:
            temp_int, remainder = divmod(temp_int, 62)
            base62 = CHARS[remainder] + base62

        # Pad with 'a' if needed to reach exactly 12 chars
        base62 = base62.rjust(12, "a")

        # If longer than 12 chars, try again with new random value
        if len(base62) > 12:
            continue

        # Ensure first character is a letter by replacing it if it's not
        if not base62[0].isalpha():
            # Use last 6 bits of the random_int to select a letter (0-51)
            letter_idx = random_int % 52
            base62 = string.ascii_letters[letter_idx] + base62[1:]

        return base62


def get_team_id_from_session(request: Any) -> str | None:
    """
    Standardized way to get team ID from request session.

    This function handles the different session key formats that may exist
    and provides consistent team ID retrieval across the application.

    Args:
        request: The HTTP request object

    Returns:
        str | None: The team ID as string, or None if not found
    """
    session = request.session
    current_team = session.get("current_workspace")

    if not current_team:
        return None

    # Handle different session key formats
    if "team_id" in current_team:
        return str(current_team["team_id"])
    elif "id" in current_team:
        return str(current_team["id"])
    elif "key" in current_team:
        # Convert token to team ID
        try:
            team_id = token_to_number(current_team["key"])
            return str(team_id)
        except (ValueError, TypeError):
            return None

    return None


def _extract_team_id(item: Any) -> int | None:
    """Extract the team_id from any model that has a team relationship."""
    if hasattr(item, "_meta") and item._meta.label == "teams.Workspace":
        return item.id  # type: ignore[no-any-return]
    if hasattr(item, "team_id"):
        return item.team_id  # type: ignore[no-any-return]
    if hasattr(item, "team"):
        return item.team.id if hasattr(item.team, "id") else None
    if hasattr(item, "component") and hasattr(item.component, "team_id"):
        return item.component.team_id  # type: ignore[no-any-return]
    return None


def credential_reaches_workspace(request: Any, team_id: int | None) -> bool:
    """Whether the credential behind ``request`` may act in this workspace at all.

    A token bound to a workspace reaches that workspace only, and so does a session
    opened through a workspace's Trust Center host. Every other credential reaches
    whatever its user does, which is for the caller's role or grant check to say.
    """
    bindings = (getattr(request, "token_team", None), getattr(request, "trust_center_scope_team", None))
    return all(team is None or team.pk == team_id for team in bindings)


def verify_item_access(
    request: HttpRequest,
    item: Any,  # Team | Product | Component | SBOM
    allowed_roles: list[Any] | None,
) -> bool:
    """
    Verify if the user has access to the item based on the allowed roles.

    This function works with any model that has a team relationship. The team is
    resolved via ``_extract_team_id``: a Team object is used directly, otherwise
    the team id is taken from the object's ``team_id`` / ``team`` / ``component``.

    If the request's credential is bound to one workspace, access is denied when
    the item belongs to another (see ``credential_reaches_workspace``).

    The role is read authoritatively from the database (the ``Member`` row), NOT
    from the session's cached ``user_teams`` snapshot. That snapshot is mutable
    and only refreshed periodically, so a demoted or removed member would keep
    their old (elevated) role on it until the next refresh — trusting it for an
    authorization decision is a privilege-escalation / revocation-bypass risk.
    """
    if not request.user.is_authenticated:
        return False

    team_id = _extract_team_id(item)
    if team_id is None or not credential_reaches_workspace(request, team_id):
        return False

    # Import here to avoid circular imports
    from sbomify.apps.teams.models import Member

    member = Member.objects.filter(user=request.user, team_id=team_id).first()
    if member is None:
        return False
    # If no roles are specified, any role is allowed.
    if allowed_roles is None:
        return True
    return member.role in allowed_roles


def _swap_release_artifacts(release: Any, same: Any, **artifact: Any) -> Any:
    """Replace the ``same`` rows with one new artifact, recorded as a single ARTIFACT_UPDATED.

    Left to the signals, the delete and the create bump the collection REMOVED and then ADDED, or
    only REMOVED when the swapped row was the release's one artifact. They are muted for the swap,
    as in ``Release.add_artifact_to_latest_release``, so the VEX pin upkeep they would have done
    runs here instead.
    """
    from sbomify.apps.core.models import Release, ReleaseArtifact, _suppress_collection_signals
    from sbomify.apps.core.services.vex_pins import sync_vex_pins
    from sbomify.apps.sboms.models import SBOM

    sbom = artifact.get("sbom")
    token = _suppress_collection_signals.set(True)
    try:
        same.delete()
        new_artifact = ReleaseArtifact.objects.create(release=release, **artifact)
        if sbom is not None and sbom.bom_type == SBOM.BomType.SBOM.value:
            sync_vex_pins(release, sbom.component, bump=False)
        elif sbom is not None and sbom.bom_type == SBOM.BomType.VEX.value:
            # A hand-pinned VEX supersedes whatever sbomify auto-pinned for this component.
            release.artifacts.filter(
                sbom__component=sbom.component, sbom__bom_type=SBOM.BomType.VEX.value, auto_pinned=True
            ).exclude(pk=new_artifact.pk).delete()
    finally:
        _suppress_collection_signals.reset(token)
    release.bump_collection_version(Release.CollectionUpdateReason.ARTIFACT_UPDATED)
    return new_artifact


def add_artifact_to_release(
    release: Any, sbom: Any = None, document: Any = None, allow_replacement: Any = False
) -> Any:
    """
    Add an artifact (SBOM or Document) to a release.

    This function handles the logic for adding artifacts to releases, including
    replacement logic for artifacts of the same type/format from the same component.

    Args:
        release: The Release object to add the artifact to
        sbom: The SBOM object to add (optional)
        document: The Document object to add (optional)
        allow_replacement: If True, allows replacing existing artifacts of same format/type.
                          If False, rejects duplicates with an error.

    Returns:
        dict: Contains 'created', 'replaced', 'artifact' keys with information about the operation

    Raises:
        PermissionDeniedError: If the artifact's component team does not match the release's product team.
        ValueError: If neither or both of sbom and document are provided.
    """
    from sbomify.apps.core.domain.exceptions import PermissionDeniedError
    from sbomify.apps.core.models import Release, ReleaseArtifact

    if not sbom and not document:
        raise ValueError("Either sbom or document must be provided")
    if sbom and document:
        raise ValueError("Cannot provide both sbom and document")

    # Defense-in-depth: cross-team check (primary check lives in the API layer,
    # but any internal caller must also be prevented from linking cross-team
    # artifacts to a release).
    release_team_id = release.product.team_id
    if sbom is not None and sbom.component.team_id != release_team_id:
        raise PermissionDeniedError("SBOM component team does not match release product team")
    if document is not None and document.component.team_id != release_team_id:
        raise PermissionDeniedError("Document component team does not match release product team")

    # Run this function's reads and writes under a release row lock, so its own exact-duplicate
    # check, same-format existence check, allow_replacement decision, replaced_info snapshot,
    # delete and create observe one consistent state. This serializes concurrent calls to this
    # function for the same release: an exact re-add is idempotent, last writer wins when
    # replacement is allowed, and a race between these calls can neither leave a duplicate nor a
    # gap. (It does not lock out other code paths that touch ReleaseArtifact directly.)
    with transaction.atomic():
        Release.objects.select_for_update().get(pk=release.pk)

        # Exact same artifact already in this release -> idempotent no-op.
        if sbom:
            existing = ReleaseArtifact.objects.filter(release=release, sbom=sbom).first()
        else:
            existing = ReleaseArtifact.objects.filter(release=release, document=document).first()
        if existing:
            return {
                "created": False,
                "replaced": False,
                "already_exists": True,
                "artifact": existing,
                "error": "Artifact already exists in this release",
            }

        if sbom:
            # Match on bom_type as well as format so a CBOM/VEX (same cyclonedx format) only
            # replaces its own kind and never evicts the component's real SBOM from the release.
            same = ReleaseArtifact.objects.filter(
                release=release,
                sbom__component=sbom.component,
                sbom__format=sbom.format,
                sbom__bom_type=sbom.bom_type,
            )
            existing_same = same.first()
            if existing_same:
                if not allow_replacement:
                    return {
                        "created": False,
                        "replaced": False,
                        "artifact": None,
                        "error": (
                            f"Release already contains an SBOM of format {sbom.format} "
                            f"from component {sbom.component.name}"
                        ),
                    }
                # Snapshot the row we actually hold under the lock, then replace all matching.
                replaced_info = {
                    "replaced_sbom": existing_same.sbom.name,  # type: ignore[union-attr]
                    "replaced_format": existing_same.sbom.format,  # type: ignore[union-attr]
                    "new_sbom": sbom.name,
                    "component": sbom.component.name,
                }
                new_artifact = _swap_release_artifacts(release, same, sbom=sbom)
                return {"created": False, "replaced": True, "artifact": new_artifact, "replaced_info": replaced_info}
            new_artifact = ReleaseArtifact.objects.create(release=release, sbom=sbom)
        else:
            same = ReleaseArtifact.objects.filter(
                release=release,
                document__component=document.component,
                document__document_type=document.document_type,
            )
            existing_same = same.first()
            if existing_same:
                if not allow_replacement:
                    return {
                        "created": False,
                        "replaced": False,
                        "artifact": None,
                        "error": (
                            f"Release already contains {document.document_type} document "
                            f"from component {document.component.name}"
                        ),
                    }
                replaced_info = {
                    "replaced_document": existing_same.document.name,  # type: ignore[union-attr]
                    "replaced_type": existing_same.document.document_type,  # type: ignore[union-attr]
                    "new_document": document.name,
                    "component": document.component.name,
                }
                new_artifact = _swap_release_artifacts(release, same, document=document)
                return {"created": False, "replaced": True, "artifact": new_artifact, "replaced_info": replaced_info}
            new_artifact = ReleaseArtifact.objects.create(release=release, document=document)

    return {"created": True, "replaced": False, "artifact": new_artifact, "replaced_info": None}


def build_entity_info_dict(entity: Any) -> dict[str, Any]:
    """Build a supplier/manufacturer info dictionary from a ContactEntity.

    This is a shared utility used by both core.apis and sboms.apis to extract
    contact information from ContactProfile entities in a consistent format.

    Args:
        entity: A ContactEntity object (from sbomify.apps.teams.models.ContactEntity)
                with optional prefetched contacts.

    Returns:
        A dictionary with keys: name, url, address, contacts (always present as list).
        Empty/None fields are omitted except for contacts which is always included.
    """
    result: dict[str, Any] = {"contacts": []}

    if entity is None:
        return result

    if entity.name:
        result["name"] = entity.name

    urls = [url for url in (entity.website_urls or []) if url]
    if urls:
        result["url"] = urls

    if entity.address:
        result["address"] = entity.address

    for contact in entity.contacts.all():
        contact_dict = {"name": contact.name}
        if contact.email is not None:
            contact_dict["email"] = contact.email
        if contact.phone is not None:
            contact_dict["phone"] = contact.phone
        result["contacts"].append(contact_dict)

    return result
