from __future__ import annotations

import hashlib
import json
import re
import tempfile
import zlib
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, cast

from django.core.exceptions import ValidationError as DjangoValidationError
from django.db import DatabaseError, IntegrityError, OperationalError, transaction
from django.db.models import Count, Q, QuerySet, Value
from django.http import HttpRequest, HttpResponse
from django.utils import timezone
from django.utils.text import get_text_list
from ninja import Query, Router
from ninja.decorators import decorate_view
from ninja.security import django_auth
from pydantic import BaseModel, ValidationError

from sbomify.apps.access_tokens.auth import PersonalAccessTokenAuth, optional_auth, optional_token_auth
from sbomify.apps.access_tokens.throttling import (
    AccessTokenHeavyRateThrottle,
    AccessTokenRateThrottle,
    AnonymousIPRateThrottle,
)
from sbomify.apps.billing.billing_processing import RESOURCE_TYPE_TO_LIMIT_FIELD, get_resource_limit
from sbomify.apps.billing.config import is_billing_enabled
from sbomify.apps.billing.models import BillingPlan
from sbomify.apps.billing.stripe_cache import get_subscription_cancel_at_period_end, invalidate_subscription_cache
from sbomify.apps.core.analytics import events
from sbomify.apps.core.api.errors import CSV_RESPONSE_DOCS
from sbomify.apps.core.authz import MANAGE, READ_INTERNAL, can
from sbomify.apps.core.posthog_service import capture_for_request
from sbomify.apps.core.queries import (
    get_team_asset_count,
    optimize_component_queryset,
    optimize_product_queryset,
)
from sbomify.apps.core.services.cle import set_product_dates
from sbomify.apps.core.services.release_lifecycle import (
    declare_supersedes,
    link_pending_supersessions,
    reconcile_after_removal,
    save_release_changes,
    set_release_state,
    set_supersedes,
    supersession_links,
    undeclared_supersedes,
)
from sbomify.apps.core.services.release_limit import enforce_release_limit
from sbomify.apps.core.services.results import ServiceResult
from sbomify.apps.core.services.validation_response import validation_error_response
from sbomify.apps.core.url_utils import get_component_public_slug, is_linkable_url
from sbomify.apps.core.utils import broadcast_to_workspace, build_entity_info_dict
from sbomify.apps.sboms.schemas import ComponentMetaData, ComponentMetaDataPatch, SupplierSchema, validation_summary
from sbomify.apps.sboms.services.sboms import deleting_sbom_files
from sbomify.apps.sboms.utils import get_product_sbom_package, get_release_sbom_package
from sbomify.apps.teams.apis import serialize_contact_profile
from sbomify.apps.teams.models import ContactProfile, Workspace
from sbomify.logging import getLogger

from .models import Component, Product, Release, ReleaseArtifact, ReleaseSupersession, User
from .schemas import (
    ComponentCreateSchema,
    ComponentPatchSchema,
    ComponentResponseSchema,
    ComponentUpdateSchema,
    DashboardSBOMUploadInfo,
    DashboardStatsResponse,
    DocumentReleaseTaggingResponseSchema,
    DocumentReleaseTaggingSchema,
    ErrorCode,
    ErrorResponse,
    PaginatedComponentsResponse,
    PaginatedDocumentReleasesResponse,
    PaginatedDocumentsResponse,
    PaginatedProductIdentifiersResponse,
    PaginatedProductLinksResponse,
    PaginatedProductsResponse,
    PaginatedReleaseArtifactsResponse,
    PaginatedReleasesResponse,
    PaginatedSBOMReleasesResponse,
    PaginatedSBOMsResponse,
    PaginationMeta,
    ProductCreateSchema,
    ProductIdentifierBulkUpdateSchema,
    ProductIdentifierCreateSchema,
    ProductIdentifierSchema,
    ProductIdentifierUpdateSchema,
    ProductLinkBulkUpdateSchema,
    ProductLinkCreateSchema,
    ProductLinkSchema,
    ProductLinkUpdateSchema,
    ProductPatchSchema,
    ProductResponseSchema,
    ProductUpdateSchema,
    ReleaseArtifactAddResponseSchema,
    ReleaseArtifactCreateSchema,
    ReleaseArtifactsAddResponseSchema,
    ReleaseArtifactsAddSchema,
    ReleaseCreateSchema,
    ReleaseLifecycleSchema,
    ReleaseLinkCreateSchema,
    ReleaseLinkSchema,
    ReleasePatchSchema,
    ReleaseResponseSchema,
    ReleaseUpdateSchema,
    SBOMReleaseTaggingResponseSchema,
    SBOMReleaseTaggingSchema,
)

log = getLogger(__name__)


def schedule_broadcast(workspace_key: str, message_type: str, data: dict[str, Any]) -> None:
    """Schedule a WebSocket broadcast to run after the current transaction commits.

    This helper wraps broadcast_to_workspace with transaction.on_commit to ensure
    broadcasts only happen after the database transaction is successfully committed.

    Args:
        workspace_key: The workspace key to broadcast to.
        message_type: The type of message (e.g., "product_deleted").
        data: The data payload to broadcast.

    Note:
        The lambda captures the argument values at call time, not at execution time.
        This means you should pass the final values you want broadcast, not references
        to objects that might change before the transaction commits. For delete operations,
        capture entity names/IDs before deletion. For updates, this behavior is correct
        as the values reflect the state at the time schedule_broadcast was called.
    """
    transaction.on_commit(
        lambda: broadcast_to_workspace(
            workspace_key=workspace_key,
            message_type=message_type,
            data=data,
        )
    )


def _broadcast_release_updated(release: Release) -> None:
    """Tell the workspace a release moved: its fields or its artifact set.

    Sends the ``release_updated`` message the release tables already listen
    for, so an edit, a pin or an unpin repaints every open view instead of
    waiting for someone to reload.
    """
    workspace_key = release.product.team.key
    if not workspace_key:
        return
    schedule_broadcast(
        workspace_key,
        "release_updated",
        {"release_id": str(release.id), "product_id": str(release.product.id), "name": release.name},
    )


def _broadcast_linked_releases_updated(linked: Release) -> None:
    """Tell the workspace a link to ``linked`` was added. Removing one sends the same from the link's own delete.

    A linked release stays monitored while a live release links to it, and so
    do the releases it links on and the releases shipping their SBOMs, so their
    pages repaint as well.
    """
    from sbomify.apps.core.services.release_lifecycle import releases_linked_from

    reached = {linked.pk, *releases_linked_from([linked.pk])}
    shipped = ReleaseArtifact.objects.filter(release_id__in=reached, sbom__isnull=False).values("sbom_id")
    moved = Release.objects.filter(Q(pk__in=reached) | Q(artifacts__sbom_id__in=shipped)).distinct()
    for release in moved.select_related("product__team"):
        _broadcast_release_updated(release)


def _broadcast_product_updated(product: Product) -> None:
    """Tell the workspace a product was edited, so open inventories repaint it."""
    if product.team.key:
        schedule_broadcast(product.team.key, "product_updated", {"product_id": str(product.id), "name": product.name})


def _broadcast_component_updated(component: Component) -> None:
    """Tell the workspace a component was edited, so open inventories repaint it."""
    if component.team.key:
        schedule_broadcast(
            component.team.key, "component_updated", {"component_id": str(component.id), "name": component.name}
        )


@dataclass(frozen=True)
class ProductLookupResult:
    """Container for a product API payload plus the ORM instance."""

    payload: dict[str, Any]
    instance: Product


# Creation schemas
class CreateItemRequest(BaseModel):
    name: str


class CreateItemResponse(BaseModel):
    id: str


router = Router(tags=["Products"], auth=(PersonalAccessTokenAuth(), django_auth))

PRIVATE_ITEMS_UPGRADE_MESSAGE = (
    "Community plan users cannot make items private. Upgrade to a paid plan to enable private items."
)


def _is_guest_member(request: HttpRequest, team_id: str | None = None) -> bool:
    """Check if the current user is a guest member of a team.

    Guest members should only have access to public pages and gated documents,
    not internal workspace APIs.

    Returns:
        True if user is a guest member, False otherwise
    """
    if not request.user.is_authenticated:
        return False

    resolved_team_id = team_id or _get_user_team_id(request)
    if not resolved_team_id:
        return False

    from sbomify.apps.teams.models import Member

    return Member.objects.filter(user=request.user, team_id=int(resolved_team_id), role="guest").exists()


def _is_internal_member(request: HttpRequest) -> bool:
    """Check if user can access internal workspace data (authenticated and not a guest)."""
    return bool(request.user and request.user.is_authenticated and not _is_guest_member(request))


def _enforce_limit_under_lock(team_id: str, resource_type: str) -> tuple[bool, str, ErrorCode | None]:
    """Re-count under a workspace row lock, for a caller about to insert.

    The plan, suspension and scheduled-downgrade checks live in
    ``_check_billing_limits`` and run before the transaction opens, because that
    path can reach Stripe and a transaction should not stay open across a network
    round trip. This does only the part that has to be serialized with the
    insert: lock the workspace, count, compare.

    Must be called inside ``transaction.atomic``, and the insert must follow in
    the same transaction, or the lock buys nothing. No effect on SQLite, which
    has no row locks.
    """
    if not is_billing_enabled():
        return True, "", None

    team = Workspace.objects.select_for_update().filter(id=team_id).first()
    if team is None:
        return False, "Workspace not found", ErrorCode.TEAM_NOT_FOUND

    try:
        plan = BillingPlan.objects.get(key=team.billing_plan)
    except BillingPlan.DoesNotExist:
        return False, "Invalid billing plan", ErrorCode.INVALID_BILLING_PLAN

    if resource_type not in RESOURCE_TYPE_TO_LIMIT_FIELD:
        return False, f"Invalid resource type: {resource_type}", ErrorCode.INVALID_DATA
    max_allowed = get_resource_limit(plan, resource_type)

    if plan.key == "enterprise" or max_allowed is None:
        return True, "", None

    current_count = get_team_asset_count(team_id, resource_type)
    if (current_count + 1) > max_allowed:
        return (
            False,
            f"You have reached the maximum {max_allowed} {resource_type}s allowed by your plan. "
            f"You currently have {current_count} {resource_type}s.",
            ErrorCode.BILLING_LIMIT_EXCEEDED,
        )
    return True, "", None


def _get_user_team_id(request: HttpRequest) -> str | None:
    """Get the current user's workspace ID from the session or fall back to user's default workspace."""
    from sbomify.apps.core.utils import get_team_id_from_session
    from sbomify.apps.teams.models import Member
    from sbomify.apps.teams.utils import get_user_default_team

    # Scoped access token — the token dictates the workspace
    token_team = getattr(request, "token_team", None)
    if token_team is not None:
        return str(token_team.id)

    # First try session-based workspace (for web UI)
    team_id = get_team_id_from_session(request)
    if team_id:
        return team_id

    # Fall back to user's default workspace (for API calls with bearer tokens)
    if request.user and request.user.is_authenticated:
        # Try to get the user's default workspace first
        default_team_id = get_user_default_team(request.user)
        if default_team_id:
            return str(default_team_id)

        # If no default workspace is set, fall back to first workspace.
        # Ordered so the fallback is deterministic: an unordered .first() could
        # hand two requests from the same user different workspaces (and let
        # REST and MCP resolve the same legacy token to different workspaces).
        first_membership = Member.objects.filter(user=request.user).select_related("team").order_by("pk").first()
        if first_membership:
            return str(first_membership.team.id)

    return None


def _get_team_crud_permission(request: HttpRequest, team_id: str) -> bool:
    """Resolve CRUD permission for a team once to avoid per-item membership queries."""
    if not request.user or not request.user.is_authenticated:
        return False

    from sbomify.apps.teams.models import Member

    member = Member.objects.filter(user=request.user, team_id=int(team_id)).only("role").first()
    if not member:
        return False

    # MANAGE, from the tier — not a second hardcoded list. _build_item_base
    # computes the same flag via can(..., "*:manage"), and the two disagreeing
    # would render an edit button the API then refuses (or hide one it allows).
    return member.role in MANAGE


def _private_items_allowed(team: Workspace) -> bool:
    return team.can_be_private()


TEA_SUBSCRIPTION_CREATE_REFUSED = "Subscribe to a component on a TEA server to create a TEA subscription."
TEA_SUBSCRIPTION_TYPE_FIXED = "A TEA subscription keeps its type, and other components can't become one."


def _type_change_refused(current: str, new: str) -> bool:
    """A subscription carries remote state no other type has, so neither side of that change is allowed."""
    return current != new and Component.ComponentType.TEA_SUBSCRIPTION in (current, new)


def _gated_visibility_allowed(team: Workspace) -> bool:
    """Check if gated visibility is allowed for the team (Business or Enterprise plans)."""
    return team.can_be_private()  # Same restriction as private items


def _ensure_latest_release_exists(product: "Product") -> None:
    """Ensure a latest release exists for the product.

    This function is called when users access products to proactively create
    latest releases if they don't exist. Failures are logged but don't
    interrupt the main request flow.

    Args:
        product: The product to ensure has a latest release
    """
    try:
        # Import here to avoid circular imports
        from sbomify.apps.core.models import Release

        # This will create the latest release if it doesn't exist
        Release.get_or_create_latest_release(product)

    except Exception as e:
        # Log the error but don't fail the main request
        log.warning(f"Failed to ensure latest release for product {product.id}: {e}")


def _ensure_latest_releases_exist(products: QuerySet[Product]) -> None:
    """``_ensure_latest_release_exists`` for a list, which first asks in one query who lacks one."""
    from sbomify.apps.core.models import LATEST_RELEASE_NAME

    for product in products.exclude(releases__name=LATEST_RELEASE_NAME):
        _ensure_latest_release_exists(product)


def _workspace_can(request: HttpRequest) -> Callable[[str, Any], bool]:
    """``can`` for the rows of a list, asked once per action and workspace instead of once per row.

    A role action is decided by the credential and the caller's role in the
    item's workspace, so it has one answer for every item in there.
    ``component:access`` is decided per component and must not go through this.
    """
    answers: dict[tuple[str, Any], bool] = {}

    def allowed(action: str, item: Any) -> bool:
        key = (action, item.team_id)
        if key not in answers:
            answers[key] = can(request, action, item).allowed
        return answers[key]

    return allowed


def _build_item_base(
    request: HttpRequest,
    item: Any,
    has_crud_permissions: bool | None,
) -> dict[str, Any]:
    """Fields common to every item-type response."""
    # ``item`` is a Product or a Component; use the resource-specific manage
    # action so the catalog stays meaningful (both map to the same MANAGE tier).
    manage_action = "product:manage" if isinstance(item, Product) else "component:manage"
    return {
        "id": item.id,
        "name": item.name,
        "slug": get_component_public_slug(item, request) if isinstance(item, Component) else item.slug,
        "team_id": str(item.team_id),
        "created_at": item.created_at.isoformat(),
        "has_crud_permissions": (
            has_crud_permissions if has_crud_permissions is not None else can(request, manage_action, item).allowed
        ),
    }


def _visible_custom_metadata(
    request: HttpRequest, item: Any, read_action: str, allowed: Callable[[str, Any], bool] | None = None
) -> dict[str, str]:
    """Custom metadata is internal to the workspace that owns the item.

    The endpoints serving a public product or component answer anonymous
    callers, guests and members of other workspaces too; those get an empty
    object. Only a caller holding ``read_action`` on the item, by session or by
    a valid access token, gets the pairs.
    """
    allowed = allowed or _workspace_can(request)
    user = getattr(request, "user", None)
    if user is None or not user.is_authenticated or not allowed(read_action, item):
        return {}
    # jsonb hands keys back in its own storage order; sort for a stable response.
    return dict(sorted((item.custom_metadata or {}).items()))


def _build_product_response(
    request: HttpRequest,
    product: Any,
    has_crud_permissions: bool | None = None,
    allowed: Callable[[str, Any], bool] | None = None,
) -> dict[str, Any]:
    """Build the API response for a single Product.

    NB: this function expects ``product`` to have been fetched through
    ``optimize_product_queryset()`` so that ``component_count``,
    ``components``, ``identifiers``, and ``links`` are already
    prefetched/annotated. The ``hasattr`` fallbacks below are belt-and-
    suspenders for ad-hoc callers; relying on them in a request path
    would trigger N+1. A list passes one ``_workspace_can`` for all its rows.
    """
    allowed = allowed or _workspace_can(request)
    response = _build_item_base(request, product, has_crud_permissions)
    response["is_public"] = product.is_public
    response["description"] = product.description

    # A public product is readable by anyone, but its private components are not:
    # to a caller who cannot read the workspace's internal inventory, a private
    # component does not exist. Mirror the Trust Center component panel and
    # _build_release_response — public and gated are listable, private is not —
    # so an anonymous GET of a public product no longer enumerates the names and
    # ids of the private components attached to it. ``components`` is prefetched
    # by optimize_product_queryset(), so filtering in Python adds no query, and
    # ``component_count`` is derived from the same list so the two never disagree.
    components = list(product.components.all())
    if not allowed("component:read_internal", product):
        listable = (Component.Visibility.PUBLIC, Component.Visibility.GATED)
        components = [component for component in components if component.visibility in listable]
        response["component_count"] = len(components)
    else:
        response["component_count"] = (
            product.component_count if hasattr(product, "component_count") else len(components)
        )
    response["components"] = [
        {
            "id": component.id,
            "name": component.name,
            "slug": get_component_public_slug(component, request),
            "visibility": component.visibility,
            "is_global": component.is_global,
            "component_type": component.component_type,
            "component_type_display": component.get_component_type_display(),
        }
        for component in components
    ]
    response["identifiers"] = [
        {
            "id": identifier.id,
            "identifier_type": identifier.identifier_type,
            "value": identifier.value,
            "created_at": identifier.created_at.isoformat(),
        }
        for identifier in product.identifiers.all()
    ]
    response["links"] = [
        {
            "id": link.id,
            "link_type": link.link_type,
            "title": link.title,
            "url": link.url,
            "description": link.description,
            "created_at": link.created_at.isoformat(),
        }
        for link in product.links.all()
    ]
    # Lifecycle event fields (aligned with Common Lifecycle Enumeration)
    response["release_date"] = product.release_date.isoformat() if product.release_date else None
    response["end_of_support"] = product.end_of_support.isoformat() if product.end_of_support else None
    response["end_of_life"] = product.end_of_life.isoformat() if product.end_of_life else None
    response["custom_metadata"] = _visible_custom_metadata(request, product, "product:read", allowed)
    return response


def _build_component_response(
    request: HttpRequest,
    component: Any,
    has_crud_permissions: bool | None = None,
    allowed: Callable[[str, Any], bool] | None = None,
) -> dict[str, Any]:
    """Build the API response for a single Component. A list passes one ``_workspace_can`` for all its rows."""
    from sbomify.apps.core.services.access_control import check_component_access
    from sbomify.apps.sboms.models import SBOM

    allowed = allowed or _workspace_can(request)
    response = _build_item_base(request, component, has_crud_permissions)
    response["visibility"] = component.visibility
    response["gating_mode"] = component.gating_mode
    response["nda_document_id"] = component.nda_document_id
    response["sbom_count"] = (
        component.sbom_count
        if hasattr(component, "sbom_count")
        else component.sbom_set.filter(bom_type=SBOM.BomType.SBOM).count()
    )
    response["document_count"] = (
        component.document_count if hasattr(component, "document_count") else component.document_set.count()
    )
    # Supplier and author contacts can be in here, and a gated component keeps those for the
    # readers its ``/metadata`` endpoint answers.
    readable = (
        component.visibility != Component.Visibility.GATED
        or allowed("component:read_internal", component)
        or check_component_access(request, component).has_access
    )
    response["metadata"] = component.metadata if readable else {}
    response["custom_metadata"] = _visible_custom_metadata(request, component, "component:read_internal", allowed)
    response["component_type"] = component.component_type
    response["component_type_display"] = component.get_component_type_display()
    response["is_global"] = getattr(component, "is_global", False)
    # Always None: freshness was removed and the key stays for the frozen response contract.
    response["freshness"] = None
    return response


def _build_item_response(
    request: HttpRequest,
    item: Any,
    item_type: str,
    has_crud_permissions: bool | None = None,
    allowed: Callable[[str, Any], bool] | None = None,
) -> Any:
    """Dispatch to the per-type response builder.

    Kept as a thin dispatcher because 12 call sites pass an `item_type`
    string. New code should call ``_build_product_response`` /
    ``_build_component_response`` directly.
    """
    if item_type == "product":
        return _build_product_response(request, item, has_crud_permissions, allowed)
    if item_type == "component":
        return _build_component_response(request, item, has_crud_permissions, allowed)
    raise ValueError(f"Unknown item_type: {item_type!r}")


# A component's metadata comes back whole in every answer that names the
# component, lists and public pages included. As JSON text, in characters.
MAX_COMPONENT_METADATA_LENGTH = 100_000


def _component_metadata_refused(new: dict[str, Any] | None, stored: dict[str, Any] | None = None) -> Any:
    """The 400 for metadata over the limit, or ``None``. A longer value stored earlier may be sent back unchanged."""
    if not new or new == stored or len(json.dumps(new, ensure_ascii=False)) <= MAX_COMPONENT_METADATA_LENGTH:
        return None
    return 400, {
        "detail": f"Component metadata must be {MAX_COMPONENT_METADATA_LENGTH:,} characters of JSON or fewer",
        "error_code": ErrorCode.VALIDATION_ERROR,
    }


# What an anonymous caller gets for page_size=-1: this many rows a page instead
# of every row. Ten full pages, so the lists people publish still come whole.
MAX_ANONYMOUS_PAGE_SIZE = 1000


class _EveryRow(int):
    """A page size that no request can send, see ``EVERY_ROW``."""


# For our own pages that call a list view directly and render every row whoever
# is reading. A page_size of -1 from a query string is a plain int.
EVERY_ROW = _EveryRow(-1)


def _paginate_queryset(queryset: Any, page: int = 1, page_size: int = 15, *, request: HttpRequest | None = None) -> Any:
    """
    Paginate a Django queryset and return items with pagination metadata.

    Args:
        queryset: Django queryset to paginate. The caller is responsible for
            applying a deterministic `.order_by(...)` — without it, the
            paginator produces an `UnorderedObjectListWarning` and adjacent
            pages may contain overlapping rows under concurrent writes.
        page: Page number (1-based). Values < 1 are clamped to 1.
            Page numbers ABOVE ``total_pages`` return an empty `items`
            list with ``has_next=False`` — they do NOT silently fall back
            to page 1. Clients walking pages should stop when ``items``
            is empty (or when ``has_next`` is False).
        page_size: Number of items per page. Use -1 to get all items without
            pagination. Other values are clamped to the range [1, 100].
        request: The request being answered. -1 means every row only to a
            signed-in caller. An anonymous one, or no request, gets pages of
            ``MAX_ANONYMOUS_PAGE_SIZE``, which is the same answer up to that
            many rows and says ``has_next`` past it.

    Returns:
        tuple: (paginated_items, pagination_meta)

    Note on out-of-range pages: a previous implementation silently re-served
    page 1 when the requested page was beyond `total_pages`. That meant
    a naive `while True: GET ?page=N; N += 1` walker would loop forever
    returning duplicates (see issue #949). The current behaviour treats
    pages > total_pages as empty, mirroring how every well-behaved REST
    paginator (DRF, Ninja's built-in, etc.) handles it. Note that page < 1
    is clamped to 1 (not returned as empty), so `PageNotAnInteger` from
    Django's `Paginator` is effectively unreachable from this code path —
    the `try/except` below is defense-in-depth for any future caller that
    bypasses the `max(1, page)` clamp.
    """
    from django.core.paginator import EmptyPage, PageNotAnInteger, Paginator

    # Special case: page_size = -1 means return all items
    if page_size == -1:
        total_count = queryset.count()
        user = getattr(request, "user", None)
        signed_in = user is not None and user.is_authenticated
        if signed_in or page_size is EVERY_ROW or total_count <= MAX_ANONYMOUS_PAGE_SIZE:
            pagination_meta = PaginationMeta(
                total=total_count,
                page=1,
                page_size=total_count,
                total_pages=1,
                has_previous=False,
                has_next=False,
            )
            return list(queryset), pagination_meta
        page_size = MAX_ANONYMOUS_PAGE_SIZE
    else:
        page_size = min(max(1, page_size), 100)  # Ensure page_size is between 1 and 100

    page = max(1, page)  # Ensure page is at least 1

    paginator = Paginator(queryset, page_size)

    try:
        paginated_items = paginator.page(page)
        items_list = list(paginated_items.object_list)
        has_previous = paginated_items.has_previous()
        has_next = paginated_items.has_next()
    except (EmptyPage, PageNotAnInteger):
        # Out-of-range page (> total_pages): return an empty slice with
        # `has_next=False` so naive page-walkers terminate. Do NOT fall
        # back to page 1 — that caused issue #949. Note: page < 1 was
        # clamped to 1 above so it never reaches this branch — Django's
        # `PageNotAnInteger` is only raised for `page=NaN` / non-numeric
        # input, which Django Ninja already rejects at the Query layer.
        # We keep both exception classes in the `except` tuple as defence
        # in depth.
        items_list = []
        # The requested page may legitimately be > total_pages; report
        # has_previous as True iff at least one item exists in the
        # collection (so a client that overshoots can step back).
        has_previous = paginator.count > 0
        has_next = False

    pagination_meta = PaginationMeta(
        total=paginator.count,
        page=page,
        page_size=page_size,
        total_pages=paginator.num_pages,
        has_previous=has_previous,
        has_next=has_next,
    )

    return items_list, pagination_meta


def _check_billing_limits(team_id: str, resource_type: str) -> tuple[bool, str, ErrorCode | None]:
    """
    Check if team has reached billing limits for the given resource type.
    Also checks for suspended accounts due to payment failure.

    Args:
    Returns:
        (can_create, error_message, error_code): Tuple of boolean, error message, and error code
    """
    # If billing is disabled, bypass all checks - treat all teams as enterprise
    if not is_billing_enabled():
        return True, "", None

    try:
        team = Workspace.objects.get(id=team_id)
    except Workspace.DoesNotExist:
        return False, "Workspace not found", ErrorCode.TEAM_NOT_FOUND

    # Check for payment failure / suspended account
    if team.is_payment_restricted:
        return (
            False,
            "Your account is suspended due to payment failure. Please update your payment method to create resources.",
            ErrorCode.BILLING_LIMIT_EXCEEDED,
        )

    # If billing plan is None, set it to community plan first
    if not team.billing_plan:
        try:
            plan = BillingPlan.objects.get(key="community")
            team.billing_plan = "community"
            if not team.billing_plan_limits:
                team.billing_plan_limits = {}
            team.billing_plan_limits.update(
                {
                    "max_products": plan.max_products,
                    "max_components": plan.max_components,
                    "subscription_status": "active",
                    "last_updated": timezone.now().isoformat(),
                }
            )
            team.save(update_fields=["billing_plan", "billing_plan_limits"])
            log.info(f"Set billing_plan to community for team {team.key} (was None)")
        except BillingPlan.DoesNotExist:
            return False, "No active billing plan", ErrorCode.NO_BILLING_PLAN

    # CHECK SCHEDULED DOWNGRADE LIMITS
    billing_limits = team.billing_plan_limits or {}
    cancel_at_period_end = billing_limits.get("cancel_at_period_end", False)
    scheduled_downgrade_plan = billing_limits.get("scheduled_downgrade_plan", "community")
    stripe_subscription_id = billing_limits.get("stripe_subscription_id")

    if cancel_at_period_end and scheduled_downgrade_plan:
        # Fetch real-time subscription data from Stripe to verify cancel_at_period_end status
        assert stripe_subscription_id is not None
        assert team.key is not None
        real_cancel_at_period_end = get_subscription_cancel_at_period_end(
            stripe_subscription_id, team.key, fallback_value=cancel_at_period_end
        )

        # If user cancelled the cancellation (reactivated subscription)
        if not real_cancel_at_period_end:
            # Clear scheduled_downgrade_plan flag
            billing_limits.pop("scheduled_downgrade_plan", None)
            invalidate_subscription_cache(stripe_subscription_id, team.key)
            team.billing_plan_limits = billing_limits
            team.save()
            log.info(f"User reactivated subscription for team {team.key}, cleared scheduled downgrade")
        else:
            # Still scheduled, check against target plan limits
            try:
                target_plan = BillingPlan.objects.get(key=scheduled_downgrade_plan)
            except BillingPlan.DoesNotExist:
                log.warning("Target plan not found for scheduled downgrade, skipping check")
            else:
                max_allowed = get_resource_limit(target_plan, resource_type)

                # Check if creating this resource would exceed target plan limits
                if max_allowed is not None and (get_team_asset_count(team_id, resource_type) + 1) > max_allowed:
                    error_message = (
                        f"You cannot create this {resource_type} because your scheduled downgrade to "
                        f"{target_plan.name} would exceed the plan limit of {max_allowed} {resource_type}s. "
                        f"Please reduce your usage or continue with your current plan."
                    )
                    return False, error_message, ErrorCode.BILLING_LIMIT_EXCEEDED

    # At this point, billing_plan should be set (handled above)
    # But double-check in case it wasn't saved properly
    if not team.billing_plan:
        try:
            plan = BillingPlan.objects.get(key="community")
            team.billing_plan = "community"
            if not team.billing_plan_limits:
                team.billing_plan_limits = {}
            team.billing_plan_limits.update(
                {
                    "max_products": plan.max_products,
                    "max_components": plan.max_components,
                    "subscription_status": "active",
                    "last_updated": timezone.now().isoformat(),
                }
            )
            team.save(update_fields=["billing_plan", "billing_plan_limits"])
            log.warning(f"billing_plan was still None for team {team.key}, set to community")
        except BillingPlan.DoesNotExist:
            return False, "No active billing plan", ErrorCode.NO_BILLING_PLAN

    try:
        plan = BillingPlan.objects.get(key=team.billing_plan)
    except BillingPlan.DoesNotExist:
        return False, "Invalid billing plan", ErrorCode.INVALID_BILLING_PLAN

    # Get current count and limits
    if resource_type not in RESOURCE_TYPE_TO_LIMIT_FIELD:
        return False, f"Invalid resource type: {resource_type}", ErrorCode.INVALID_DATA
    current_count = get_team_asset_count(team_id, resource_type)
    max_allowed = get_resource_limit(plan, resource_type)

    # Enterprise plan or None (unlimited) values have no limits
    if plan.key == "enterprise" or max_allowed is None:
        return True, "", None

    # Check if creating this resource would exceed the limit
    # We check (current_count + 1) > max_allowed to prevent creating one more that would exceed
    if max_allowed is not None and (current_count + 1) > max_allowed:
        return (
            False,
            f"You have reached the maximum {max_allowed} {resource_type}s allowed by your plan. "
            f"You currently have {current_count} {resource_type}s.",
            ErrorCode.BILLING_LIMIT_EXCEEDED,
        )

    return True, "", None


# =============================================================================
# PRODUCT CRUD ENDPOINTS
# =============================================================================


@router.post(
    "/products",
    response={201: ProductResponseSchema, 400: ErrorResponse, 403: ErrorResponse, 500: ErrorResponse},
)
def create_product(request: HttpRequest, payload: ProductCreateSchema) -> Any:
    """Create a new product."""
    # Block guest members from creating products
    if _is_guest_member(request):
        return 403, {"detail": "Guest members can only access public pages", "error_code": ErrorCode.FORBIDDEN}

    team_id = _get_user_team_id(request)
    if not team_id:
        return 403, {"detail": "No current team selected", "error_code": ErrorCode.NO_CURRENT_TEAM}

    # Plan state, suspension and the Stripe-backed downgrade path, all outside
    # the transaction: none of it should hold one open across a network call.
    can_create, error_msg, error_code = _check_billing_limits(team_id, "product")
    if not can_create:
        return 403, {"detail": error_msg, "error_code": error_code}

    try:
        with transaction.atomic():
            # The count that decides, under a row lock and in the same
            # transaction as the insert. The check above can go stale between
            # the two, which is the race this closes.
            can_create, error_msg, error_code = _enforce_limit_under_lock(team_id, "product")
            if not can_create:
                return 403, {"detail": error_msg, "error_code": error_code}

            # Check if user has permission to create products in this team
            team = Workspace.objects.get(id=team_id)
            if not can(request, "product:create", team):
                return 403, {
                    "detail": "You don't have permission to create products in this workspace",
                    "error_code": ErrorCode.FORBIDDEN,
                }

            allow_private = _private_items_allowed(team)

            product = Product.objects.create(
                name=payload.name,
                description=payload.description,
                team_id=team_id,
                is_public=True if not allow_private else False,
            )

        # Broadcast to workspace for real-time UI updates (after transaction commits)
        assert team.key is not None
        schedule_broadcast(team.key, "product_created", {"product_id": str(product.id), "name": product.name})

        # Deferred via ``on_commit`` for the same reason as
        # ``schedule_broadcast`` above: if the create transaction rolls
        # back (or the view runs inside an outer atomic that rolls
        # back), no ghost ``product:created`` event ships for a product
        # that was never persisted.
        captured_team_key = team.key
        captured_product_id = str(product.id)
        captured_is_public = product.is_public
        transaction.on_commit(
            lambda: capture_for_request(
                request,
                "product:created",
                {"product_id": captured_product_id, "is_public": captured_is_public},
                workspace_key=captured_team_key,
            )
        )

        return 201, _build_item_response(request, product, "product")

    except IntegrityError:
        return 400, {
            "detail": "A product with this name already exists in this team",
            "error_code": ErrorCode.DUPLICATE_NAME,
        }
    except Workspace.DoesNotExist:
        return 403, {"detail": "Workspace not found", "error_code": ErrorCode.TEAM_NOT_FOUND}
    except Exception:
        log.exception("Error creating product")
        return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


@router.get(
    "/products",
    response={200: PaginatedProductsResponse, 403: ErrorResponse, 500: ErrorResponse},
)
def list_products(request: HttpRequest, page: int = Query(1), page_size: int = Query(15)) -> Any:  # type: ignore[type-arg]
    """List products for the authenticated user's workspace."""
    try:
        if _is_guest_member(request):
            return 403, {
                "detail": "Guest members can only access public pages",
                "error_code": ErrorCode.FORBIDDEN,
            }

        team_id = _get_user_team_id(request)
        if not team_id:
            return 403, {"detail": "No current team selected", "error_code": ErrorCode.NO_CURRENT_TEAM}

        # Route this internal read through can() so a narrow-scoped API token
        # (e.g. a publish-only CI token) honours its scope: listing products
        # exposes private workspace data, which a non-read token scope must not
        # reach. No behaviour change for sessions or full/unscoped tokens —
        # product:read is the READ_INTERNAL tier, which every internal member
        # already satisfies; it only adds the token action-scope gate.
        # Guests hold no read tier and are denied here, by design.
        team = Workspace.objects.filter(id=team_id).first()
        if team is not None and not can(request, "product:read", team):
            return 403, {"detail": "Forbidden", "error_code": ErrorCode.FORBIDDEN}

        products_queryset = optimize_product_queryset(Product.objects.filter(team_id=int(team_id)))
        has_crud_permissions = _get_team_crud_permission(request, team_id)

        # Apply pagination
        paginated_products, pagination_meta = _paginate_queryset(products_queryset, page, page_size, request=request)

        # Ensure latest releases exist for all products when users view their dashboard
        _ensure_latest_releases_exist(Product.objects.filter(id__in=[product.id for product in paginated_products]))

        # Build response items
        allowed = _workspace_can(request)
        items = [
            _build_item_response(request, product, "product", has_crud_permissions, allowed)
            for product in paginated_products
        ]

        return 200, PaginatedProductsResponse(items=items, pagination=pagination_meta)
    except Exception:
        log.exception("Error listing products")
        return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


def _get_product_with_instance(
    request: HttpRequest,
    product_id: str,
) -> tuple[int, ProductLookupResult | dict[str, Any]]:
    """Internal helper that returns both serialized payload and ORM instance."""
    try:
        product = optimize_product_queryset(Product.objects.filter(pk=product_id)).get()
    except Product.DoesNotExist:
        return 404, {"detail": "Product not found", "error_code": ErrorCode.NOT_FOUND}

    # Ensure latest release exists when users access the product
    _ensure_latest_release_exists(product)

    # For private products, require authentication and team access
    if not product.is_public:
        if not request.user or not request.user.is_authenticated:
            return 403, {
                "detail": "Authentication required for private items",
                "error_code": ErrorCode.UNAUTHORIZED,
            }

        if not can(request, "product:read", product):
            return 403, {"detail": "Access denied", "error_code": ErrorCode.FORBIDDEN}

    response_payload = _build_item_response(request, product, "product")
    return 200, ProductLookupResult(payload=response_payload, instance=product)


@router.get(
    "/products/{product_id}",
    response={200: ProductResponseSchema, 403: ErrorResponse, 404: ErrorResponse},
    auth=None,
)
@decorate_view(optional_token_auth)
def get_product(request: HttpRequest, product_id: str) -> Any:
    """Get a specific product by ID."""
    status, result = _get_product_with_instance(request, product_id)
    if status != 200:
        return status, result

    assert isinstance(result, ProductLookupResult)
    return status, result.payload


@router.get(
    "/products/{product_id}/eol-readiness",
    response={200: dict[str, Any], 403: ErrorResponse, 404: ErrorResponse},
    summary="Whether a product can reach end of life with CRA 6.1.6 satisfied",
    description="Reports the notice period, the critical and high findings neither patched nor formally "
    "risk-accepted, and whether a final SBOM and VEX exist to publish.",
)
def get_product_eol_readiness(request: HttpRequest, product_id: str) -> Any:
    """The pre-EOL check (CRA checklist 6.1.5/6.1.6)."""
    from dataclasses import asdict

    from sbomify.apps.core.services.eol import eol_readiness

    status, result = _get_product_with_instance(request, product_id)
    if status != 200:
        return status, result

    assert isinstance(result, ProductLookupResult)
    # _get_product_with_instance only checks access for private products — a
    # public one is readable by anyone, which is right for the product page and
    # wrong here. Readiness lists the product's unresolved critical and high
    # findings by advisory id, which is internal remediation state and not
    # something being publicly listed makes public.
    if not can(request, "product:read", result.instance):
        return 403, {"detail": "Access denied", "error_code": ErrorCode.FORBIDDEN}

    readiness = eol_readiness(result.instance)
    payload = asdict(readiness)
    # The derived verdicts are the point of the endpoint; a caller should not
    # have to re-implement the checklist rule to read the answer.
    payload["is_ready"] = readiness.is_ready
    payload["blocking_count"] = readiness.blocking_count
    payload["problems"] = readiness.problems
    payload["end_of_support"] = readiness.end_of_support.isoformat() if readiness.end_of_support else None
    payload["end_of_life"] = readiness.end_of_life.isoformat() if readiness.end_of_life else None
    return 200, payload


@router.put(
    "/products/{product_id}",
    response={
        200: ProductResponseSchema,
        400: ErrorResponse,
        403: ErrorResponse,
        404: ErrorResponse,
        500: ErrorResponse,
    },
)
def update_product(request: HttpRequest, product_id: str, payload: ProductUpdateSchema) -> Any:
    """Update a product."""
    # Block guest members from updating products
    if _is_guest_member(request):
        return 403, {"detail": "Guest members can only access public pages", "error_code": ErrorCode.FORBIDDEN}

    try:
        product = Product.objects.get(pk=product_id)
    except Product.DoesNotExist:
        return 404, {"detail": "Product not found", "error_code": ErrorCode.NOT_FOUND}

    if not can(request, "product:manage", product):
        return 403, {"detail": "You don't have permission to update this product", "error_code": ErrorCode.FORBIDDEN}

    # Changing what the world can see is ADMINISTER, not MANAGE — the same
    # carve-out shape as DELETE. Only checked when the value actually changes, so
    # a member editing a product's name is not blocked by a field they left alone.
    if payload.is_public != product.is_public and not can(request, "product:set_visibility", product):
        return 403, {
            "detail": "Only owners and admins can change a product's visibility",
            "error_code": ErrorCode.FORBIDDEN,
        }

    try:
        with transaction.atomic():
            # Locked and read again: saving the copy loaded above would put back
            # dates an edit committed since, while their events kept the new ones.
            product = Product.objects.select_for_update().get(pk=product.pk)
            if payload.is_public is False and not _private_items_allowed(product.team):
                return 403, {"detail": PRIVATE_ITEMS_UPGRADE_MESSAGE}

            product.name = payload.name
            product.description = payload.description
            product.is_public = payload.is_public
            if "custom_metadata" in payload.model_fields_set:
                product.custom_metadata = payload.custom_metadata or {}

            product.save()
            # Lifecycle dates are CLE events, the one place they are stored. Only the
            # ones the client sent: a date left out is not a null, which withdraws its events.
            dated = set_product_dates(
                product,
                {
                    field: getattr(payload, field)
                    for field in ("release_date", "end_of_support", "end_of_life")
                    if field in payload.model_fields_set
                },
            )
            if not dated.ok:
                transaction.set_rollback(True)
                return 400, {"detail": dated.error, "error_code": ErrorCode.INVALID_DATA}
            _broadcast_product_updated(product)

        return 200, _build_item_response(request, product, "product")

    except IntegrityError:
        return 400, {
            "detail": "A product with this name already exists in this team",
            "error_code": ErrorCode.DUPLICATE_NAME,
        }
    except Exception:
        log.exception(f"Error updating product {product_id}")
        return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


@router.patch(
    "/products/{product_id}",
    response={
        200: ProductResponseSchema,
        400: ErrorResponse,
        403: ErrorResponse,
        404: ErrorResponse,
        500: ErrorResponse,
    },
)
def patch_product(request: HttpRequest, product_id: str, payload: ProductPatchSchema) -> Any:
    """Partially update a product."""
    # Block guest members from patching products
    if _is_guest_member(request):
        return 403, {"detail": "Guest members can only access public pages", "error_code": ErrorCode.FORBIDDEN}

    try:
        product = Product.objects.get(pk=product_id)
    except Product.DoesNotExist:
        return 404, {"detail": "Product not found", "error_code": ErrorCode.NOT_FOUND}

    if not can(request, "product:manage", product):
        return 403, {"detail": "You don't have permission to update this product", "error_code": ErrorCode.FORBIDDEN}

    try:
        with transaction.atomic():
            # Locked and read again, as in the PUT above.
            product = Product.objects.select_for_update().get(pk=product.pk)
            # Handle relationship updates separately
            update_data = payload.model_dump(exclude_unset=True)
            component_ids = update_data.pop("component_ids", None)

            # Validate public/private constraints before making changes
            new_is_public = update_data.get("is_public", product.is_public)

            # Changing what the world can see is ADMINISTER, not MANAGE. Only
            # checked when the value actually changes, so a member patching an
            # unrelated field is unaffected. This also covers the cascade below,
            # which pushes the product's visibility onto its components.
            if new_is_public != product.is_public and not can(request, "product:set_visibility", product):
                return 403, {
                    "detail": "Only owners and admins can change a product's visibility",
                    "error_code": ErrorCode.FORBIDDEN,
                }

            # Check billing plan restrictions when trying to make items private
            if not new_is_public and product.is_public and not _private_items_allowed(product.team):
                return 403, {"detail": PRIVATE_ITEMS_UPGRADE_MESSAGE}

            # If updating component relationships, validate constraints
            if component_ids is not None:
                components_qs = Component.objects.filter(id__in=component_ids, team_id=product.team_id)
                if components_qs.count() != len(set(component_ids)):
                    return 400, {"detail": "Some components were not found or inaccessible"}

                for component in components_qs:
                    if not can(request, "component:manage", component):
                        return 403, {"detail": f"No permission to modify component {component.name}"}

                # Workspace-scoped (``is_global=True``) components are
                # explicitly NOT attached to any product — they live at the
                # workspace level. Reject the patch instead of silently
                # demoting them.
                global_names = [c.name for c in components_qs if c.is_global]
                if global_names:
                    return 400, {
                        "detail": (
                            "Cannot attach workspace-scoped components to a product: " + ", ".join(global_names)
                        ),
                        "error_code": ErrorCode.INVALID_DATA,
                    }

                product.components.set(components_qs)

            # Update simple fields. Lifecycle dates are CLE events, the one place they are stored.
            dates = {
                field: update_data.pop(field)
                for field in ("release_date", "end_of_support", "end_of_life")
                if field in update_data
            }
            if "custom_metadata" in update_data:
                # An explicit null clears the set; the column itself is never NULL.
                update_data["custom_metadata"] = update_data["custom_metadata"] or {}
            for field, value in update_data.items():
                setattr(product, field, value)
            product.save()
            dated = set_product_dates(product, dates)
            if not dated.ok:
                transaction.set_rollback(True)
                return 400, {"detail": dated.error, "error_code": ErrorCode.INVALID_DATA}
            _broadcast_product_updated(product)

        return 200, _build_item_response(request, product, "product")

    except IntegrityError:
        return 400, {
            "detail": "A product with this name already exists in this team",
            "error_code": ErrorCode.DUPLICATE_NAME,
        }
    except Exception:
        log.exception(f"Error patching product {product_id}")
        return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


@router.delete(
    "/products/{product_id}",
    response={204: None, 403: ErrorResponse, 404: ErrorResponse, 409: ErrorResponse, 500: ErrorResponse},
)
def delete_product(request: HttpRequest, product_id: str) -> Any:
    """Delete a product."""
    # Block guest members from deleting products
    if _is_guest_member(request):
        return 403, {"detail": "Guest members can only access public pages", "error_code": ErrorCode.FORBIDDEN}

    try:
        product = Product.objects.select_related("team").get(pk=product_id)
    except Product.DoesNotExist:
        return 404, {"detail": "Product not found", "error_code": ErrorCode.NOT_FOUND}

    if not can(request, "product:delete", product):
        return 403, {
            "detail": "Only workspace owners and admins can delete products",
            "error_code": ErrorCode.FORBIDDEN,
        }

    # Capture data for broadcast before deletion
    workspace_key = product.team.key
    product_name = product.name

    from sbomify.apps.compliance.services.report_service import delete_with_reports

    try:
        with transaction.atomic():
            reconcile_after_removal(product.releases.values_list("pk", flat=True))
            deleted = delete_with_reports(
                [product], "product", "This product has a filed CRA report, kept as evidence, so it cannot be deleted."
            )
            if not deleted.ok:
                # Drops the reconciles queued above: nothing was removed.
                transaction.set_rollback(True)
        if not deleted.ok:
            return deleted.status_code, {"detail": deleted.error, "error_code": ErrorCode.CONFLICT}

        # Broadcast to workspace for real-time UI updates (after transaction commits)
        if workspace_key:
            schedule_broadcast(workspace_key, "product_deleted", {"product_id": product_id, "name": product_name})

        return 204, None
    except Exception:
        log.exception(f"Error deleting product {product_id}")
        return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


# =============================================================================
# PRODUCT IDENTIFIER CRUD ENDPOINTS
# =============================================================================


@router.post(
    "/products/{product_id}/identifiers",
    response={
        201: ProductIdentifierSchema,
        400: ErrorResponse,
        403: ErrorResponse,
        404: ErrorResponse,
        500: ErrorResponse,
    },
)
def create_product_identifier(request: HttpRequest, product_id: str, payload: ProductIdentifierCreateSchema) -> Any:
    """Create a new product identifier."""
    # Block guest members from creating product identifiers
    if _is_guest_member(request):
        return 403, {"detail": "Guest members can only access public pages", "error_code": ErrorCode.FORBIDDEN}

    try:
        product = Product.objects.get(pk=product_id)
    except Product.DoesNotExist:
        return 404, {"detail": "Product not found", "error_code": ErrorCode.NOT_FOUND}

    if not can(request, "product:manage", product):
        return 403, {
            "detail": "You don't have permission to manage this product's identifiers",
            "error_code": ErrorCode.FORBIDDEN,
        }

    # Check billing plan restrictions - product identifiers only for business and enterprise
    if is_billing_enabled() and product.team.billing_plan == "community":
        return 403, {
            "detail": (
                "Product identifiers are only available for business and enterprise plans. "
                "Upgrade your plan to access this feature."
            ),
            "error_code": ErrorCode.BILLING_LIMIT_EXCEEDED,
        }

    try:
        with transaction.atomic():
            # Import here to avoid issues
            from sbomify.apps.sboms.models import ProductIdentifier

            identifier = ProductIdentifier.objects.create(
                product=product,
                identifier_type=payload.identifier_type,
                value=payload.value,
            )

        return 201, {
            "id": identifier.id,
            "identifier_type": identifier.identifier_type,
            "value": identifier.value,
            "created_at": identifier.created_at.isoformat(),
        }

    except IntegrityError:
        return 400, {
            "detail": (
                f"An identifier of type {payload.identifier_type} "
                f"with value '{payload.value}' already exists in this team"
            ),
            "error_code": ErrorCode.DUPLICATE_NAME,
        }
    except DjangoValidationError as e:
        return 400, {"detail": "; ".join(e.messages), "error_code": ErrorCode.DUPLICATE_NAME}
    except Exception:
        log.exception("Error creating product identifier")
        return 500, {"detail": "Failed to create identifier", "error_code": ErrorCode.INTERNAL_ERROR}


@router.get(
    "/products/{product_id}/identifiers",
    response={200: PaginatedProductIdentifiersResponse, 403: ErrorResponse, 404: ErrorResponse, 500: ErrorResponse},
    auth=None,
)
@decorate_view(optional_token_auth)
def list_product_identifiers(
    request: HttpRequest,
    product_id: str,
    page: int = Query(1),  # type: ignore[type-arg]
    page_size: int = Query(15),  # type: ignore[type-arg]
) -> Any:
    """List all identifiers for a product."""
    try:
        product = Product.objects.get(pk=product_id)
    except Product.DoesNotExist:
        return 404, {"detail": "Product not found", "error_code": ErrorCode.NOT_FOUND}

    # If product is public, allow unauthenticated access
    if product.is_public:
        pass
    else:
        # For private products, require authentication and team access
        if not request.user or not request.user.is_authenticated:
            return 403, {"detail": "Authentication required for private items", "error_code": ErrorCode.UNAUTHORIZED}

        if not can(request, "product:read", product):
            return 403, {"detail": "Access denied", "error_code": ErrorCode.FORBIDDEN}

    try:
        identifiers_queryset = product.identifiers.all().order_by("-created_at")

        # Apply pagination
        paginated_identifiers, pagination_meta = _paginate_queryset(
            identifiers_queryset, page, page_size, request=request
        )

        items = [
            {
                "id": identifier.id,
                "identifier_type": identifier.identifier_type,
                "value": identifier.value,
                "created_at": identifier.created_at.isoformat(),
            }
            for identifier in paginated_identifiers
        ]

        return 200, {"items": items, "pagination": pagination_meta}
    except Exception:
        log.exception("Error listing product identifiers")
        return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


@router.put(
    "/products/{product_id}/identifiers/{identifier_id}",
    response={
        200: ProductIdentifierSchema,
        400: ErrorResponse,
        403: ErrorResponse,
        404: ErrorResponse,
        500: ErrorResponse,
    },
)
def update_product_identifier(
    request: HttpRequest, product_id: str, identifier_id: str, payload: ProductIdentifierUpdateSchema
) -> Any:
    """Update a product identifier."""
    # Block guest members from updating product identifiers
    if _is_guest_member(request):
        return 403, {"detail": "Guest members can only access public pages", "error_code": ErrorCode.FORBIDDEN}

    try:
        product = Product.objects.get(pk=product_id)
    except Product.DoesNotExist:
        return 404, {"detail": "Product not found", "error_code": ErrorCode.NOT_FOUND}

    if not can(request, "product:manage", product):
        return 403, {
            "detail": "You don't have permission to manage this product's identifiers",
            "error_code": ErrorCode.FORBIDDEN,
        }

    # Check billing plan restrictions - product identifiers only for business and enterprise
    if is_billing_enabled() and product.team.billing_plan == "community":
        return 403, {
            "detail": (
                "Product identifiers are only available for business and enterprise plans. "
                "Upgrade your plan to access this feature."
            ),
            "error_code": ErrorCode.BILLING_LIMIT_EXCEEDED,
        }

    # Import here to avoid issues
    from sbomify.apps.sboms.models import ProductIdentifier

    try:
        identifier = ProductIdentifier.objects.get(pk=identifier_id, product=product)
    except ProductIdentifier.DoesNotExist:
        return 404, {"detail": "Product identifier not found"}

    try:
        with transaction.atomic():
            identifier.identifier_type = payload.identifier_type
            identifier.value = payload.value
            identifier.save()

        return 200, {
            "id": identifier.id,
            "identifier_type": identifier.identifier_type,
            "value": identifier.value,
            "created_at": identifier.created_at.isoformat(),
        }

    except IntegrityError:
        return 400, {
            "detail": (
                f"An identifier of type {payload.identifier_type} "
                f"with value '{payload.value}' already exists in this team"
            )
        }
    except DjangoValidationError as e:
        return 400, {"detail": "; ".join(e.messages), "error_code": ErrorCode.DUPLICATE_NAME}
    except Exception:
        log.exception(f"Error updating product identifier {identifier_id}")
        return 500, {"detail": "Failed to update identifier", "error_code": ErrorCode.INTERNAL_ERROR}


@router.delete(
    "/products/{product_id}/identifiers/{identifier_id}",
    response={204: None, 403: ErrorResponse, 404: ErrorResponse, 500: ErrorResponse},
)
def delete_product_identifier(request: HttpRequest, product_id: str, identifier_id: str) -> Any:
    """Delete a product identifier."""
    # Block guest members from deleting product identifiers
    if _is_guest_member(request):
        return 403, {"detail": "Guest members can only access public pages", "error_code": ErrorCode.FORBIDDEN}

    try:
        product = Product.objects.get(pk=product_id)
    except Product.DoesNotExist:
        return 404, {"detail": "Product not found", "error_code": ErrorCode.NOT_FOUND}

    if not can(request, "product:manage", product):
        return 403, {
            "detail": "You don't have permission to manage this product's identifiers",
            "error_code": ErrorCode.FORBIDDEN,
        }

    # Check billing plan restrictions - product identifiers only for business and enterprise
    if is_billing_enabled() and product.team.billing_plan == "community":
        return 403, {
            "detail": (
                "Product identifiers are only available for business and enterprise plans. "
                "Upgrade your plan to access this feature."
            ),
            "error_code": ErrorCode.BILLING_LIMIT_EXCEEDED,
        }

    # Import here to avoid issues
    from sbomify.apps.sboms.models import ProductIdentifier

    try:
        identifier = ProductIdentifier.objects.get(pk=identifier_id, product=product)
    except ProductIdentifier.DoesNotExist:
        return 404, {"detail": "Product identifier not found"}

    try:
        identifier.delete()
        return 204, None
    except Exception:
        log.exception(f"Error deleting product identifier {identifier_id}")
        return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


@router.put(
    "/products/{product_id}/identifiers",
    response={
        200: list[ProductIdentifierSchema],
        400: ErrorResponse,
        403: ErrorResponse,
        404: ErrorResponse,
        500: ErrorResponse,
    },
)
def bulk_update_product_identifiers(
    request: HttpRequest,
    product_id: str,
    payload: ProductIdentifierBulkUpdateSchema,
) -> Any:
    """Bulk update product identifiers - replaces all existing identifiers."""
    # Block guest members from bulk updating product identifiers
    if _is_guest_member(request):
        return 403, {"detail": "Guest members can only access public pages", "error_code": ErrorCode.FORBIDDEN}

    try:
        product = Product.objects.get(pk=product_id)
    except Product.DoesNotExist:
        return 404, {"detail": "Product not found", "error_code": ErrorCode.NOT_FOUND}

    if not can(request, "product:manage", product):
        return 403, {
            "detail": "You don't have permission to manage this product's identifiers",
            "error_code": ErrorCode.FORBIDDEN,
        }

    # Check billing plan restrictions - product identifiers only for business and enterprise
    if is_billing_enabled() and product.team.billing_plan == "community":
        return 403, {
            "detail": (
                "Product identifiers are only available for business and enterprise plans. "
                "Upgrade your plan to access this feature."
            ),
            "error_code": ErrorCode.BILLING_LIMIT_EXCEEDED,
        }

    try:
        with transaction.atomic():
            # Import here to avoid issues
            from sbomify.apps.sboms.models import ProductIdentifier

            # Delete all existing identifiers
            product.identifiers.all().delete()

            # Create new identifiers
            new_identifiers = []
            for identifier_data in payload.identifiers:
                identifier = ProductIdentifier.objects.create(
                    product=product,
                    identifier_type=identifier_data.identifier_type,
                    value=identifier_data.value,
                )
                new_identifiers.append(identifier)

        return 200, [
            {
                "id": identifier.id,
                "identifier_type": identifier.identifier_type,
                "value": identifier.value,
                "created_at": identifier.created_at.isoformat(),
            }
            for identifier in new_identifiers
        ]

    except IntegrityError:
        return 400, {
            "detail": "One or more identifiers already exist in this team",
            "error_code": ErrorCode.DUPLICATE_NAME,
        }
    except Exception:
        log.exception("Error bulk updating product identifiers")
        return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


# =============================================================================
# PRODUCT LINK CRUD ENDPOINTS
# =============================================================================


_LINK_URL_REFUSED = {
    "detail": (
        "A link needs a full address, such as https://example.com. "
        "Web, FTP, SSH, Git, IRC, mail and phone addresses are accepted"
    ),
    "error_code": ErrorCode.BAD_REQUEST,
}


@router.post(
    "/products/{product_id}/links",
    response={201: ProductLinkSchema, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse, 500: ErrorResponse},
)
def create_product_link(request: HttpRequest, product_id: str, payload: ProductLinkCreateSchema) -> Any:
    """Create a new product link."""
    # Block guest members from creating product links
    if _is_guest_member(request):
        return 403, {"detail": "Guest members can only access public pages", "error_code": ErrorCode.FORBIDDEN}

    try:
        product = Product.objects.get(pk=product_id)
    except Product.DoesNotExist:
        return 404, {"detail": "Product not found", "error_code": ErrorCode.NOT_FOUND}

    if not can(request, "product:manage", product):
        return 403, {
            "detail": "You don't have permission to manage this product's links",
            "error_code": ErrorCode.FORBIDDEN,
        }

    if not is_linkable_url(payload.url):
        return 400, _LINK_URL_REFUSED

    try:
        with transaction.atomic():
            # Import here to avoid issues
            from sbomify.apps.sboms.models import ProductLink

            link = ProductLink.objects.create(
                product=product,
                link_type=payload.link_type,
                title=payload.title,
                url=payload.url,
                description=payload.description,
            )

        return 201, {
            "id": link.id,
            "link_type": link.link_type,
            "title": link.title,
            "url": link.url,
            "description": link.description,
            "created_at": link.created_at.isoformat(),
        }

    except IntegrityError:
        log.exception("IntegrityError creating product link")
        return 500, {
            "detail": "Failed to create link due to data integrity issue",
            "error_code": ErrorCode.INTERNAL_ERROR,
        }
    except Exception:
        log.exception("Error creating product link")
        return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


@router.get(
    "/products/{product_id}/links",
    response={200: PaginatedProductLinksResponse, 403: ErrorResponse, 404: ErrorResponse, 500: ErrorResponse},
    auth=None,
)
@decorate_view(optional_token_auth)
def list_product_links(request: HttpRequest, product_id: str, page: int = Query(1), page_size: int = Query(15)) -> Any:  # type: ignore[type-arg]
    """List all links for a product."""
    try:
        product = Product.objects.get(pk=product_id)
    except Product.DoesNotExist:
        return 404, {"detail": "Product not found", "error_code": ErrorCode.NOT_FOUND}

    # If product is public, allow unauthenticated access
    if product.is_public:
        pass
    else:
        # For private products, require authentication and team access
        if not request.user or not request.user.is_authenticated:
            return 403, {"detail": "Authentication required for private items", "error_code": ErrorCode.UNAUTHORIZED}

        if not can(request, "product:read", product):
            return 403, {"detail": "Access denied", "error_code": ErrorCode.FORBIDDEN}

    try:
        links_queryset = product.links.all().order_by("-created_at")

        # Apply pagination
        paginated_links, pagination_meta = _paginate_queryset(links_queryset, page, page_size, request=request)

        items = [
            {
                "id": link.id,
                "link_type": link.link_type,
                "title": link.title,
                "url": link.url,
                "description": link.description,
                "created_at": link.created_at.isoformat(),
            }
            for link in paginated_links
        ]

        return 200, {"items": items, "pagination": pagination_meta}
    except Exception:
        log.exception("Error listing product links")
        return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


@router.put(
    "/products/{product_id}/links/{link_id}",
    response={200: ProductLinkSchema, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse, 500: ErrorResponse},
)
def update_product_link(request: HttpRequest, product_id: str, link_id: str, payload: ProductLinkUpdateSchema) -> Any:
    """Update a product link."""
    # Block guest members from updating product links
    if _is_guest_member(request):
        return 403, {"detail": "Guest members can only access public pages", "error_code": ErrorCode.FORBIDDEN}

    try:
        product = Product.objects.get(pk=product_id)
    except Product.DoesNotExist:
        return 404, {"detail": "Product not found", "error_code": ErrorCode.NOT_FOUND}

    if not can(request, "product:manage", product):
        return 403, {
            "detail": "You don't have permission to manage this product's links",
            "error_code": ErrorCode.FORBIDDEN,
        }

    # Import here to avoid issues
    from sbomify.apps.sboms.models import ProductLink

    try:
        link = ProductLink.objects.get(pk=link_id, product=product)
    except ProductLink.DoesNotExist:
        return 404, {"detail": "Product link not found"}

    # An address stored before this was checked may be sent back with the rest of the link.
    if payload.url != link.url and not is_linkable_url(payload.url):
        return 400, _LINK_URL_REFUSED

    try:
        with transaction.atomic():
            link.link_type = payload.link_type
            link.title = payload.title
            link.url = payload.url
            link.description = payload.description
            link.save()

        return 200, {
            "id": link.id,
            "link_type": link.link_type,
            "title": link.title,
            "url": link.url,
            "description": link.description,
            "created_at": link.created_at.isoformat(),
        }

    except IntegrityError:
        log.exception(f"IntegrityError updating product link {link_id}")
        return 500, {
            "detail": "Failed to update link due to data integrity issue",
            "error_code": ErrorCode.INTERNAL_ERROR,
        }
    except Exception:
        log.exception(f"Error updating product link {link_id}")
        return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


@router.delete(
    "/products/{product_id}/links/{link_id}",
    response={204: None, 403: ErrorResponse, 404: ErrorResponse, 500: ErrorResponse},
)
def delete_product_link(request: HttpRequest, product_id: str, link_id: str) -> Any:
    """Delete a product link."""
    # Block guest members from deleting product links
    if _is_guest_member(request):
        return 403, {"detail": "Guest members can only access public pages", "error_code": ErrorCode.FORBIDDEN}

    try:
        product = Product.objects.get(pk=product_id)
    except Product.DoesNotExist:
        return 404, {"detail": "Product not found", "error_code": ErrorCode.NOT_FOUND}

    if not can(request, "product:manage", product):
        return 403, {
            "detail": "You don't have permission to manage this product's links",
            "error_code": ErrorCode.FORBIDDEN,
        }

    # Import here to avoid issues
    from sbomify.apps.sboms.models import ProductLink

    try:
        link = ProductLink.objects.get(pk=link_id, product=product)
    except ProductLink.DoesNotExist:
        return 404, {"detail": "Product link not found"}

    try:
        link.delete()
        return 204, None
    except Exception:
        log.exception(f"Error deleting product link {link_id}")
        return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


@router.put(
    "/products/{product_id}/links",
    response={
        200: list[ProductLinkSchema],
        400: ErrorResponse,
        403: ErrorResponse,
        404: ErrorResponse,
        500: ErrorResponse,
    },
)
def bulk_update_product_links(request: HttpRequest, product_id: str, payload: ProductLinkBulkUpdateSchema) -> Any:
    """Bulk update product links - replaces all existing links."""
    # Block guest members from bulk updating product links
    if _is_guest_member(request):
        return 403, {"detail": "Guest members can only access public pages", "error_code": ErrorCode.FORBIDDEN}

    try:
        product = Product.objects.get(pk=product_id)
    except Product.DoesNotExist:
        return 404, {"detail": "Product not found", "error_code": ErrorCode.NOT_FOUND}

    if not can(request, "product:manage", product):
        return 403, {
            "detail": "You don't have permission to manage this product's links",
            "error_code": ErrorCode.FORBIDDEN,
        }

    refused = {link.url for link in payload.links if not is_linkable_url(link.url)}
    if refused and refused - set(product.links.values_list("url", flat=True)):
        return 400, _LINK_URL_REFUSED

    try:
        with transaction.atomic():
            # Import here to avoid issues
            from sbomify.apps.sboms.models import ProductLink

            # Delete all existing links
            product.links.all().delete()

            # Create new links
            new_links = []
            for link_data in payload.links:
                link = ProductLink.objects.create(
                    product=product,
                    link_type=link_data.link_type,
                    title=link_data.title,
                    url=link_data.url,
                    description=link_data.description,
                )
                new_links.append(link)

        return 200, [
            {
                "id": link.id,
                "link_type": link.link_type,
                "title": link.title,
                "url": link.url,
                "description": link.description,
                "created_at": link.created_at.isoformat(),
            }
            for link in new_links
        ]

    except IntegrityError:
        return 400, {
            "detail": "One or more links already exist for this product",
            "error_code": ErrorCode.DUPLICATE_NAME,
        }
    except Exception:
        log.exception("Error bulk updating product links")
        return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


# =============================================================================

# =============================================================================
# COMPONENT CRUD ENDPOINTS
# =============================================================================


@router.post(
    "/components",
    response={201: ComponentResponseSchema, 400: ErrorResponse, 403: ErrorResponse, 500: ErrorResponse},
    tags=["Components"],
)
def create_component(request: HttpRequest, payload: ComponentCreateSchema) -> Any:
    """Create a new component."""
    # Block guest members from creating components
    if _is_guest_member(request):
        return 403, {"detail": "Guest members can only access public pages", "error_code": ErrorCode.FORBIDDEN}

    team_id = _get_user_team_id(request)
    if not team_id:
        return 403, {"detail": "No current team selected", "error_code": ErrorCode.NO_CURRENT_TEAM}

    # Plan state, suspension and the Stripe-backed downgrade path, all outside
    # the transaction: none of it should hold one open across a network call.
    can_create, error_msg, error_code = _check_billing_limits(team_id, "component")
    if not can_create:
        return 403, {"detail": error_msg, "error_code": error_code}

    try:
        with transaction.atomic():
            # The count that decides, under a row lock and in the same
            # transaction as the insert. The check above can go stale between
            # the two, which is the race this closes.
            can_create, error_msg, error_code = _enforce_limit_under_lock(team_id, "component")
            if not can_create:
                return 403, {"detail": error_msg, "error_code": error_code}

            # Check if user has permission to create components in this team
            team = Workspace.objects.get(id=team_id)
            if not can(request, "component:create", team):
                return 403, {
                    "detail": "You don't have permission to create components in this workspace",
                    "error_code": ErrorCode.FORBIDDEN,
                }

            if payload.component_type == Component.ComponentType.TEA_SUBSCRIPTION:  # type: ignore[comparison-overlap]
                return 400, {"detail": TEA_SUBSCRIPTION_CREATE_REFUSED, "error_code": ErrorCode.INVALID_DATA}

            if payload.is_global and payload.component_type != Component.ComponentType.DOCUMENT:  # type: ignore[comparison-overlap]
                return 400, {
                    "detail": "Only document components can be marked as workspace-wide",
                    "error_code": ErrorCode.INVALID_DATA,
                }

            if refused := _component_metadata_refused(payload.metadata):
                return refused

            allow_private = _private_items_allowed(team)

            # Set visibility based on is_public (for backward compatibility)
            # Community plan users can only create public components
            initial_visibility = Component.Visibility.PUBLIC if (not allow_private) else Component.Visibility.PRIVATE
            component = Component(
                name=payload.name,
                team_id=team_id,
                component_type=payload.component_type,
                is_global=payload.is_global,
                metadata=payload.metadata,
                visibility=initial_visibility,
            )

            # Validate before saving (auto-clearing in save() handles invalid states gracefully)
            try:
                component.full_clean()
            except DjangoValidationError as ve:
                return validation_error_response(ve, "component")

            # Assign default contact profile after validation passes
            default_profile = ContactProfile.objects.filter(team_id=int(team_id), is_default=True).first()
            if default_profile:
                component.contact_profile = default_profile

            component.save()

        # Broadcast to workspace for real-time UI updates (after transaction commits)
        assert team.key is not None
        schedule_broadcast(team.key, "component_created", {"component_id": str(component.id), "name": component.name})

        # ``component.visibility`` is a ``ComponentVisibility`` enum; PostHog's
        # JSON serializer doesn't handle Django enums, so ship the ``.value``
        # string. ``getattr`` fallback keeps this defensive against the field
        # ever becoming a plain string. Deferred via ``on_commit`` so the
        # event only ships if the create transaction commits.
        captured_team_key = team.key
        captured_component_id = str(component.id)
        captured_component_type = component.component_type or ""
        captured_visibility = getattr(component.visibility, "value", component.visibility)
        transaction.on_commit(
            lambda: capture_for_request(
                request,
                "component:created",
                {
                    "component_id": captured_component_id,
                    "component_type": captured_component_type,
                    "visibility": captured_visibility,
                },
                workspace_key=captured_team_key,
            )
        )

        return 201, _build_item_response(request, component, "component")

    except IntegrityError:
        return 400, {
            "detail": "A component with this name already exists in this team",
            "error_code": ErrorCode.DUPLICATE_NAME,
        }
    except Workspace.DoesNotExist:
        return 403, {"detail": "Workspace not found", "error_code": ErrorCode.TEAM_NOT_FOUND}
    except Exception:
        log.exception("Error creating component")
        return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


@router.get(
    "/components",
    response={200: PaginatedComponentsResponse, 400: ErrorResponse, 403: ErrorResponse, 500: ErrorResponse},
    tags=["Components"],
)
def list_components(
    request: HttpRequest,
    page: int = Query(1),  # type: ignore[type-arg]
    page_size: int = Query(15),  # type: ignore[type-arg]
    is_global: str | None = Query(None),  # type: ignore[type-arg]
) -> Any:
    """List components for the authenticated user's workspace."""
    try:
        if _is_guest_member(request):
            return 403, {
                "detail": "Guest members can only access public pages",
                "error_code": ErrorCode.FORBIDDEN,
            }

        team_id = _get_user_team_id(request)
        if not team_id:
            return 403, {"detail": "No current team selected", "error_code": ErrorCode.NO_CURRENT_TEAM}

        # Route this internal read through can() so a narrow-scoped API token
        # (e.g. a publish-only CI token) honours its scope: listing components
        # exposes private workspace data, which a non-read token scope must not
        # reach. No behaviour change for sessions or full/unscoped tokens —
        # component:read_internal is the READ_INTERNAL tier, which every internal
        # member already satisfies; it only adds the token action-scope gate.
        # Guests hold no read tier and are denied here, by design.
        team = Workspace.objects.filter(id=team_id).first()
        if team is not None and not can(request, "component:read_internal", team):
            return 403, {"detail": "Forbidden", "error_code": ErrorCode.FORBIDDEN}

        components_queryset = optimize_component_queryset(Component.objects.filter(team_id=int(team_id)))
        has_crud_permissions = _get_team_crud_permission(request, team_id)

        if isinstance(is_global, str):
            normalized = is_global.lower()
            if normalized not in ("true", "false"):
                return 400, {
                    "detail": f"is_global must be 'true' or 'false', got '{is_global}'",
                    "error_code": ErrorCode.BAD_REQUEST,
                }
            components_queryset = components_queryset.filter(is_global=normalized == "true")

        # Apply pagination
        paginated_components, pagination_meta = _paginate_queryset(
            components_queryset, page, page_size, request=request
        )

        # Build response items
        allowed = _workspace_can(request)
        items = [
            _build_item_response(request, component, "component", has_crud_permissions, allowed)
            for component in paginated_components
        ]

        return 200, PaginatedComponentsResponse(items=items, pagination=pagination_meta)
    except Exception:
        log.exception("Error listing components")
        return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


def readable_component(request: HttpRequest, component_id: str) -> tuple[int, Any]:
    """The component itself for a caller who may read it, or the status and error ``get_component`` answers."""
    try:
        component = optimize_component_queryset(Component.objects.filter(pk=component_id)).get()
    except Component.DoesNotExist:
        return 404, {"detail": "Component not found", "error_code": ErrorCode.NOT_FOUND}

    # Check if component allows public access (PUBLIC or GATED visibility)
    # Gated components are publicly viewable but downloads require access
    if component.public_access_allowed:
        return 200, component

    # For private components, require authentication and team access
    if not request.user or not request.user.is_authenticated:
        return 403, {"detail": "Authentication required for private items", "error_code": ErrorCode.UNAUTHORIZED}

    if not can(request, "component:read_internal", component):
        return 403, {"detail": "Access denied", "error_code": ErrorCode.FORBIDDEN}

    return 200, component


@router.get(
    "/components/{component_id}",
    response={200: ComponentResponseSchema, 403: ErrorResponse, 404: ErrorResponse},
    auth=None,
    tags=["Components"],
)
@decorate_view(optional_token_auth)
def get_component(request: HttpRequest, component_id: str) -> Any:
    """Get a specific component by ID."""
    status, result = readable_component(request, component_id)
    return status, _build_item_response(request, result, "component") if status == 200 else result


@router.put(
    "/components/{component_id}",
    response={
        200: ComponentResponseSchema,
        400: ErrorResponse,
        403: ErrorResponse,
        404: ErrorResponse,
        500: ErrorResponse,
    },
    tags=["Components"],
)
def update_component(request: HttpRequest, component_id: str, payload: ComponentUpdateSchema) -> Any:
    """Update a component."""
    # Block guest members from updating components
    if _is_guest_member(request):
        return 403, {"detail": "Guest members can only access public pages", "error_code": ErrorCode.FORBIDDEN}

    try:
        component = Component.objects.get(pk=component_id)
    except Component.DoesNotExist:
        return 404, {"detail": "Component not found", "error_code": ErrorCode.NOT_FOUND}

    if not can(request, "component:manage", component):
        return 403, {"detail": "You don't have permission to update this component", "error_code": ErrorCode.FORBIDDEN}

    try:
        with transaction.atomic():
            if _type_change_refused(component.component_type, payload.component_type):
                return 400, {"detail": TEA_SUBSCRIPTION_TYPE_FIXED, "error_code": ErrorCode.INVALID_DATA}

            # Evaluate final state after this update to enforce document-only constraint for globals
            if payload.is_global and payload.component_type != Component.ComponentType.DOCUMENT:  # type: ignore[comparison-overlap]
                return 400, {
                    "detail": "Only document components can be marked as workspace-wide",
                    "error_code": ErrorCode.INVALID_DATA,
                }

            # Handle visibility and gating_mode
            new_visibility = payload.visibility
            if new_visibility is None:
                # Legacy: convert is_public to visibility
                if payload.is_public is not None:
                    new_visibility = Component.Visibility.PUBLIC if payload.is_public else Component.Visibility.PRIVATE  # type: ignore[assignment]
                else:
                    # If neither visibility nor is_public is provided, keep current visibility
                    new_visibility = component.visibility  # type: ignore[assignment]

            # Changing what the world can see is ADMINISTER, not MANAGE — the
            # same carve-out shape as DELETE. Checked only when the value
            # actually changes, so a member editing metadata is unaffected.
            if new_visibility != component.visibility and not can(request, "component:set_visibility", component):
                return 403, {
                    "detail": "Only owners and admins can change a component's visibility",
                    "error_code": ErrorCode.FORBIDDEN,
                }

            # Check billing plan restrictions
            if new_visibility in (Component.Visibility.PRIVATE, Component.Visibility.GATED):  # type: ignore[comparison-overlap]
                current_visibility = component.visibility
                if current_visibility == Component.Visibility.PUBLIC and not _private_items_allowed(component.team):
                    return 403, {"detail": PRIVATE_ITEMS_UPGRADE_MESSAGE}

            # Check billing plan restrictions for gated visibility specifically
            if new_visibility == Component.Visibility.GATED and not _gated_visibility_allowed(component.team):  # type: ignore[comparison-overlap]
                return 403, {
                    "detail": (
                        "Gated visibility is only available on Business or Enterprise plans. "
                        "Please upgrade to use this feature."
                    ),
                    "error_code": ErrorCode.BILLING_LIMIT_EXCEEDED,
                }

            # Handle nda_document_id
            if payload.nda_document_id:
                from sbomify.apps.documents.models import Document

                try:
                    nda_document = Document.objects.get(id=payload.nda_document_id, component__team=component.team)
                    component.nda_document = nda_document
                except Document.DoesNotExist:
                    return 400, {"detail": "NDA document not found", "error_code": ErrorCode.NOT_FOUND}
            elif payload.nda_document_id is None and payload.gating_mode != Component.GatingMode.APPROVAL_PLUS_NDA:  # type: ignore[comparison-overlap]
                # Clear NDA if switching away from approval_plus_nda
                component.nda_document = None

            if refused := _component_metadata_refused(payload.metadata, component.metadata):
                return refused

            component.name = payload.name
            component.component_type = payload.component_type
            component.visibility = new_visibility  # type: ignore[assignment]
            component.gating_mode = payload.gating_mode
            component.is_global = payload.is_global
            component.metadata = payload.metadata
            if "custom_metadata" in payload.model_fields_set:
                component.custom_metadata = payload.custom_metadata or {}

            # Validate before saving: save() clears what cannot stand together, and takes a
            # workspace-wide component out of its products, so a refusal has changed nothing.
            try:
                component.full_clean()
            except DjangoValidationError as ve:
                return validation_error_response(ve, "component")

            component.save()
            _broadcast_component_updated(component)

        return 200, _build_item_response(request, component, "component")

    except IntegrityError:
        return 400, {
            "detail": "A component with this name already exists in this team",
            "error_code": ErrorCode.DUPLICATE_NAME,
        }
    except Exception:
        log.exception(f"Error updating component {component_id}")
        return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


@router.patch(
    "/components/{component_id}",
    response={
        200: ComponentResponseSchema,
        400: ErrorResponse,
        403: ErrorResponse,
        404: ErrorResponse,
        500: ErrorResponse,
    },
    tags=["Components"],
)
def patch_component(request: HttpRequest, component_id: str, payload: ComponentPatchSchema) -> Any:
    """Partially update a component."""
    # Block guest members from patching components
    if _is_guest_member(request):
        return 403, {"detail": "Guest members can only access public pages", "error_code": ErrorCode.FORBIDDEN}

    try:
        component = Component.objects.get(pk=component_id)
    except Component.DoesNotExist:
        return 404, {"detail": "Component not found", "error_code": ErrorCode.NOT_FOUND}

    if not can(request, "component:manage", component):
        return 403, {"detail": "You don't have permission to update this component", "error_code": ErrorCode.FORBIDDEN}

    try:
        with transaction.atomic():
            # Validate public/private constraints before making changes
            update_data = payload.model_dump(exclude_unset=True)
            new_component_type = update_data.get("component_type", component.component_type)
            new_is_global = update_data.get("is_global", component.is_global)

            if _type_change_refused(component.component_type, new_component_type):
                return 400, {"detail": TEA_SUBSCRIPTION_TYPE_FIXED, "error_code": ErrorCode.INVALID_DATA}

            if new_is_global and new_component_type != Component.ComponentType.DOCUMENT:
                return 400, {
                    "detail": "Only document components can be marked as workspace-wide",
                    "error_code": ErrorCode.INVALID_DATA,
                }
            if refused := _component_metadata_refused(update_data.get("metadata"), component.metadata):
                return refused

            # Handle visibility field (new) or is_public (legacy)
            new_visibility = update_data.get("visibility")
            new_is_public = update_data.get("is_public")

            # If visibility is provided, use it; otherwise check is_public for backward compatibility
            if new_visibility is not None:
                # Convert string to enum if needed
                if isinstance(new_visibility, str):
                    new_visibility = Component.Visibility(new_visibility)
            elif new_is_public is not None:
                # Legacy: convert is_public to visibility
                if new_is_public:
                    new_visibility = Component.Visibility.PUBLIC
                else:
                    new_visibility = Component.Visibility.PRIVATE

            # Changing what the world can see is ADMINISTER, not MANAGE — the
            # same carve-out shape as DELETE. Checked only when the value
            # actually changes, so a member patching metadata is unaffected.
            # This is also the path TogglePublicStatusView delegates to.
            if (
                new_visibility is not None
                and new_visibility != component.visibility
                and not can(request, "component:set_visibility", component)
            ):
                return 403, {
                    "detail": "Only owners and admins can change a component's visibility",
                    "error_code": ErrorCode.FORBIDDEN,
                }

            # Check billing plan restrictions when trying to make items private or gated
            if new_visibility is not None and new_visibility in (
                Component.Visibility.PRIVATE,
                Component.Visibility.GATED,
            ):
                current_visibility = component.visibility
                if current_visibility == Component.Visibility.PUBLIC and not _private_items_allowed(component.team):
                    return 403, {"detail": PRIVATE_ITEMS_UPGRADE_MESSAGE}

            # Check billing plan restrictions for gated visibility specifically
            if new_visibility == Component.Visibility.GATED and not _gated_visibility_allowed(component.team):
                return 403, {
                    "detail": (
                        "Gated visibility is only available on Business or Enterprise plans. "
                        "Please upgrade to use this feature."
                    ),
                    "error_code": ErrorCode.BILLING_LIMIT_EXCEEDED,
                }

            # Handle nda_document_id
            if "nda_document_id" in update_data:
                from sbomify.apps.documents.models import Document

                nda_document_id = update_data.pop("nda_document_id")
                if nda_document_id:
                    # NDA document must belong to a component in the same team.
                    # filter().first() returns None rather than raising, so the
                    # missing-document case is the branch below, not an except.
                    nda_document = Document.objects.filter(id=nda_document_id).select_related("component").first()
                    if not nda_document or nda_document.component.team_id != component.team_id:
                        return 400, {
                            "detail": "NDA document not found or belongs to different team",
                            "error_code": ErrorCode.NOT_FOUND,
                        }
                    component.nda_document = nda_document
                else:
                    component.nda_document = None

            # Set visibility if provided (before other fields to avoid conflicts)
            if new_visibility is not None:
                component.visibility = new_visibility
                # Auto-clear gating_mode and nda_document if visibility is no longer gated
                if new_visibility != Component.Visibility.GATED:
                    component.gating_mode = None
                    component.nda_document = None

            if "custom_metadata" in update_data:
                # An explicit null clears the set; the column itself is never NULL.
                update_data["custom_metadata"] = update_data["custom_metadata"] or {}

            # Only update fields that were provided (exclude already-handled fields)
            for field, value in update_data.items():
                if field not in ("nda_document_id", "is_public", "visibility"):  # Already handled above
                    setattr(component, field, value)

            # Validate before saving: save() clears what cannot stand together, and takes a
            # workspace-wide component out of its products, so a refusal has changed nothing.
            try:
                component.full_clean()
            except DjangoValidationError as ve:
                return validation_error_response(ve, "component")

            component.save()
            _broadcast_component_updated(component)

        return 200, _build_item_response(request, component, "component")

    except IntegrityError:
        return 400, {
            "detail": "A component with this name already exists in this team",
            "error_code": ErrorCode.DUPLICATE_NAME,
        }
    except Exception:
        log.exception(f"Error patching component {component_id}")
        return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


@router.delete(
    "/components/{component_id}",
    response={204: None, 403: ErrorResponse, 404: ErrorResponse, 500: ErrorResponse},
    tags=["Components"],
)
def delete_component(request: HttpRequest, component_id: str) -> Any:
    """Delete a component."""
    # Block guest members from deleting components
    if _is_guest_member(request):
        return 403, {"detail": "Guest members can only access public pages", "error_code": ErrorCode.FORBIDDEN}

    try:
        component = Component.objects.select_related("team").get(pk=component_id)
    except Component.DoesNotExist:
        return 404, {"detail": "Component not found", "error_code": ErrorCode.NOT_FOUND}

    if not can(request, "component:delete", component):
        return 403, {
            "detail": "Only workspace owners and admins can delete components",
            "error_code": ErrorCode.FORBIDDEN,
        }

    # Capture data for broadcast before deletion
    workspace_key = component.team.key
    component_name = component.name

    try:
        # CASCADE removes the SBOM rows; their stored files go only when no other row uses them.
        with deleting_sbom_files(component.sbom_set.values_list("sbom_filename", flat=True)):
            component.delete()

        # Broadcast to workspace for real-time UI updates (after transaction commits)
        if workspace_key:
            schedule_broadcast(
                workspace_key,
                "component_deleted",
                {"component_id": component_id, "name": component_name},
            )

        return 204, None
    except Exception:
        log.exception(f"Error deleting component {component_id}")
        return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


# =============================================================================
# COMPONENT METADATA ENDPOINTS
# =============================================================================


@router.get(
    "/components/{component_id}/metadata",
    response={
        200: ComponentMetaData,
        400: ErrorResponse,
        403: ErrorResponse,
        404: ErrorResponse,
    },
    auth=None,
    tags=["Components"],
)
@decorate_view(optional_auth)
def get_component_metadata(request: Any, component_id: str) -> Any:
    """Get metadata for a component."""
    try:
        component = (
            Component.objects.select_related("contact_profile")
            .prefetch_related(
                "supplier_contacts",
                "authors",
                "licenses",
                "contact_profile__entities__contacts",
            )
            .get(pk=component_id)
        )
    except Component.DoesNotExist:
        return 404, {"detail": "Component not found", "error_code": ErrorCode.NOT_FOUND}

    # Guest members can read component details if they have access
    # Use check_component_access for proper gated access checking
    from sbomify.apps.core.services.access_control import check_component_access

    access_result = check_component_access(request, component)
    if not access_result.has_access:
        return 403, {"detail": "Access denied", "error_code": ErrorCode.FORBIDDEN}

    # Build supplier and manufacturer information from contact profile or component fields
    supplier: dict[str, Any] = {"contacts": []}
    manufacturer: dict[str, Any] = {"contacts": []}
    contact_profile_data = None

    if component.contact_profile:
        profile = component.contact_profile
        # Ensure profile is prefetched with entities and contacts
        if not hasattr(profile, "_prefetched_objects_cache"):
            profile = ContactProfile.objects.prefetch_related("entities", "entities__contacts").get(pk=profile.pk)
        contact_profile_data = serialize_contact_profile(profile)

        # Find supplier and manufacturer entities from contact profile
        supplier_entity = None
        manufacturer_entity = None
        for entity in profile.entities.all():
            if entity.is_supplier and supplier_entity is None:
                supplier_entity = entity
            if entity.is_manufacturer and manufacturer_entity is None:
                manufacturer_entity = entity

        # Build supplier and manufacturer using shared utility
        supplier = build_entity_info_dict(supplier_entity)
        manufacturer = build_entity_info_dict(manufacturer_entity)

        # Component-private profiles are treated as "custom contact" for UI purposes
        uses_custom_contact = profile.is_component_private
    else:
        if component.supplier_name:
            supplier["name"] = component.supplier_name
        if component.supplier_url:
            supplier["url"] = component.supplier_url
        if component.supplier_address:
            supplier["address"] = component.supplier_address

        for contact in component.supplier_contacts.all():
            contact_dict = {"name": contact.name}
            if contact.email is not None:
                contact_dict["email"] = contact.email
            if contact.phone is not None:
                contact_dict["phone"] = contact.phone
            if contact.bom_ref is not None:
                contact_dict["bom_ref"] = contact.bom_ref
            supplier["contacts"].append(contact_dict)

        uses_custom_contact = True

    # Remove empty supplier/manufacturer fields while keeping contacts list intact
    supplier_schema = SupplierSchema.model_validate(supplier)
    manufacturer_schema = SupplierSchema.model_validate(manufacturer)

    # Build authors information from native fields
    authors = []
    for author in component.authors.all():
        author_dict = {"name": author.name}
        if author.email is not None:
            author_dict["email"] = author.email
        if author.phone is not None:
            author_dict["phone"] = author.phone
        if author.bom_ref is not None:
            author_dict["bom_ref"] = author.bom_ref
        authors.append(author_dict)

    # Get licenses from native fields
    licenses = []
    for license_obj in component.licenses.all():
        licenses.append(license_obj.to_dict())

    # Construct the response
    response_data = {
        "id": component.id,
        "name": component.name,
        "supplier": supplier_schema,
        "manufacturer": manufacturer_schema,
        "authors": authors,
        "licenses": licenses,
        "lifecycle_phase": component.lifecycle_phase,
        "contact_profile_id": component.contact_profile_id,
        "contact_profile": contact_profile_data,
        "uses_custom_contact": uses_custom_contact,
        # Lifecycle event fields (aligned with Common Lifecycle Enumeration)
        "release_date": component.release_date,
        "end_of_support": component.end_of_support,
        "end_of_life": component.end_of_life,
        "vcs_url": component.vcs_url or None,
        "custom_metadata": _visible_custom_metadata(request, component, "component:read_internal"),
    }

    comp_meta = ComponentMetaData.model_validate(response_data)
    return comp_meta


@router.patch(
    "/components/{component_id}/metadata",
    response={
        204: None,
        400: ErrorResponse,
        403: ErrorResponse,
        404: ErrorResponse,
        422: ErrorResponse,
        500: ErrorResponse,
    },
    tags=["Components"],
)
def patch_component_metadata(request: Any, component_id: str, metadata: ComponentMetaDataPatch) -> Any:
    """Partially update metadata for a component."""
    # Block guest members from updating component metadata
    if _is_guest_member(request):
        return 403, {"detail": "Guest members can only access public pages", "error_code": ErrorCode.FORBIDDEN}

    log.debug("Incoming metadata payload for component %s: %s", component_id, request.body)
    try:
        component = Component.objects.get(pk=component_id)
    except Component.DoesNotExist:
        return 404, {"detail": "Component not found", "error_code": ErrorCode.NOT_FOUND}

    if not can(request, "component:manage", component):
        return 403, {"detail": "Forbidden", "error_code": ErrorCode.FORBIDDEN}

    try:
        # Convert incoming metadata to dict, excluding unset fields
        meta_dict = metadata.model_dump(exclude_unset=True)

        if "contact_profile_id" in meta_dict:
            profile_id = meta_dict["contact_profile_id"]
            old_profile = component.contact_profile

            if profile_id:
                try:
                    # Only allow non-component-private profiles to be selected via API
                    profile = ContactProfile.objects.get(pk=profile_id, team=component.team, is_component_private=False)
                except ContactProfile.DoesNotExist:
                    return 404, {"detail": "Contact profile not found"}

                # If switching from a component-private profile to a workspace profile,
                # delete the old component-private profile
                if old_profile and old_profile.is_component_private:
                    old_profile.delete()

                component.contact_profile = profile
            else:
                # Switching to custom contact info (contact_profile_id = null)
                # Don't delete component-private profile - it's managed by FormSet view
                # Only clear the reference if it was a workspace (non-private) profile
                if old_profile and not old_profile.is_component_private:
                    component.contact_profile = None

        # Legacy supplier/authors handling for backward API compatibility
        # Note: New FormSet-based custom contact management doesn't use these fields
        if "supplier" in meta_dict:
            supplier_data = meta_dict["supplier"]
            component.supplier_name = supplier_data.get("name")
            component.supplier_address = supplier_data.get("address")
            component.supplier_url = supplier_data.get("url") or []

            # Update supplier contacts (legacy)
            if "contacts" in supplier_data:
                # Clear existing contacts
                component.supplier_contacts.all().delete()

                # Create new contacts
                for order, contact_data in enumerate(supplier_data["contacts"]):
                    if contact_data.get("name"):  # Only create if name is provided
                        component.supplier_contacts.create(
                            name=contact_data["name"],
                            email=contact_data.get("email"),
                            phone=contact_data.get("phone"),
                            bom_ref=contact_data.get("bom_ref"),
                            order=order,
                        )

        # Update authors information (legacy)
        if "authors" in meta_dict:
            # Clear existing authors
            component.authors.all().delete()

            # Create new authors
            for order, author_data in enumerate(meta_dict["authors"]):
                if author_data.get("name"):  # Only create if name is provided
                    component.authors.create(
                        name=author_data["name"],
                        email=author_data.get("email"),
                        phone=author_data.get("phone"),
                        bom_ref=author_data.get("bom_ref"),
                        order=order,
                    )

        # Update lifecycle phase
        if "lifecycle_phase" in meta_dict:
            component.lifecycle_phase = meta_dict["lifecycle_phase"]

        # Update lifecycle event fields (aligned with Common Lifecycle Enumeration)
        if "release_date" in meta_dict:
            component.release_date = meta_dict["release_date"]
        if "end_of_support" in meta_dict:
            component.end_of_support = meta_dict["end_of_support"]
        if "end_of_life" in meta_dict:
            component.end_of_life = meta_dict["end_of_life"]

        if "vcs_url" in meta_dict:
            component.vcs_url = meta_dict["vcs_url"] or ""

        if "custom_metadata" in meta_dict:
            # Replaces the whole set; an explicit null clears it.
            component.custom_metadata = meta_dict["custom_metadata"] or {}

        # Handle licenses using native fields
        if "licenses" in meta_dict:
            # Clear existing licenses
            component.licenses.all().delete()

            # Create new licenses
            licenses = meta_dict.get("licenses", [])
            if licenses is None:
                licenses = []

            for order, license_data in enumerate(licenses):
                if isinstance(license_data, str):
                    # Check if it's a license expression (contains operators)
                    from sbomify.apps.core.licensing_utils import is_license_expression

                    if is_license_expression(license_data):
                        component.licenses.create(
                            license_type="expression",
                            license_id=license_data,
                            order=order,
                        )
                    else:
                        component.licenses.create(
                            license_type="spdx",
                            license_id=license_data,
                            order=order,
                        )
                elif isinstance(license_data, dict):
                    # Handle custom licenses
                    if "name" in license_data:
                        component.licenses.create(
                            license_type="custom",
                            license_name=license_data["name"],
                            license_url=license_data.get("url"),
                            license_text=license_data.get("text"),
                            bom_ref=license_data.get("bom_ref"),
                            order=order,
                        )
                    elif "id" in license_data:
                        # Handle SPDX license objects
                        component.licenses.create(
                            license_type="spdx",
                            license_id=license_data["id"],
                            bom_ref=license_data.get("bom_ref"),
                            order=order,
                        )

        log.debug(f"Final component to be saved: {component.__dict__}")
        component.save()
        _broadcast_component_updated(component)
        return 204, None
    except ValidationError as ve:
        log.error(f"Pydantic validation error for component {component_id}: {validation_summary(ve)}")
        log.error(f"Failed validation data: {metadata.model_dump()}")
        return 422, {"detail": validation_summary(ve)}
    except Exception:
        log.exception(f"Error updating component metadata for {component_id}")
        return 500, {"detail": "Failed to update component metadata", "error_code": ErrorCode.INTERNAL_ERROR}


@router.get(
    "/components/{component_id}/releases",
    response={200: PaginatedReleasesResponse, 403: ErrorResponse, 404: ErrorResponse, 500: ErrorResponse},
    auth=None,
    tags=["Releases"],
)
@decorate_view(optional_token_auth)
def list_component_releases(
    request: HttpRequest,
    component_id: str,
    page: int = Query(1),  # type: ignore[type-arg]
    page_size: int = Query(15),  # type: ignore[type-arg]
) -> Any:
    """List all releases that contain this component."""
    try:
        component = Component.objects.get(pk=component_id)
    except Component.DoesNotExist:
        return 404, {"detail": "Component not found", "error_code": ErrorCode.NOT_FOUND}

    is_internal_member = _is_internal_member(request)

    # If component allows public access (PUBLIC or GATED), allow unauthenticated access
    # Gated components are publicly viewable but downloads require access
    if not component.public_access_allowed:
        if not is_internal_member:
            return 403, {
                "detail": "Authentication required for private components",
                "error_code": ErrorCode.UNAUTHORIZED,
            }
        if not can(request, "component:read_internal", component):
            return 403, {"detail": "Access denied", "error_code": ErrorCode.FORBIDDEN}

    # Whether the caller is internal to THIS component's workspace. Distinct from
    # ``is_internal_member`` above, which only says they are a non-guest of
    # whatever workspace their session points at — for a gated component that let
    # an owner of workspace B read the private product names of workspace X.
    has_workspace_access = can(request, "release:read", component).allowed

    try:
        # Find all releases that have artifacts from this component
        # This includes both SBOM and document artifacts
        from sbomify.apps.documents.models import Document
        from sbomify.apps.sboms.models import SBOM

        # Get SBOMs for this component
        sbom_ids = SBOM.objects.filter(component_id=component_id).values_list("id", flat=True)

        # Get Documents for this component
        document_ids = Document.objects.filter(component_id=component_id).values_list("id", flat=True)

        # Find releases that have artifacts from either SBOMs or Documents of this component
        release_ids: set[str] = set()

        # Add releases that contain SBOMs from this component
        sbom_releases = ReleaseArtifact.objects.filter(sbom_id__in=sbom_ids).values_list("release_id", flat=True)
        release_ids.update(sbom_releases)

        # Add releases that contain Documents from this component
        document_releases = ReleaseArtifact.objects.filter(document_id__in=document_ids).values_list(
            "release_id", flat=True
        )
        release_ids.update(document_releases)

        # Get the actual release objects
        releases_queryset = (
            Release.objects.filter(id__in=release_ids).select_related("product").order_by("-released_at", "-created_at")
        )

        # Withhold releases of non-public products from callers outside this
        # component's workspace. Filter BEFORE paginating: doing it per-row after
        # the page was cut made the counts describe rows the caller never sees,
        # so a page could come back empty with has_next=true — and
        # _paginate_queryset's contract is that clients stop on an empty page,
        # which would hide the genuinely public releases further down.
        if not has_workspace_access:
            releases_queryset = releases_queryset.filter(product__is_public=True)

        # Apply pagination
        paginated_releases, pagination_meta = _paginate_queryset(releases_queryset, page, page_size, request=request)

        response_data = []
        reads_internal = _release_internal_readers(request)
        artifact_counts = _listed_artifact_counts(paginated_releases, reads_internal)
        for release in paginated_releases:
            response_data.append(
                {
                    "id": str(release.id),
                    "name": release.name,
                    "description": release.description or "",
                    "product_id": str(release.product.id),
                    "product_name": release.product.name,
                    "is_latest": release.is_latest,
                    "is_prerelease": release.is_prerelease,
                    "is_public": release.product.is_public,  # Inherit from product
                    "created_at": release.created_at,
                    "released_at": release.released_at,
                    "artifacts_count": artifact_counts.get(release.id, 0),
                    "product": {
                        "id": str(release.product.id),
                        "name": release.product.name,
                    },
                    **_release_lifecycle_fields(release, internal=reads_internal(release.product)),
                }
            )

        return 200, {"items": response_data, "pagination": pagination_meta}

    except Exception:
        log.exception(f"Error listing releases for component {component_id}")
        return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


# =============================================================================
# DASHBOARD ENDPOINTS
# =============================================================================


@router.get(
    "/dashboard/summary",
    response={200: DashboardStatsResponse, 403: ErrorResponse, 404: ErrorResponse},
    auth=None,
    tags=["Components"],
)
@decorate_view(optional_token_auth)
def get_dashboard_summary(
    request: HttpRequest,
    component_id: str | None = Query(None),  # type: ignore[type-arg]
    product_id: str | None = Query(None),  # type: ignore[type-arg]
) -> Any:
    """Retrieve a summary of SBOM statistics and latest uploads for the user's teams."""
    is_internal_member = _is_internal_member(request)

    # For specific public items, allow unauthenticated access
    if product_id:
        try:
            product = Product.objects.get(pk=product_id)
            if product.is_public:
                # Allow unauthenticated access for public product stats
                pass
            else:
                # Private product requires authentication
                if not is_internal_member:
                    return 403, {
                        "detail": "Authentication required for private items",
                        "error_code": ErrorCode.UNAUTHORIZED,
                    }
        except Product.DoesNotExist:
            return 404, {"detail": "Product not found", "error_code": ErrorCode.NOT_FOUND}
    elif component_id:
        try:
            component = Component.objects.get(pk=component_id)
            if component.public_access_allowed:
                # Allow unauthenticated access for public or gated component stats
                # Gated components are publicly viewable but downloads require access
                pass
            else:
                # Private component requires authentication
                if not is_internal_member:
                    return 403, {
                        "detail": "Authentication required for private items",
                        "error_code": ErrorCode.UNAUTHORIZED,
                    }
        except Component.DoesNotExist:
            return 404, {"detail": "Component not found", "error_code": ErrorCode.NOT_FOUND}
    else:
        # General dashboard access requires authentication
        if not is_internal_member:
            return 403, {"detail": "Authentication required.", "error_code": ErrorCode.UNAUTHORIZED}

    # For authenticated users, use their teams; for public access, filter differently
    if is_internal_member:
        current_user: Any = request.user
        # Only workspaces this user is INTERNAL in. Filtering on membership alone
        # aggregated every workspace they belong to in any capacity, so someone
        # who is internal in their own workspace but only a trust-center guest of
        # a vendor's still had that vendor's private product/component counts and
        # latest-upload names summed into their dashboard. The can() gate below
        # only authorizes the *session* workspace, so it cannot catch this.
        user_teams_qs = Workspace.objects.filter(member__user=current_user, member__role__in=READ_INTERNAL)
        # A workspace-scoped API token must only see its own workspace's data:
        # without this, a token bound to workspace A would still aggregate the
        # user's other workspaces (B, C, …) into the dashboard. Sessions (no
        # token_team) keep the all-workspaces view.
        token_team = getattr(request, "token_team", None)
        if token_team is not None:
            user_teams_qs = user_teams_qs.filter(id=token_team.id)
        # Route this internal read through can() so a narrow-scoped API token
        # (e.g. a publish-only CI token) honours its scope: the authenticated
        # dashboard aggregates private workspace data, which a non-read token
        # scope must not reach. No behaviour change for sessions or
        # full/unscoped tokens — workspace:read is the READ_INTERNAL tier
        # every internal member already satisfies; it only adds the token
        # scope gate. Guests hold no read tier and are denied, by design.
        team_id = _get_user_team_id(request)
        team = Workspace.objects.filter(id=team_id).first() if team_id else None
        if team is not None and not can(request, "workspace:read", team):
            return 403, {"detail": "Forbidden", "error_code": ErrorCode.FORBIDDEN}
        # Base querysets for the user's teams
        products_qs = Product.objects.filter(team__in=user_teams_qs)
        components_qs = Component.objects.filter(team__in=user_teams_qs)
    else:
        # For unauthenticated public access, create empty querysets (will be filtered by specific item below)
        user_teams_qs = Workspace.objects.none()
        products_qs = Product.objects.none()
        components_qs = Component.objects.none()

    # Import SBOM here to avoid circular import
    from sbomify.apps.sboms.models import SBOM

    latest_sboms_qs = SBOM.objects.filter(component__team__in=user_teams_qs).select_related("component")

    # Apply context-specific filtering
    if product_id:
        # When viewing a product, show components within that product
        products_qs = products_qs.filter(id=product_id)
        components_qs = components_qs.filter(products__id=product_id)
        latest_sboms_qs = latest_sboms_qs.filter(component__products__id=product_id)
    elif component_id:
        # When viewing a component, filter SBOMs for that component only
        components_qs = components_qs.filter(id=component_id)
        latest_sboms_qs = latest_sboms_qs.filter(component_id=component_id)

    # Get counts
    total_products = products_qs.count()
    total_components = components_qs.count()

    # Get latest uploads
    latest_sboms_qs = latest_sboms_qs.order_by("-created_at")[:5]

    latest_uploads_data = [
        DashboardSBOMUploadInfo(
            component_name=sbom.component.name,
            sbom_name=sbom.name,
            sbom_version=sbom.version,
            created_at=sbom.created_at,
        )
        for sbom in latest_sboms_qs
    ]

    return 200, DashboardStatsResponse(
        total_products=total_products,
        total_components=total_components,
        latest_uploads=latest_uploads_data,
    )


@router.get(
    "/products/{product_id}/download",
    response={200: None, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse, 500: ErrorResponse},
    auth=None,  # Allow unauthenticated access for public products
    tags=["Products"],
)
@decorate_view(optional_token_auth)
def download_product_sbom(
    request: HttpRequest,
    product_id: str,
    output_format: str = Query("cyclonedx", alias="format", description="Output format: 'cyclonedx' or 'spdx'"),  # type: ignore[type-arg]
    version: str = Query(None, description="Format version (e.g., '1.6', '1.7' for CDX, '2.3' for SPDX)"),  # type: ignore[type-arg]
) -> Any:
    """
    Download the consolidated SBOM for a product.

    Args:
        output_format: Output format - "cyclonedx" (default) or "spdx"
        version: Format version - e.g., "1.6", "1.7" for CycloneDX, "2.3" for SPDX.
                 If not specified, uses the default version for the format.

    Supported formats and versions:
        - cyclonedx: 1.6 (default), 1.7
        - spdx: 2.3 (default)
    """
    try:
        product = Product.objects.get(pk=product_id)
    except Product.DoesNotExist:
        return 404, {"detail": "Product not found", "error_code": ErrorCode.NOT_FOUND}

    # Check access permissions
    if not product.is_public:
        if not request.user or not request.user.is_authenticated:
            return 403, {"detail": "Authentication required for private products", "error_code": ErrorCode.UNAUTHORIZED}
        if not can(request, "product:read", product):
            return 403, {"detail": "Access denied", "error_code": ErrorCode.FORBIDDEN}

    # Normalize format early
    format_lower = output_format.lower()

    try:
        with tempfile.TemporaryDirectory() as temp_dir:
            # Pass the user to the SBOM builder for signed URL generation
            sbom_path = get_product_sbom_package(
                product,
                Path(temp_dir),
                user=request.user,
                output_format=format_lower,
                version=version,
                **aggregate_audience(request, Release.get_or_create_latest_release(product)),
            )

            # Determine file extension based on format
            extension = ".spdx.json" if format_lower == "spdx" else ".cdx.json"
            filename = _download_filename(product.name, "", extension)

            with open(sbom_path, "rb") as f:
                response = HttpResponse(f.read(), content_type="application/json")
            response["Content-Disposition"] = f'attachment; filename="{filename}"'

            return response
    except ValueError as e:
        # Format/version validation errors
        return 400, {"detail": str(e), "error_code": ErrorCode.BAD_REQUEST}
    except Exception:
        log.exception(f"Error generating product SBOM {product_id}")
        return 500, {"detail": "Error generating product SBOM"}


@router.get(
    "/products/{product_id}/cbom/download",
    response={200: None, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse, 500: ErrorResponse},
    auth=None,  # Allow unauthenticated access for public products
    tags=["Products"],
)
@decorate_view(optional_token_auth)
def download_product_cbom(request: HttpRequest, product_id: str, version: str = Query("1.6")) -> Any:  # type: ignore[type-arg]
    """Download the merged CBOM (Cryptography BOM) for a product's latest release.

    The product-level counterpart of the release CBOM download: resolves the rolling
    "latest" release and serves its merged crypto BOM, so the Trust Center's product
    page can offer one CBOM per product next to the consolidated SBOM. Gated exactly
    like the consolidated SBOM download.
    """
    if version not in ("1.6", "1.7"):
        return 400, {"detail": "version must be 1.6 or 1.7", "error_code": ErrorCode.BAD_REQUEST}
    try:
        product = Product.objects.select_related("team").get(pk=product_id)
    except Product.DoesNotExist:
        return 404, {"detail": "Product not found", "error_code": ErrorCode.NOT_FOUND}

    if not product.is_public:
        if not request.user or not request.user.is_authenticated:
            return 403, {"detail": "Authentication required for private products", "error_code": ErrorCode.UNAUTHORIZED}
        if not can(request, "product:read", product):
            return 403, {"detail": "Access denied", "error_code": ErrorCode.FORBIDDEN}

    release = Release.get_or_create_latest_release(product)
    include_non_public = bool(
        getattr(request, "user", None) and request.user.is_authenticated and _can_read_release(request, product)
    )
    document = _release_cbom_document(release, version, include_non_public=include_non_public)
    if document is None:
        return 404, {"detail": "No CBOM available for this product", "error_code": ErrorCode.NOT_FOUND}

    content = json.dumps(document, indent=2)
    filename = _download_filename(product.name, release.name, ".cbom.cdx.json")
    response = HttpResponse(content, content_type="application/json")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    capture_for_request(
        request,
        events.RELEASE_CBOM_DOWNLOADED,
        {"release_id": str(release.id), "product_id": str(product.id)},
        workspace_key=product.team.key or "",
    )
    return response


# =============================================================================
# RELEASE CRUD ENDPOINTS
# =============================================================================


@router.get(
    "/releases",
    response={200: PaginatedReleasesResponse, 403: ErrorResponse, 404: ErrorResponse, 500: ErrorResponse},
    auth=None,
    tags=["Releases"],
)
@decorate_view(optional_token_auth)
def list_all_releases(
    request: HttpRequest,
    product_id: str | None = Query(None),  # type: ignore[type-arg]
    version: str | None = Query(None, description="Filter by version string"),  # type: ignore[type-arg]
    page: int = Query(1),  # type: ignore[type-arg]
    page_size: int = Query(15),  # type: ignore[type-arg]
) -> Any:
    """List all releases across all products for the current user's team, optionally filtered by product and version."""
    return releases_page(request, product_id, version, page, page_size)


def releases_page(
    request: HttpRequest,
    product_id: str | None,
    version: str | None,
    page: int,
    page_size: int,
    *,
    only: Q | None = None,
) -> Any:
    """What ``list_all_releases`` answers, for our own pages too.

    ``only`` narrows it to the rows a page shows. It is not a parameter of the
    endpoint, where it would become part of the API.
    """
    try:
        # Special handling for public product access
        if product_id:
            try:
                product = Product.objects.get(pk=product_id)
                # If product is public, allow unauthenticated access
                if product.is_public:
                    _ensure_latest_release_exists(product)
                    query = Release.objects.filter(product_id=product_id).select_related("product")
                else:
                    # For private products, require team access
                    team_id = _get_user_team_id(request)
                    if not team_id:
                        return 403, {"detail": "No current team selected", "error_code": ErrorCode.NO_CURRENT_TEAM}
                    if _is_guest_member(request, team_id):
                        return 403, {
                            "detail": "Guest members can only access public pages",
                            "error_code": ErrorCode.FORBIDDEN,
                        }

                    # Route this internal read through can() so a narrow-scoped
                    # API token (e.g. a publish-only CI token) honours its scope:
                    # listing releases of a private product exposes private
                    # workspace data, which a non-read token scope must not
                    # reach. No behaviour change for sessions or full/unscoped
                    # tokens — release:read is the READ_INTERNAL tier every
                    # internal member already satisfies; it only adds the
                    # token scope gate.
                    team = Workspace.objects.filter(id=team_id).first()
                    if team is not None and not can(request, "release:read", team):
                        return 403, {"detail": "Forbidden", "error_code": ErrorCode.FORBIDDEN}

                    # Verify the product belongs to the user's team
                    if str(product.team.id) != team_id:
                        return 403, {"detail": "Product not found", "error_code": ErrorCode.PRODUCT_NOT_FOUND}

                    _ensure_latest_release_exists(product)
                    query = Release.objects.filter(product_id=product_id).select_related("product")
            except Product.DoesNotExist:
                return 404, {"detail": "Product not found", "error_code": ErrorCode.PRODUCT_NOT_FOUND}
        else:
            # When no product_id is provided, we need team context
            team_id = _get_user_team_id(request)
            if not team_id:
                return 403, {"detail": "No current team selected", "error_code": ErrorCode.NO_CURRENT_TEAM}
            if _is_guest_member(request, team_id):
                return 403, {
                    "detail": "Guest members can only access public pages",
                    "error_code": ErrorCode.FORBIDDEN,
                }

            # Route this internal read through can() so a narrow-scoped API token
            # (e.g. a publish-only CI token) honours its scope: listing all team
            # releases exposes private workspace data, which a non-read token
            # scope must not reach. No behaviour change for sessions or
            # full/unscoped tokens — release:read is the READ_INTERNAL tier
            # every internal member already satisfies; it only adds the
            # token scope gate.
            team = Workspace.objects.filter(id=team_id).first()
            if team is not None and not can(request, "release:read", team):
                return 403, {"detail": "Forbidden", "error_code": ErrorCode.FORBIDDEN}

            # Build the base query for releases belonging to the user's team
            query = Release.objects.filter(product__team_id=int(team_id)).select_related("product")

            # Ensure latest releases exist for all team products when listing all releases
            _ensure_latest_releases_exist(Product.objects.filter(team__id=team_id))

        # Apply version filter if provided (check isinstance to handle direct function calls)
        if version and isinstance(version, str):
            query = query.filter(version=version)

        releases_queryset = query.order_by("-released_at", "-created_at")
        if only is not None:
            # Ends on the id, so releases of the same moment cannot fall between two pages.
            releases_queryset = query.filter(only).order_by("-released_at", "-created_at", "id")

        # Apply pagination
        paginated_releases, pagination_meta = _paginate_queryset(releases_queryset, page, page_size, request=request)

        # Build response items
        response_data = []
        reads_internal = _release_internal_readers(request)
        artifact_counts = _listed_artifact_counts(paginated_releases, reads_internal)
        for release in paginated_releases:
            try:
                # Ensure the product exists
                if not release.product:
                    log.error(f"Release {release.id} has no product - skipping")
                    continue

                response_data.append(
                    {
                        "id": str(release.id),
                        "name": release.name,
                        "version": release.version or None,
                        "description": release.description or "",
                        "product_id": str(release.product.id),
                        "product_name": release.product.name,
                        "is_latest": release.is_latest,
                        "is_prerelease": release.is_prerelease,
                        "is_public": release.product.is_public,  # Inherit from product
                        "created_at": release.created_at,
                        "released_at": release.released_at,
                        "artifacts_count": artifact_counts.get(release.id, 0),
                        "product": {
                            "id": str(release.product.id),
                            "name": release.product.name,
                        },
                        **_release_lifecycle_fields(release, internal=reads_internal(release.product)),
                    }
                )
            except Exception as e:
                log.error(f"Error processing release {release.id}: {e}")
                continue

        return 200, {"items": response_data, "pagination": pagination_meta}

    except Exception:
        log.exception("Error listing all releases")
        return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


def _release_internal_readers(request: HttpRequest) -> Callable[[Product], bool]:
    """Whether this request may read a release's internal fields, product by product.

    The workspace decision is the same for every product in it, so a page asks
    it once per workspace. An OIDC bot is also held to the products it
    publishes to, as ``_can_read_release`` holds it.
    """
    from sbomify.apps.oidc.permissions import is_authorised_for_product

    allowed = _workspace_can(request)
    return lambda product: allowed("release:read", product) and is_authorised_for_product(request, product)


def _release_lifecycle_fields(release: Release, *, internal: bool) -> dict[str, Any]:
    """Where the release stands, for every response that describes one.

    Why a release was withdrawn is internal: the Trust Center only says that it
    was, so a reader outside the workspace gets ``withdrawn_reason`` as null.
    """
    state = release.lifecycle_state
    return {
        "lifecycle_state": state,
        "is_tracked": state == Release.LifecycleState.ACTIVE,
        "superseded_at": release.superseded_at,
        "end_of_support": release.end_of_support,
        "end_of_life": release.end_of_life,
        "effective_end_of_support": release.effective_end_of_support,
        "effective_end_of_life": release.effective_end_of_life,
        "withdrawn_at": release.withdrawn_at,
        "withdrawn_reason": release.withdrawn_reason if internal else None,
        "archived_at": release.archived_at,
    }


def _release_edges(release: Release) -> dict[str, list[dict[str, Any]]]:
    """Every live supersession edge into and out of the release. A release can have several of each."""
    links = supersession_links(release.pk)
    return {
        "predecessors": [
            {
                "release_id": edge.from_release_id,
                "name": edge.from_release.name,
                "version": edge.from_release.version or None,
                "drop_in": edge.drop_in,
                "effective": edge.effective,
            }
            for edge in links["predecessors"]
        ],
        "successors": [
            {
                "release_id": edge.to_release_id,
                "name": edge.to_release.name if edge.to_release else edge.successor_label,
                "version": (edge.to_release.version or None) if edge.to_release else edge.successor_label,
                "drop_in": edge.drop_in,
                "effective": edge.effective,
            }
            for edge in links["successors"]
        ],
    }


def _listed_artifacts(release: Release) -> QuerySet[ReleaseArtifact]:
    """A release's SBOMs and documents. A remote pin has no shape here; the TEA subscriptions API serves it."""
    return release.artifacts.filter(remote_artifact__isnull=True)


def _listed_artifact_counts(releases: list[Release], reads_internal: Callable[[Product], bool]) -> dict[str, int]:
    """How many ``_listed_artifacts`` each release has for this reader, in one query. A release with none is absent.

    Artifacts of private components are left out for readers outside the workspace. A token that may
    only read has them counted, though the release's own answer covers them for managers alone.
    """
    rows = ReleaseArtifact.objects.filter(release__in=releases, remote_artifact__isnull=True)
    if outside := [release for release in releases if not reads_internal(release.product)]:
        listable = (Component.Visibility.PUBLIC, Component.Visibility.GATED)
        rows = rows.filter(
            ~Q(release__in=outside)
            | Q(sbom__component__visibility__in=listable)
            | Q(document__component__visibility__in=listable)
        )
    return dict(rows.values_list("release_id").annotate(Count("id")))


def _build_release_response(request: HttpRequest, release: Release, include_artifacts: bool = False) -> dict[str, Any]:
    """Build a standardized response for releases."""
    from sbomify.apps.core.models import Component
    from sbomify.apps.sboms.models import SBOM
    from sbomify.apps.vulnerability_scanning.vex import release_vex_rows

    has_crud_permissions = can(request, "release:manage", release.product).allowed
    can_read = _can_read_release(request, release.product)

    # To anyone who cannot manage the release, an artifact from a private
    # component does not exist: the Trust Center's component panel refuses to
    # list the component, its public page 403s, and the aggregate download
    # already leaves it out (builders._members_with_files) — so a row for it
    # here named a component every other public surface denies. Same predicate
    # as the component panel: public and gated are listable, private is not.
    # Every derived field below (count, capability flags, rows) comes from this
    # one queryset so none of them can disagree about what the release holds.
    artifacts_qs = _listed_artifacts(release)
    if not has_crud_permissions:
        listable = (Component.Visibility.PUBLIC, Component.Visibility.GATED)
        artifacts_qs = artifacts_qs.filter(
            Q(sbom__component__visibility__in=listable) | Q(document__component__visibility__in=listable)
        )

    artifact_count = artifacts_qs.count()

    # Which bom_types the release carries — one query drives all the download
    # capability flags (SBOM download, and the Trust Center VEX/CBOM downloads).
    bom_types_present = set(artifacts_qs.filter(sbom__isnull=False).values_list("sbom__bom_type", flat=True).distinct())
    has_sboms = SBOM.BomType.SBOM.value in bom_types_present
    # In-app triage and product rules hold no slot in the release, and its VEX download carries them.
    has_vex = SBOM.BomType.VEX.value in bom_types_present or bool(
        release_vex_rows(release, include_non_public=can_read)
    )
    has_cbom = SBOM.BomType.CBOM.value in bom_types_present

    response = {
        "id": str(release.id),
        "name": release.name,
        "version": release.version or None,
        "slug": release.slug,
        "description": release.description or "",
        "product_id": str(release.product.id),
        "product_name": release.product.name,
        "product_slug": release.product.slug,
        "is_latest": release.is_latest,
        "is_prerelease": release.is_prerelease,
        "is_public": release.product.is_public,  # Inherit from product
        "created_at": release.created_at,
        "released_at": release.released_at,
        "artifacts_count": artifact_count,
        "has_sboms": has_sboms,
        "has_vex": has_vex,
        "has_cbom": has_cbom,
        "product": {
            "id": str(release.product.id),
            "name": release.product.name,
            "slug": release.product.slug,
        },
        "has_crud_permissions": has_crud_permissions,
        **_release_lifecycle_fields(release, internal=can_read),
        **_release_edges(release),
    }

    if include_artifacts:
        artifacts: Any = []
        for artifact in artifacts_qs.select_related("sbom__component", "document__component"):
            if artifact.sbom:
                artifacts.append(
                    {
                        "id": str(artifact.id),
                        "artifact_type": "sbom",
                        "artifact_name": artifact.sbom.name,
                        "component_id": str(artifact.sbom.component.id),
                        "component_name": artifact.sbom.component.name,
                        "created_at": artifact.created_at.isoformat(),
                        "sbom_format": artifact.sbom.format,
                        "sbom_format_version": artifact.sbom.format_version,
                        "sbom_version": artifact.sbom.version or "",
                        "bom_type": artifact.sbom.bom_type,
                        "document_type": None,
                        "document_version": None,
                    }
                )
            elif artifact.document:
                artifacts.append(
                    {
                        "id": str(artifact.id),
                        "artifact_type": "document",
                        "artifact_name": artifact.document.name,
                        "component_id": str(artifact.document.component.id),
                        "component_name": artifact.document.component.name,
                        "created_at": artifact.created_at.isoformat(),
                        "sbom_format": None,
                        "sbom_version": None,
                        "document_type": artifact.document.document_type,
                        "document_version": artifact.document.version or "",
                    }
                )
        response["artifacts"] = artifacts

    return response


# =============================================================================
# TOP-LEVEL RELEASE CRUD ENDPOINTS
# =============================================================================


_RELEASE_VERSION_CONSTRAINT = "unique_product_version_when_not_empty"


def _is_release_name_conflict(exc: IntegrityError) -> bool:
    """Whether this IntegrityError is the (product, name) uniqueness violation.

    Detected positively rather than as "not the version constraint": an
    unrelated IntegrityError (a foreign key, a NOT NULL, a constraint added
    later) must surface as itself, not be rewritten into a name collision.

    ``unique_together`` leaves the constraint auto-named, so unlike the version
    case there is no fixed name to match. Both drivers do name the columns, so
    this requires a uniqueness violation mentioning both.
    """
    cause = exc.__cause__
    msg = str(exc).lower()
    is_unique = "unique" in msg or getattr(cause, "pgcode", None) == "23505"
    if not is_unique:
        return False

    diag_constraint = ""
    if cause is not None:
        diag = getattr(cause, "diag", None)
        if diag is not None:
            diag_constraint = (getattr(diag, "constraint_name", None) or "").lower()

    haystack = f"{msg} {diag_constraint}"
    table = Release._meta.db_table.lower()
    return "product_id" in haystack and "name" in haystack and (table in haystack or "product_id" in haystack)


def _is_release_version_conflict(exc: IntegrityError) -> bool:
    """Whether this IntegrityError is the (product, version) constraint.

    Prefers the driver's constraint name over the message, mirroring
    ``sboms.utils._is_duplicate_integrity_error``: message text is
    driver-dependent, and getting this wrong would silently turn a real version
    conflict into an idempotent 200.

    Falling through to the message needs both drivers' forms, because they do
    not agree on what a uniqueness violation mentions. Postgres names the
    constraint; SQLite names the columns —

        UNIQUE constraint failed: core_releases.product_id, core_releases.version

    — so matching the constraint name alone missed it there, and a duplicate
    version was reported to the caller as "Internal server error".

    Both fallbacks match the column pair *structurally*, and that is the whole
    care of this function. Postgres puts the offending **values** in the message
    too:

        DETAIL:  Key (product_id, name)=(abc123def456, Version 1.0) already exists.

    so a bare ``"version" in message`` reads a release *named* "Version 1.0" as a
    version collision. That is an ordinary thing to call a release, this branch
    runs before the name check, and the caller would get "A release with this
    version already exists" — naming the wrong field, and losing the idempotent
    200 that keeps two CI jobs tagging the same release from failing each
    other's build. The value can never contain ``core_releases.product_id`` and
    ``core_releases.version`` (SQLite writes no values at all) nor the
    ``Key (product_id, version)=`` that precedes the values on Postgres.
    """
    cause = exc.__cause__
    if cause is not None:
        diag = getattr(cause, "diag", None)
        if diag is not None and getattr(diag, "constraint_name", None) == _RELEASE_VERSION_CONSTRAINT:
            return True

    msg = str(exc).lower()
    if _RELEASE_VERSION_CONSTRAINT in msg:
        return True

    is_unique = "unique" in msg or getattr(cause, "pgcode", None) == "23505"
    if not is_unique:
        return False

    table = Release._meta.db_table.lower()
    names_the_columns = f"{table}.product_id" in msg and f"{table}.version" in msg
    details_the_columns = "key (product_id, version)=" in msg
    return names_the_columns or details_the_columns


def _supersedes_error(result: ServiceResult[Any]) -> tuple[int, dict[str, Any]]:
    """A refused ``supersedes``: 409 when it contradicts a live edge, as the CLE endpoint answers, else 400."""
    if result.status_code == 409:
        return 409, {"detail": result.error, "error_code": ErrorCode.CONFLICT}
    return 400, {"detail": result.error, "error_code": ErrorCode.VALIDATION_ERROR}


@router.post(
    "/releases",
    # 200 means the release already existed and is returned as-is; see the
    # IntegrityError branch for why create is idempotent on a name collision.
    response={
        200: ReleaseResponseSchema,
        201: ReleaseResponseSchema,
        400: ErrorResponse,
        403: ErrorResponse,
        404: ErrorResponse,
        409: ErrorResponse,
        500: ErrorResponse,
    },
    tags=["Releases"],
)
def create_release(request: HttpRequest, payload: ReleaseCreateSchema) -> Any:
    """Create a new release."""
    from sbomify.apps.core.models import LATEST_RELEASE_NAME

    try:
        product = Product.objects.get(pk=payload.product_id)
    except Product.DoesNotExist:
        return 404, {"detail": "Product not found", "error_code": ErrorCode.PRODUCT_NOT_FOUND}

    if not can(request, "release:create", product):
        return 403, {"detail": "You do not have permission to create releases", "error_code": ErrorCode.FORBIDDEN}

    # Confine an OIDC bot to products that contain its bound component. The bot's scopes are
    # unset (full), so this is the only thing keeping it from creating releases on unrelated
    # products. Fail closed for OIDC requests (an orphan bot with no binding must be denied,
    # not treated as a no-op); a plain no-op only for non-OIDC (PAT/session) requests.
    from sbomify.apps.oidc.permissions import bound_component_id_for_request, is_authorised_for_product

    if not is_authorised_for_product(request, product):
        bound_component_id = bound_component_id_for_request(request)
        # Distinct wording per cause. These two share both a status and a call site with the
        # role denial above, so one shared message leaves a CI log no way to tell which check
        # rejected it, and the two have opposite remedies. Naming the component and the product
        # leaks nothing: the caller supplied the product id and holds the binding for the
        # component.
        if bound_component_id is None:
            return 403, {
                "detail": (
                    "This OIDC token has no component binding, so it cannot create releases. "
                    "Re-create the trusted-publishing binding for the component."
                ),
                "error_code": ErrorCode.FORBIDDEN,
            }
        return 403, {
            "detail": (
                f"Component {bound_component_id} is not part of product {product.id}, so this "
                "OIDC token cannot create releases for it. Add the component to the product, "
                "then retry."
            ),
            "error_code": ErrorCode.FORBIDDEN,
        }

    # A drop-in edge stops sbomify monitoring the release it names, so every
    # supersession write needs release:manage. Publishing alone does not cover it,
    # on create or on the retry that returns an existing release.
    if payload.supersedes and not can(request, "release:manage", product):
        return 403, {
            "detail": (
                "Naming the releases this one replaces needs permission to manage releases. "
                "Create the release without supersedes, or use a token that can manage releases."
            ),
            "error_code": ErrorCode.FORBIDDEN,
        }

    # Prevent creating releases with name "latest" manually
    if payload.name.lower() == LATEST_RELEASE_NAME.lower():
        return 400, {
            "detail": (
                f"Cannot create release with name '{LATEST_RELEASE_NAME}'. "
                "This name is reserved for the auto-managed latest release."
            ),
            "error_code": ErrorCode.DUPLICATE_NAME,
        }

    try:
        with transaction.atomic(), enforce_release_limit(product.team_id):
            # The product lock comes first, as for every lifecycle writer: an edit holding it can be waiting
            # on this release's name, so taking it after the insert would deadlock against that edit.
            Product.objects.select_for_update().filter(pk=product.pk).first()
            created_at = payload.created_at or timezone.now()
            released_at = payload.released_at or created_at
            release = Release.objects.create(
                product=product,
                name=payload.name,
                version=payload.version or "",
                description=payload.description or "",
                is_latest=False,  # Manual releases are never latest
                is_prerelease=payload.is_prerelease,
                created_at=created_at,
                released_at=released_at,
            )
            linked = link_pending_supersessions(release)
            if not linked.ok:
                transaction.set_rollback(True)
                return _release_edit_refused(linked.status_code, linked.error)
            declared = declare_supersedes(release, payload.supersedes, actor_id=request.user.pk)
            if not declared.ok:
                transaction.set_rollback(True)
                return _supersedes_error(declared)
            # Its lifecycle columns were derived on other copies of the row.
            release.refresh_from_db()

        # Broadcast to workspace for real-time UI updates (after transaction commits)
        if product.team.key:
            schedule_broadcast(
                product.team.key,
                "release_created",
                {"release_id": str(release.id), "product_id": str(product.id), "name": release.name},
            )

        # Deferred via ``on_commit`` so the event only ships if the
        # release-create transaction commits.
        captured_team_key = product.team.key
        captured_release_id = str(release.id)
        captured_product_id = str(product.id)
        captured_is_prerelease = release.is_prerelease
        transaction.on_commit(
            lambda: capture_for_request(
                request,
                "release:created",
                {
                    "release_id": captured_release_id,
                    "product_id": captured_product_id,
                    "is_prerelease": captured_is_prerelease,
                },
                workspace_key=captured_team_key,
            )
        )

        return 201, _build_release_response(request, release, include_artifacts=True)

    except IntegrityError as e:
        # Two CI jobs tagging the same release race here: both read "absent",
        # both insert, and the loser used to get a 400 that failed its build.
        # The caller already cleared can() and the OIDC binding above, so it is
        # entitled to this release; returning the existing row makes create
        # idempotent and the race harmless.
        #
        # A version collision under a *different* name is a genuine conflict, so
        # that one is identified by constraint name and never swallowed. Only it
        # needs identifying: for the name case the row's existence is a better
        # authority than any message, so the decisive branch does no parsing.
        if _is_release_version_conflict(e):
            return 400, {
                "detail": "A release with this version already exists for this product",
                "error_code": ErrorCode.DUPLICATE_NAME,
            }
        if not _is_release_name_conflict(e):
            # Not a uniqueness violation we recognise: a foreign key, a NOT
            # NULL, a constraint added later. Report it as itself rather than
            # dressing it up as a duplicate. Re-raising would escape the sibling
            # except Exception below and 500, so this mirrors that branch.
            log.error(f"Unexpected IntegrityError creating release: {e}")
            return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}
        existing = Release.objects.select_related("product").filter(product=product, name=payload.name).first()
        if existing is not None:
            # A retry may only confirm the edges the release already has. Writing
            # new ones here would let a name typed by mistake retire whatever
            # release the form had preselected.
            missing = undeclared_supersedes(existing, payload.supersedes)
            if not missing.ok:
                return _supersedes_error(missing)
            if missing.value:
                return 409, {
                    "detail": (
                        f"A release named {existing.name} already exists and does not replace "
                        f"{get_text_list(missing.value, 'and')}. Choose another name."
                    ),
                    "error_code": ErrorCode.CONFLICT,
                }
            return 200, _build_release_response(request, existing, include_artifacts=True)
        return 400, {
            "detail": "A release with this name already exists for this product",
            "error_code": ErrorCode.DUPLICATE_NAME,
        }
    except DjangoValidationError as e:
        # A release whose date the model rejects is the caller's input, not a
        # fault: reporting it as "Internal server error" told them nothing to
        # act on, and put a plain 400 in the error tracker on every attempt.
        return 400, {"detail": "; ".join(e.messages), "error_code": ErrorCode.VALIDATION_ERROR}
    except Exception:
        log.exception("Error creating release")
        return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


@router.post(
    "/releases/{release_id}/lifecycle",
    response={200: ReleaseResponseSchema, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse},
    tags=["Releases"],
)
def set_release_lifecycle(request: HttpRequest, release_id: str, payload: ReleaseLifecycleSchema) -> Any:
    """Withdraw, archive or reactivate a release.

    A withdrawn or archived release stops being monitored, and reactivate clears
    both. To undo a supersession or a support date, withdraw its CLE event.
    """
    release = Release.objects.select_related("product__team").filter(pk=release_id).first()
    if release is None:
        return 404, {"detail": "Release not found", "error_code": ErrorCode.RELEASE_NOT_FOUND}
    if not can(request, "release:manage", release.product):
        return 403, {"detail": "You do not have permission to change this release", "error_code": ErrorCode.FORBIDDEN}

    result = set_release_state(release, payload.action, reason=payload.reason, actor_id=request.user.pk)
    if not result.ok or result.value is None:
        status = result.status_code or 400
        code = ErrorCode.RELEASE_NOT_FOUND if status == 404 else ErrorCode.VALIDATION_ERROR
        return status, {"detail": result.error, "error_code": code}

    # The releases it links to, and those shipping the same SBOMs, may have
    # been monitored only through it.
    _broadcast_linked_releases_updated(release)
    return 200, _build_release_response(request, result.value)


@router.get(
    "/releases/{release_id}",
    response={200: ReleaseResponseSchema, 403: ErrorResponse, 404: ErrorResponse},
    auth=None,
    tags=["Releases"],
)
@decorate_view(optional_token_auth)
def get_release(request: HttpRequest, release_id: str) -> Any:
    """Get a specific release by ID."""
    try:
        release = Release.objects.select_related("product").prefetch_related("artifacts").get(pk=release_id)
    except Release.DoesNotExist:
        return 404, {"detail": "Release not found", "error_code": ErrorCode.RELEASE_NOT_FOUND}

    # If product is public, allow unauthenticated access
    if not release.product.is_public:
        if not request.user or not request.user.is_authenticated:
            return 403, {"detail": "Authentication required for private products", "error_code": ErrorCode.UNAUTHORIZED}
        if not _can_read_release(request, release.product):
            return 403, {"detail": "Access denied", "error_code": ErrorCode.FORBIDDEN}

    return 200, _build_release_response(request, release, include_artifacts=True)


def _release_edit_refused(status_code: int | None, error: str | None) -> tuple[int, dict[str, Any]]:
    if status_code == 404:
        return 404, {"detail": "Release not found", "error_code": ErrorCode.RELEASE_NOT_FOUND}
    if status_code == 409:
        return 409, {"detail": error or "Conflicting supersession", "error_code": ErrorCode.CONFLICT}
    return 400, {"detail": error or "Invalid release", "error_code": ErrorCode.VALIDATION_ERROR}


def _release_integrity_error(error: IntegrityError, release_id: str) -> tuple[int, dict[str, Any]]:
    """A name or version taken by another release is the caller's mistake; any other constraint is ours."""
    if _is_release_version_conflict(error):
        return 400, {
            "detail": "A release with this version already exists for this product",
            "error_code": ErrorCode.DUPLICATE_NAME,
        }
    if _is_release_name_conflict(error):
        return 400, {
            "detail": "A release with this name already exists for this product",
            "error_code": ErrorCode.DUPLICATE_NAME,
        }
    log.exception(f"Error saving release {release_id}")
    return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


@router.put(
    "/releases/{release_id}",
    response={
        200: ReleaseResponseSchema,
        400: ErrorResponse,
        403: ErrorResponse,
        404: ErrorResponse,
        409: ErrorResponse,
        500: ErrorResponse,
    },
    tags=["Releases"],
)
def update_release(request: HttpRequest, release_id: str, payload: ReleaseUpdateSchema) -> Any:
    """Update a release."""
    # Block guest members from updating releases
    if _is_guest_member(request):
        return 403, {"detail": "Guest members can only access public pages", "error_code": ErrorCode.FORBIDDEN}

    from sbomify.apps.core.models import LATEST_RELEASE_NAME

    try:
        release = Release.objects.select_related("product").get(pk=release_id)
    except Release.DoesNotExist:
        return 404, {"detail": "Release not found", "error_code": ErrorCode.RELEASE_NOT_FOUND}

    if not can(request, "release:manage", release.product):
        return 403, {"detail": "You don't have permission to update this release", "error_code": ErrorCode.FORBIDDEN}

    # Prevent modifying latest releases
    if release.is_latest:
        return 400, {
            "detail": f"Cannot modify the '{LATEST_RELEASE_NAME}' release. This release is automatically managed.",
            "error_code": ErrorCode.RELEASE_MODIFICATION_NOT_ALLOWED,
        }

    # Prevent renaming to "latest"
    if payload.name.lower() == LATEST_RELEASE_NAME.lower():
        return 400, {
            "detail": (
                f"Cannot rename a release to '{LATEST_RELEASE_NAME}'. "
                "This name is reserved for automatically managed releases."
            ),
            "error_code": ErrorCode.DUPLICATE_NAME,
        }

    try:
        # A new date or name can bring back a release this one had replaced.
        with transaction.atomic(), enforce_release_limit(release.product.team_id):
            changes: dict[str, Any] = {
                "name": payload.name,
                "version": payload.version or "",
                "description": payload.description or "",
                "is_prerelease": payload.is_prerelease,
            }
            if payload.created_at is not None:
                changes["created_at"] = payload.created_at
            if payload.released_at is not None:
                changes["released_at"] = payload.released_at
            saved = save_release_changes(release.pk, changes)
            if not saved.ok or saved.value is None:
                transaction.set_rollback(True)
                return _release_edit_refused(saved.status_code, saved.error)
            release = saved.value[0]

        # Broadcast to workspace for real-time UI updates (after transaction commits)
        if release.product.team.key:
            _broadcast_release_updated(release)

        return 200, _build_release_response(request, release, include_artifacts=True)

    except IntegrityError as e:
        return _release_integrity_error(e, release_id)
    except DjangoValidationError as e:
        return 400, {"detail": "; ".join(e.messages), "error_code": ErrorCode.VALIDATION_ERROR}
    except Exception:
        log.exception(f"Error updating release {release_id}")
        return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


@router.patch(
    "/releases/{release_id}",
    response={
        200: ReleaseResponseSchema,
        400: ErrorResponse,
        403: ErrorResponse,
        404: ErrorResponse,
        409: ErrorResponse,
        500: ErrorResponse,
    },
    tags=["Releases"],
)
def patch_release(request: HttpRequest, release_id: str, payload: ReleasePatchSchema) -> Any:
    """Partially update a release."""
    # Block guest members from patching releases
    if _is_guest_member(request):
        return 403, {"detail": "Guest members can only access public pages", "error_code": ErrorCode.FORBIDDEN}

    from sbomify.apps.core.models import LATEST_RELEASE_NAME

    try:
        release = Release.objects.select_related("product").get(pk=release_id)
    except Release.DoesNotExist:
        return 404, {"detail": "Release not found", "error_code": ErrorCode.RELEASE_NOT_FOUND}

    if not can(request, "release:manage", release.product):
        return 403, {"detail": "You don't have permission to update this release", "error_code": ErrorCode.FORBIDDEN}

    # Prevent modifying latest releases
    if release.is_latest:
        return 400, {
            "detail": f"Cannot modify the '{LATEST_RELEASE_NAME}' release. This release is automatically managed.",
            "error_code": ErrorCode.RELEASE_MODIFICATION_NOT_ALLOWED,
        }

    try:
        # A new date, name or set of replaced releases can bring back a release.
        with transaction.atomic(), enforce_release_limit(release.product.team_id):
            update_data = payload.model_dump(exclude_unset=True, exclude={"supersedes"})

            # Prevent renaming to "latest"
            if "name" in update_data and update_data["name"].lower() == LATEST_RELEASE_NAME.lower():
                return 400, {
                    "detail": (
                        f"Cannot rename a release to '{LATEST_RELEASE_NAME}'. This name is reserved for "
                        "automatically managed releases."
                    ),
                    "error_code": ErrorCode.DUPLICATE_NAME,
                }

            # The limit create and PUT have. The release editor sends every
            # field, trimmed, so a longer description stored earlier passes at
            # the length it has or less.
            description, stored = update_data.get("description") or "", release.description
            unchanged = description.strip() == stored.strip() and len(description) <= len(stored)
            if len(description) > 1000 and not unchanged:
                return 400, {
                    "detail": "Release description must be 1,000 characters or fewer",
                    "error_code": ErrorCode.VALIDATION_ERROR,
                }

            # Normalize nullable fields that can't be NULL in the DB
            if "description" in update_data and update_data["description"] is None:
                update_data["description"] = ""
            if "version" in update_data and update_data["version"] is None:
                update_data["version"] = ""
            if "is_prerelease" in update_data and update_data["is_prerelease"] is None:
                del update_data["is_prerelease"]

            # Writes only the fields that changed, from the locked row.
            saved = save_release_changes(release.pk, update_data)
            if not saved.ok or saved.value is None:
                transaction.set_rollback(True)
                return _release_edit_refused(saved.status_code, saved.error)
            release, changed = saved.value
            # After the dates, so the same-line rule reads the ones this edit sets.
            if payload.supersedes is not None:
                linked = set_supersedes(release, payload.supersedes, actor_id=request.user.pk)
                if not linked.ok:
                    transaction.set_rollback(True)
                    return _supersedes_error(linked)
                changed = changed or bool(linked.value)
                release.refresh_from_db()

        # Broadcast to workspace for real-time UI updates (only if something changed, after transaction commits)
        if changed and release.product.team.key:
            _broadcast_release_updated(release)

        return 200, _build_release_response(request, release, include_artifacts=True)

    except IntegrityError as e:
        return _release_integrity_error(e, release_id)
    except DjangoValidationError as e:
        return 400, {"detail": "; ".join(e.messages), "error_code": ErrorCode.VALIDATION_ERROR}
    except Exception:
        log.exception(f"Error patching release {release_id}")
        return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


@router.delete(
    "/releases/{release_id}",
    response={204: None, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse, 500: ErrorResponse},
    tags=["Releases"],
)
def delete_release(request: HttpRequest, release_id: str) -> Any:
    """Delete a release."""
    # Block guest members from deleting releases
    if _is_guest_member(request):
        return 403, {"detail": "Guest members can only access public pages", "error_code": ErrorCode.FORBIDDEN}

    from sbomify.apps.core.models import LATEST_RELEASE_NAME

    try:
        release = Release.objects.select_related("product").get(pk=release_id)
    except Release.DoesNotExist:
        return 404, {"detail": "Release not found", "error_code": ErrorCode.RELEASE_NOT_FOUND}

    if not can(request, "release:delete", release.product):
        return 403, {
            "detail": "Only workspace owners and admins can delete releases",
            "error_code": ErrorCode.FORBIDDEN,
        }

    # Prevent deleting latest releases
    if release.is_latest:
        return 400, {
            "detail": f"Cannot delete the '{LATEST_RELEASE_NAME}' release. This release is automatically managed.",
            "error_code": ErrorCode.RELEASE_DELETION_NOT_ALLOWED,
        }

    # Capture data for broadcast before deleting
    workspace_key = release.product.team.key
    product_id = str(release.product.id)
    release_name = release.name

    try:
        with transaction.atomic():
            # A CLE event is written under the product lock, so one written
            # while this delete waited for it is counted below.
            Product.objects.select_for_update().filter(pk=release.product_id).first()

            # A release's CLE records are its published lifecycle history, exported over
            # TEA, and both foreign keys cascade. Deleting the release takes the trail
            # with it and says nothing.
            #
            # PROTECT on those keys is not the fix. Workspace deletion cascades through
            # product to release, so it would block account deletion, and a nullable key
            # would push a release-less event into every reader. Refusing here is the
            # same shape as the `latest` refusal above, and deleting the product still
            # removes a product's history deliberately rather than by accident.
            lifecycle_records = release.cle_events.count() + release.cle_support_definitions.count()
            if lifecycle_records:
                return 400, {
                    "detail": (
                        f"Cannot delete release '{release.name}'. It carries {lifecycle_records} lifecycle "
                        f"record(s) that sbomify publishes, and deleting the release would destroy them. "
                        f"Delete the product if you mean to remove its history as well."
                    ),
                    "error_code": ErrorCode.RELEASE_DELETION_NOT_ALLOWED,
                }

            # Deleting a successor would quietly turn each drop-in edge into one
            # to a release outside sbomify, which still retires its predecessor.
            # The product lock keeps a new edge from landing between the check
            # and the delete.
            replaced = sorted(
                set(
                    ReleaseSupersession.objects.live()
                    .filter(to_release=release, drop_in=True)
                    .values_list("from_release__name", flat=True)
                )
            )
            if replaced:
                links = "that link" if len(replaced) == 1 else "those links"
                names = get_text_list(replaced, "and")
                return 400, {
                    "detail": f"Release {release.name} replaces {names}. Remove {links} on its Lifecycle card first.",
                    "error_code": ErrorCode.RELEASE_DELETION_NOT_ALLOWED,
                }
            reconcile_after_removal([release.pk])
            release.delete()

        # Broadcast to workspace for real-time UI updates (after transaction commits)
        if workspace_key:
            schedule_broadcast(
                workspace_key,
                "release_deleted",
                {"release_id": release_id, "product_id": product_id, "name": release_name},
            )

        return 204, None
    except Exception:
        log.exception(f"Error deleting release {release_id}")
        return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


# =============================================================================
# RELEASE DOWNLOAD ENDPOINT
# =============================================================================


def _can_read_release(request: HttpRequest, product: Product) -> bool:
    """``release:read`` on ``product``, with an OIDC bot confined to the products it publishes to.

    The bot holds ``release:read`` across its workspace so the publish workflow can list releases
    and see whether one exists. The endpoints that serve what a release contains ask this instead,
    which also requires the product to hold the bot's bound component, the rule ``create_release``
    applies to the bot's writes.
    """
    from sbomify.apps.oidc.permissions import is_authorised_for_product

    return can(request, "release:read", product).allowed and is_authorised_for_product(request, product)


def _readable_linked_product_ids(request: HttpRequest, release: Release) -> set[str] | None:
    """The linked releases' products this reader may read in full, or None for all of them.

    Only an OIDC bot is confined to some products; anyone else holding read on
    the release holds it across the workspace the links stay inside.
    """
    from sbomify.apps.core.services.release_links import linked_release_ids
    from sbomify.apps.oidc.permissions import request_is_oidc_authed

    if not request_is_oidc_authed(request):
        return None
    products = Product.objects.filter(releases__id__in=linked_release_ids(release)).distinct()
    return {str(product.id) for product in products if _can_read_release(request, product)}


def aggregate_audience(request: HttpRequest, release: Release) -> dict[str, Any]:
    """Who the release's aggregate SBOM is built for, as ``get_release_sbom_package`` takes it.

    A workspace member downloading a public product's release gets the full
    aggregate, gated and private members included; everyone else gets the
    public view. The authorized build bypasses the public aggregate cache, so
    a member gets the public view too when it holds the same SBOMs.
    """
    from sbomify.apps.core.services.release_links import aggregate_sbom_artifacts

    public: dict[str, Any] = {"include_non_public": False, "readable_product_ids": None}
    if not (
        getattr(request, "user", None) and request.user.is_authenticated and _can_read_release(request, release.product)
    ):
        return public
    # Linked releases reach that full view only on products this reader may read in
    # full: an OIDC bot gets the rest of them as the public does.
    full = {"include_non_public": True, "readable_product_ids": _readable_linked_product_ids(request, release)}

    def _sbom_ids(audience: dict[str, Any]) -> list[str | None]:
        return [artifact.sbom_id for artifact in aggregate_sbom_artifacts(release, **audience)]

    return public if release.product.is_public and _sbom_ids(full) == _sbom_ids(public) else full


def _download_filename(product_name: str, release_name: str, extension: str) -> str:
    """Build a safe download filename from user-controlled product/release names.

    Product and release names are user-controlled, so they must not reach the
    ``Content-Disposition`` header raw (header injection / broken headers via
    newlines, quotes, or non-ASCII). Reduce each to a filesystem-safe slug.
    """
    base = f"{product_name}-{release_name}"
    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", base).strip("-.")
    return f"{slug or 'release'}{extension}"


@router.get(
    "/releases/{release_id}/download",
    response={200: None, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse, 500: ErrorResponse},
    auth=None,
    tags=["Releases"],
)
@decorate_view(optional_token_auth)
def download_release(
    request: HttpRequest,
    release_id: str,
    output_format: str = Query("cyclonedx", alias="format", description="Output format: 'cyclonedx' or 'spdx'"),  # type: ignore[type-arg]
    version: str = Query(None, description="Format version (e.g., '1.6', '1.7' for CDX, '2.3' for SPDX)"),  # type: ignore[type-arg]
) -> Any:
    """
    Download release SBOM.

    Args:
        output_format: Output format - "cyclonedx" (default) or "spdx"
        version: Format version - e.g., "1.6", "1.7" for CycloneDX, "2.3" for SPDX.
                 If not specified, uses the default version for the format.

    Supported formats and versions:
        - cyclonedx: 1.6 (default), 1.7
        - spdx: 2.3 (default)
    """
    try:
        release = Release.objects.select_related("product", "product__team").get(pk=release_id)
    except Release.DoesNotExist:
        return 404, {"detail": "Release not found", "error_code": ErrorCode.RELEASE_NOT_FOUND}

    # If product is public, allow unauthenticated access
    if not release.product.is_public:
        if not request.user or not request.user.is_authenticated:
            return 403, {"detail": "Authentication required", "error_code": ErrorCode.UNAUTHORIZED}

        # Non-public product: internal members only. Guests hold no read tier;
        # public products already returned above.
        if not _can_read_release(request, release.product):
            return 403, {"detail": "Access denied", "error_code": ErrorCode.FORBIDDEN}

    # Normalize format early
    format_lower = output_format.lower()

    audience = aggregate_audience(request, release)

    from sbomify.apps.core.services.release_links import aggregate_sbom_artifacts
    from sbomify.apps.sboms.models import SBOM

    # Preserve downloads for releases with their own SBOMs. A release
    # without any can still download the linked members its reader sees.
    has_own_sboms = release.artifacts.filter(sbom__isnull=False, sbom__bom_type=SBOM.BomType.SBOM).exists()
    if not has_own_sboms and not aggregate_sbom_artifacts(release, **audience):
        return 404, {"detail": "This release has no SBOMs to download", "error_code": ErrorCode.NOT_FOUND}

    try:
        # Use the SBOM package generator with user for signed URLs
        with tempfile.TemporaryDirectory() as temp_dir:
            temp_path = Path(temp_dir)
            sbom_file_path = get_release_sbom_package(
                release,
                temp_path,
                user=request.user,
                output_format=format_lower,
                version=version,
                **audience,
            )

            # Read the generated SBOM file
            with open(sbom_file_path, "r") as f:
                sbom_content = f.read()

            # Determine file extension based on format
            extension = ".spdx.json" if format_lower == "spdx" else ".cdx.json"
            filename = _download_filename(release.product.name, release.name, extension)

            response = HttpResponse(sbom_content, content_type="application/json")
            response["Content-Disposition"] = f'attachment; filename="{filename}"'

            # Vendor-scoped, like the release VEX/CBOM downloads: the pull of a
            # release's merged SBOM is the vendor's value signal.
            capture_for_request(
                request,
                events.RELEASE_SBOM_DOWNLOADED,
                {
                    "release_id": str(release.id),
                    "product_id": str(release.product_id),
                    "format": format_lower,
                },
                workspace_key=release.product.team.key or "",
            )
            return response

    except ValueError as e:
        # Format/version validation errors
        return 400, {"detail": str(e), "error_code": ErrorCode.BAD_REQUEST}
    except Exception as e:
        log.error(f"Error generating release SBOM: {str(e)}")
        return HttpResponse(
            status=500,
            content='{"detail": "Error generating release SBOM"}',
            content_type="application/json",
        )


# Packed, a merged document is a small part of its size. One that is still over this is not
# kept: the cache shares its Redis server with the task queue.
MAX_CACHED_DOCUMENT_BYTES = 8 * 1024 * 1024


def _cached_release_document(cache_key: str, build: Callable[[], dict[str, Any] | None]) -> dict[str, Any]:
    """What ``build`` returns, or ``{"__absent__": True}`` for nothing, kept packed for 15 minutes."""
    from django.core.cache import cache

    cache_key = f"packed:{cache_key}"
    if (packed := cache.get(cache_key)) is not None:
        return cast(dict[str, Any], json.loads(zlib.decompress(packed)))
    document = build() or {"__absent__": True}
    packed = zlib.compress(json.dumps(document).encode(), 1)
    if len(packed) <= MAX_CACHED_DOCUMENT_BYTES:
        cache.set(cache_key, packed, 900)
    return document


@router.get(
    "/releases/{release_id}/vex/download",
    response={200: None, 403: ErrorResponse, 404: ErrorResponse, 500: ErrorResponse},
    auth=None,
    tags=["Releases"],
)
@decorate_view(optional_token_auth)
def download_release_vex(request: HttpRequest, release_id: str) -> Any:
    """Download the merged latest VEX for a release.

    Combines the newest VEX of each component in the release, and the product rules that apply to
    them, into a single CycloneDX VEX document, so a consumer pulls one file per release rather
    than one per component. Gated exactly like the
    SBOM download: open for a public product, otherwise authenticated with release read access.
    """
    try:
        release = Release.objects.select_related("product", "product__team").get(pk=release_id)
    except Release.DoesNotExist:
        return 404, {"detail": "Release not found", "error_code": ErrorCode.RELEASE_NOT_FOUND}

    if not release.product.is_public:
        if not request.user or not request.user.is_authenticated:
            return 403, {"detail": "Authentication required", "error_code": ErrorCode.UNAUTHORIZED}
        if not _can_read_release(request, release.product):
            return 403, {"detail": "Access denied", "error_code": ErrorCode.FORBIDDEN}

    from sbomify.apps.vulnerability_scanning import vex as vex_module
    from sbomify.apps.vulnerability_scanning.vex_formats import MAX_VEX_STATEMENTS

    # A member reading a public product's release gets the whole VEX, gated and
    # private components included. Everyone else gets the public view, matching
    # what the aggregate SBOM download hands the same caller: a statement names
    # a package and a version, so publishing one for a withheld component would
    # disclose through the side door what the inventory refuses at the front.
    include_non_public = bool(
        getattr(request, "user", None) and request.user.is_authenticated and _can_read_release(request, release.product)
    )
    # The merge fans out one S3 fetch per VEX it reads and the endpoint is open for
    # public products, so cache the built document. The key fingerprints the rows
    # this audience's build reads, and the build merges that same list, so any change
    # to what it reads, a component's visibility included, builds a fresh document.
    rows = vex_module.release_vex_rows(release, include_non_public=include_non_public)
    fingerprint = hashlib.sha256(",".join(sorted(row.id for row in rows)).encode()).hexdigest()
    # The flag stays in the key although the rows already differ wherever the two
    # audiences' documents do: should the build ever read the audience beyond its
    # rows, one shared entry would hand a member's document to the public.
    scope = "all" if include_non_public else "public"
    # Formats other than CycloneDX are derived under the statement limit, so it is in the key too.
    cache_key = f"release-vex:{release.id}:{scope}:{MAX_VEX_STATEMENTS}:{fingerprint}"
    document = _cached_release_document(
        cache_key, lambda: vex_module.build_release_vex(release, include_non_public=include_non_public, rows=rows)
    )
    if document.get("__absent__"):
        return 404, {"detail": "No VEX available for this release", "error_code": ErrorCode.NOT_FOUND}

    content = json.dumps(document, indent=2)
    filename = _download_filename(release.product.name, release.name, ".vex.cdx.json")
    response = HttpResponse(content, content_type="application/json")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    # Attributed to the vendor workspace: "your release VEX was pulled" is the
    # value signal, and the consumer may well be anonymous (public Trust Center).
    capture_for_request(
        request,
        events.RELEASE_VEX_DOWNLOADED,
        {"release_id": str(release.id), "product_id": str(release.product_id)},
        workspace_key=release.product.team.key or "",
    )
    return response


def _release_cbom_document(release: Release, version: str, *, include_non_public: bool) -> dict[str, Any] | None:
    """The merged CBOM for a release, cached on the CBOMs it merges, or None when it has no CBOM.

    The merge fans out one S3 fetch per pinned CBOM and the endpoints serving it are
    open for public products. The key fingerprints the CBOMs this audience's build
    reads, so any change to that set, a component's visibility included, builds a
    fresh document. The audience is part of the key, so a member's full document
    never answers a caller who gets the public view.
    """
    from sbomify.apps.sboms.cbom import build_release_cbom, release_cbom_artifacts

    cbom_ids = release_cbom_artifacts(release, include_non_public=include_non_public).values_list("sbom_id", flat=True)
    fingerprint = hashlib.sha256(",".join(cbom_ids.order_by("sbom_id")).encode()).hexdigest()
    scope = "all" if include_non_public else "public"
    cache_key = f"release-cbom:{release.id}:{scope}:{version}:{fingerprint}"
    document = _cached_release_document(
        cache_key, lambda: build_release_cbom(release, spec_version=version, include_non_public=include_non_public)
    )
    return None if document.get("__absent__") else document


@router.get(
    "/releases/{release_id}/cbom/download",
    response={200: None, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse, 500: ErrorResponse},
    auth=None,
    tags=["Releases"],
)
@decorate_view(optional_token_auth)
def download_release_cbom(request: HttpRequest, release_id: str, version: str = Query("1.6")) -> Any:  # type: ignore[type-arg]
    """Download the merged CBOM (Cryptography BOM) for a release.

    Combines the newest CBOM of each component in the release into a single CycloneDX document, so a
    consumer pulls one crypto BOM per release. Gated exactly like the SBOM and VEX downloads: open
    for a public product, otherwise authenticated with release read access.

    ``version`` selects the output spec: "1.6" (default, 1.7-only vocabulary
    down-converted for consumer compatibility) or "1.7" (native).
    """
    if version not in ("1.6", "1.7"):
        return 400, {"detail": "version must be 1.6 or 1.7", "error_code": ErrorCode.BAD_REQUEST}
    try:
        release = Release.objects.select_related("product", "product__team").get(pk=release_id)
    except Release.DoesNotExist:
        return 404, {"detail": "Release not found", "error_code": ErrorCode.RELEASE_NOT_FOUND}

    if not release.product.is_public:
        if not request.user or not request.user.is_authenticated:
            return 403, {"detail": "Authentication required", "error_code": ErrorCode.UNAUTHORIZED}
        if not _can_read_release(request, release.product):
            return 403, {"detail": "Access denied", "error_code": ErrorCode.FORBIDDEN}

    include_non_public = bool(
        getattr(request, "user", None) and request.user.is_authenticated and _can_read_release(request, release.product)
    )
    document = _release_cbom_document(release, version, include_non_public=include_non_public)
    if document is None:
        return 404, {"detail": "No CBOM available for this release", "error_code": ErrorCode.NOT_FOUND}

    content = json.dumps(document, indent=2)
    filename = _download_filename(release.product.name, release.name, ".cbom.cdx.json")
    response = HttpResponse(content, content_type="application/json")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    capture_for_request(
        request,
        events.RELEASE_CBOM_DOWNLOADED,
        {"release_id": str(release.id), "product_id": str(release.product_id)},
        workspace_key=release.product.team.key or "",
    )
    return response


def _vdr_response(document: dict[str, Any], filename: str) -> HttpResponse:
    response = HttpResponse(json.dumps(document, indent=2), content_type="application/json")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    # Every vulnerability the workspace carries, the open ones included: keep it out of shared caches.
    response["Cache-Control"] = "private, no-store"
    return response


@router.get(
    "/releases/{release_id}/vdr/download",
    response={200: None, 404: ErrorResponse},
    tags=["Releases"],
)
def download_release_vdr(request: HttpRequest, release_id: str) -> Any:
    """Download a CycloneDX Vulnerability Disclosure Report (VDR) for a release.

    Lists every known vulnerability in the release's SBOMs, each read at the scan that covers this
    release, with its analysis from VEX and triage. A component whose scan has not run, failed or
    listed nothing is named in the metadata, and the list is then marked incomplete.

    Unlike the SBOM, VEX and CBOM downloads there is no public view: it names vulnerabilities still
    open. Readable by the workspace's internal roles and its CI bots, an OIDC bot only on products it
    publishes to. Anyone else gets the 404 a missing release gets.
    """
    from sbomify.apps.vulnerability_scanning.vdr import build_release_vdr

    release = Release.objects.select_related("product__team").filter(pk=release_id).first()
    if release is None or not _can_read_release(request, release.product):
        return 404, {"detail": "Release not found", "error_code": ErrorCode.RELEASE_NOT_FOUND}
    document = build_release_vdr(release)
    if document is None:
        return 404, {"detail": "This release has no SBOM to report on", "error_code": ErrorCode.NOT_FOUND}
    capture_for_request(
        request,
        events.VDR_DOWNLOADED,
        {"scope": "release", "release_id": str(release.id), "product_id": str(release.product_id)},
        workspace_key=release.product.team.key or "",
    )
    return _vdr_response(document, _download_filename(release.product.name, release.name, ".vdr.cdx.json"))


@router.get(
    "/components/{component_id}/vdr/download",
    response={200: None, 404: ErrorResponse},
    tags=["Components"],
)
def download_component_vdr(request: HttpRequest, component_id: str) -> Any:
    """Download a CycloneDX Vulnerability Disclosure Report (VDR) for a component's newest SBOM.

    Every known vulnerability with its analysis from VEX and triage, as the component's
    Vulnerabilities panel lists them. A scan that has not run, failed or listed nothing is named in
    the metadata, and the list is then marked incomplete. Readable by the workspace's internal roles;
    anyone else gets the 404 a missing component gets.
    """
    from sbomify.apps.vulnerability_scanning.vdr import build_component_vdr

    component = Component.objects.select_related("team").filter(pk=component_id).first()
    if component is None or not can(request, "component:read_internal", component):
        return 404, {"detail": "Component not found", "error_code": ErrorCode.COMPONENT_NOT_FOUND}
    document = build_component_vdr(component)
    if document is None:
        return 404, {"detail": "This component has no SBOM to report on", "error_code": ErrorCode.NOT_FOUND}
    capture_for_request(
        request,
        events.VDR_DOWNLOADED,
        {"scope": "component", "component_id": str(component.id)},
        workspace_key=component.team.key or "",
    )
    # The name is the component's alone; the helper joins it to an empty release name.
    return _vdr_response(document, _download_filename(component.name, "", ".vdr.cdx.json"))


# =============================================================================
# ARTIFACT MANAGEMENT ENDPOINTS
# =============================================================================


@router.get(
    "/releases/{release_id}/artifacts",
    response={200: PaginatedReleaseArtifactsResponse, 403: ErrorResponse, 404: ErrorResponse},
    auth=None,
    tags=["Releases"],
)
@decorate_view(optional_token_auth)
def list_release_artifacts(
    request: HttpRequest,
    release_id: str,
    mode: str = Query("available"),  # type: ignore[type-arg]
    page: int = Query(1),  # type: ignore[type-arg]
    page_size: int = Query(15),  # type: ignore[type-arg]
) -> Any:
    """
    List artifacts for a release.

    Mode can be 'existing' (artifacts in release) or 'available' (artifacts that can be added).
    """
    try:
        release = Release.objects.select_related("product").get(pk=release_id)
    except Release.DoesNotExist:
        return 404, {"detail": "Release not found", "error_code": ErrorCode.RELEASE_NOT_FOUND}

    # If product is public, allow unauthenticated access
    if not release.product.is_public:
        if not request.user or not request.user.is_authenticated:
            return 403, {"detail": "Authentication required", "error_code": ErrorCode.UNAUTHORIZED}

        if not _can_read_release(request, release.product):
            return 403, {"detail": "Access denied", "error_code": ErrorCode.FORBIDDEN}

    # The same rule as _build_release_response: to anyone who cannot manage the
    # release, a private component's artifact is not listed.
    can_manage = bool(
        getattr(request, "user", None)
        and request.user.is_authenticated
        and can(request, "release:manage", release.product)
    )

    if mode == "existing":
        # Return artifacts that are already in this release
        existing_artifacts_queryset = _listed_artifacts(release)
        if not can_manage:
            listable = (Component.Visibility.PUBLIC, Component.Visibility.GATED)
            existing_artifacts_queryset = existing_artifacts_queryset.filter(
                Q(sbom__component__visibility__in=listable) | Q(document__component__visibility__in=listable)
            )
        existing_artifacts_queryset = (
            # component is read for every row below, so it belongs in the join:
            # page_size=-1 turns a missing one into a query per artifact.
            existing_artifacts_queryset.select_related("sbom__component", "document__component").order_by("-created_at")
        )

        # Extract pagination parameters properly
        page_num = page if isinstance(page, int) else int(request.GET.get("page", 1))
        page_size_num = page_size if isinstance(page_size, int) else int(request.GET.get("page_size", 15))

        # Apply pagination
        paginated_artifacts, pagination_meta = _paginate_queryset(
            existing_artifacts_queryset, page_num, page_size_num, request=request
        )

        artifacts: Any = []
        for artifact in paginated_artifacts:
            if artifact.sbom:
                artifacts.append(
                    {
                        "id": str(artifact.id),
                        "sbom_id": str(artifact.sbom.id),
                        "artifact_type": "sbom",
                        "artifact_name": artifact.sbom.name,
                        "component_id": str(artifact.sbom.component.id),
                        "component_name": artifact.sbom.component.name,
                        "created_at": artifact.created_at.isoformat(),
                        "sbom_format": artifact.sbom.format,
                        "sbom_format_version": artifact.sbom.format_version,
                        "sbom_version": artifact.sbom.version or "",
                        "bom_type": artifact.sbom.bom_type,
                        "document_type": None,
                        "document_version": None,
                        "component_slug": get_component_public_slug(artifact.sbom.component, request),
                    }
                )
            elif artifact.document:
                artifacts.append(
                    {
                        "id": str(artifact.id),
                        "document_id": str(artifact.document.id),
                        "artifact_type": "document",
                        "artifact_name": artifact.document.name,
                        "component_id": str(artifact.document.component.id),
                        "component_name": artifact.document.component.name,
                        "created_at": artifact.created_at.isoformat(),
                        "sbom_format": None,
                        "sbom_version": None,
                        "document_type": artifact.document.document_type,
                        "document_version": artifact.document.version or "",
                        "component_slug": get_component_public_slug(artifact.document.component, request),
                    }
                )

        return {"items": artifacts, "pagination": pagination_meta}

    else:  # mode == "available" (default)
        # The release editor's picker lists every artifact the product's
        # components hold, so it answers only someone who can edit the release.
        if not can_manage:
            return 403, {"detail": "You don't have permission to edit this release", "error_code": ErrorCode.FORBIDDEN}

        # Return artifacts that can be added to this release (existing logic)
        from sbomify.apps.documents.models import Document
        from sbomify.apps.sboms.models import SBOM

        product_components = (
            Component.objects.filter(products=release.product, team_id=release.product.team_id)
            .order_by("id")
            .distinct()
        )

        # Get existing artifacts in this release to exclude them
        existing_sbom_ids = set(
            ReleaseArtifact.objects.filter(release=release, sbom__isnull=False).values_list("sbom_id", flat=True)
        )
        existing_document_ids = set(
            ReleaseArtifact.objects.filter(release=release, document__isnull=False).values_list(
                "document_id", flat=True
            )
        )

        available_sboms = SBOM.objects.filter(component__in=product_components).exclude(id__in=existing_sbom_ids)
        available_documents = Document.objects.filter(component__in=product_components).exclude(
            id__in=existing_document_ids
        )

        # Both kinds as one list of ids, most recent first and an SBOM before a
        # document of the same moment. The database pages it, so only the rows
        # of the page asked for are read.
        available: Any = (
            available_sboms.order_by()
            .annotate(kind=Value("sbom"))
            .values_list("kind", "id", "created_at")
            .union(
                available_documents.order_by().annotate(kind=Value("document")).values_list("kind", "id", "created_at"),
                all=True,
            )
            .order_by("-created_at", "-kind", "id")
        )
        total_items = available.count()

        # Extract pagination parameters properly
        page_num = page if isinstance(page, int) else int(request.GET.get("page", 1))
        page_size_num = page_size if isinstance(page_size, int) else int(request.GET.get("page_size", 15))

        page_num = max(1, page_num)  # Ensure page is at least 1
        if page_size_num == -1:
            # Same contract as _paginate_queryset, which the existing-mode branch
            # uses: -1 means every row, on page 1, in one page. Clamping it to 1
            # here would hand the caller a single artifact and call it the whole
            # list, and leaving page_num alone would report page 2 of 1.
            page_num = 1
            page_size_num = total_items
        else:
            page_size_num = min(max(1, page_size_num), 100)  # Ensure page_size is between 1 and 100
        start_index = (page_num - 1) * page_size_num
        # A page past the end is empty, and its offset may be more than the database can count to.
        rows = available[start_index : start_index + page_size_num] if start_index < total_items else []
        on_page = [(kind, pk) for kind, pk, _ in rows]

        listed = ("name", "version", "created_at", "component", "component__name")
        sboms = (
            SBOM.objects.select_related("component")
            .only("format", "format_version", "bom_type", *listed)
            .in_bulk([pk for kind, pk in on_page if kind == "sbom"])
        )
        documents = (
            Document.objects.select_related("component")
            .only("document_type", *listed)
            .in_bulk([pk for kind, pk in on_page if kind == "document"])
        )

        available_artifacts: list[dict[str, Any]] = []
        for kind, pk in on_page:
            if kind == "sbom" and (sbom := sboms.get(pk)):
                available_artifacts.append(
                    {
                        "id": str(sbom.id),
                        "artifact_type": "sbom",
                        "name": sbom.name,
                        "component": {
                            "id": str(sbom.component.id),
                            "name": sbom.component.name,
                        },
                        "format": sbom.format,
                        "format_version": sbom.format_version,
                        "version": sbom.version or "",
                        "bom_type": sbom.bom_type,
                        "created_at": sbom.created_at.isoformat(),
                    }
                )
            elif kind == "document" and (document := documents.get(pk)):
                available_artifacts.append(
                    {
                        "id": str(document.id),
                        "artifact_type": "document",
                        "name": document.name,
                        "component": {
                            "id": str(document.component.id),
                            "name": document.component.name,
                        },
                        "document_type": document.document_type,
                        "version": document.version or "",
                        "created_at": document.created_at.isoformat(),
                    }
                )

        # Create pagination metadata
        from sbomify.apps.core.schemas import PaginationMeta

        # page_size_num is 0 only when -1 met an empty list, and _paginate_queryset
        # calls that one page, not zero.
        total_pages = (total_items + page_size_num - 1) // page_size_num if page_size_num else 1

        pagination_meta = PaginationMeta(
            total=total_items,
            page=page_num,
            page_size=page_size_num,
            total_pages=total_pages,
            has_previous=page_num > 1,
            has_next=page_num < total_pages,
        )

        return {"items": available_artifacts, "pagination": pagination_meta}


@router.post(
    "/releases/{release_id}/artifacts",
    response={
        201: ReleaseArtifactAddResponseSchema,
        400: ErrorResponse,
        403: ErrorResponse,
        404: ErrorResponse,
        409: ErrorResponse,
        500: ErrorResponse,
    },
    auth=None,
    tags=["Releases"],
)
@decorate_view(optional_token_auth)
def add_artifacts_to_release(request: HttpRequest, release_id: str, payload: ReleaseArtifactCreateSchema) -> Any:
    """Add artifacts to a release."""
    release = _release_to_tag(request, release_id)
    if isinstance(release, tuple):
        return release

    from sbomify.apps.core.utils import add_artifact_to_release

    # Handle SBOM
    if payload.sbom_id:
        from sbomify.apps.sboms.models import SBOM

        try:
            sbom = SBOM.objects.get(pk=payload.sbom_id)
            if str(sbom.component.team_id) != str(release.product.team_id):
                return 403, {"detail": "Access denied", "error_code": ErrorCode.FORBIDDEN}

            from sbomify.apps.oidc.permissions import is_authorised_for_component

            if not is_authorised_for_component(request, sbom.component):
                return 403, {"detail": "Access denied", "error_code": ErrorCode.FORBIDDEN}

            result = add_artifact_to_release(release, sbom=sbom, allow_replacement=payload.replace)
            if result.get("error"):
                # Return 409 Conflict if artifact already exists (RESTful standard)
                if result.get("already_exists"):
                    return 409, {
                        "detail": "Artifact already in this release",
                        "error_code": ErrorCode.DUPLICATE_ARTIFACT,
                    }
                return 400, {"detail": result["error"], "error_code": ErrorCode.BAD_REQUEST}
            artifact = result["artifact"]
            created = {
                "id": str(artifact.id),
                "artifact_type": "sbom",
                "artifact_name": artifact.sbom.name,
                "component_id": str(artifact.sbom.component.id),
                "component_name": artifact.sbom.component.name,
                "created_at": artifact.created_at.isoformat(),
                "sbom_format": artifact.sbom.format,
                "sbom_format_version": artifact.sbom.format_version,
                "sbom_version": artifact.sbom.version or "",
                "document_type": None,
                "document_version": None,
                "component_slug": get_component_public_slug(artifact.sbom.component, request),
                "replaced": result["replaced"],
                "replaced_artifact_name": (result.get("replaced_info") or {}).get("replaced_sbom"),
            }
        except SBOM.DoesNotExist:
            return 404, {"detail": "SBOM not found", "error_code": ErrorCode.NOT_FOUND}
        except Exception:
            log.exception("Error processing SBOM")
            return 500, {"detail": "Error processing SBOM", "error_code": ErrorCode.INTERNAL_ERROR}

        # Outside the try on purpose: the row is committed by here, and letting a
        # broadcast failure fall into the handler above would report a successful
        # pin as a 400.
        _broadcast_release_updated(release)
        return 201, created

    # Handle Document
    if payload.document_id:
        from sbomify.apps.documents.models import Document

        try:
            document = Document.objects.get(pk=payload.document_id)
            if str(document.component.team_id) != str(release.product.team_id):
                return 403, {"detail": "Access denied", "error_code": ErrorCode.FORBIDDEN}

            from sbomify.apps.oidc.permissions import is_authorised_for_component

            if not is_authorised_for_component(request, document.component):
                return 403, {"detail": "Access denied", "error_code": ErrorCode.FORBIDDEN}

            result = add_artifact_to_release(release, document=document, allow_replacement=payload.replace)
            if result.get("error"):
                # Return 409 Conflict if artifact already exists (RESTful standard)
                if result.get("already_exists"):
                    return 409, {
                        "detail": "Artifact already in this release",
                        "error_code": ErrorCode.DUPLICATE_ARTIFACT,
                    }
                return 400, {"detail": result["error"], "error_code": ErrorCode.BAD_REQUEST}
            artifact = result["artifact"]
            created = {
                "id": str(artifact.id),
                "artifact_type": "document",
                "artifact_name": artifact.document.name,
                "component_id": str(artifact.document.component.id),
                "component_name": artifact.document.component.name,
                "created_at": artifact.created_at.isoformat(),
                "sbom_format": None,
                "sbom_version": None,
                "document_type": artifact.document.document_type,
                "document_version": artifact.document.version or "",
                "component_slug": get_component_public_slug(artifact.document.component, request),
                "replaced": result["replaced"],
                "replaced_artifact_name": (result.get("replaced_info") or {}).get("replaced_document"),
            }
        except Document.DoesNotExist:
            return 404, {"detail": "Document not found", "error_code": ErrorCode.NOT_FOUND}
        except Exception:
            log.exception("Error processing document")
            return 500, {"detail": "Error processing document", "error_code": ErrorCode.INTERNAL_ERROR}

        # Outside the try on purpose: the row is committed by here, and letting a
        # broadcast failure fall into the handler above would report a successful
        # pin as a 400.
        _broadcast_release_updated(release)
        return 201, created

    return 400, {"detail": "Either sbom_id or document_id must be provided", "error_code": ErrorCode.BAD_REQUEST}


def _release_to_tag(request: HttpRequest, release_id: str) -> Release | tuple[int, dict[str, Any]]:
    """The release, if this caller may add artifacts to it, else the refusal."""
    try:
        release = Release.objects.select_related("product").get(pk=release_id)
    except Release.DoesNotExist:
        return 404, {"detail": "Release not found", "error_code": ErrorCode.RELEASE_NOT_FOUND}

    if not can(request, "release:tag", release.product):
        return 403, {
            "detail": "You do not have permission to add artifacts to this release",
            "error_code": ErrorCode.FORBIDDEN,
        }

    # Confine an OIDC bot to releases of products that contain its bound component: the rule and
    # the per-cause wording create_release uses. Fail closed for an orphan bot with no binding.
    from sbomify.apps.oidc.permissions import bound_component_id_for_request, is_authorised_for_product

    if not is_authorised_for_product(request, release.product):
        bound_component_id = bound_component_id_for_request(request)
        if bound_component_id is None:
            return 403, {
                "detail": (
                    "This OIDC token has no component binding, so it cannot add artifacts to releases. "
                    "Re-create the trusted-publishing binding for the component."
                ),
                "error_code": ErrorCode.FORBIDDEN,
            }
        return 403, {
            "detail": (
                f"Component {bound_component_id} is not part of product {release.product_id}, so this "
                "OIDC token cannot add artifacts to its releases. Add the component to the product, "
                "then retry."
            ),
            "error_code": ErrorCode.FORBIDDEN,
        }

    # Prevent adding artifacts to latest releases
    if release.is_latest:
        return 400, {
            "detail": "Cannot add artifacts to 'latest' release",
            "error_code": ErrorCode.RELEASE_MODIFICATION_NOT_ALLOWED,
        }

    return release


@router.post(
    "/releases/{release_id}/artifacts/bulk",
    response={
        200: ReleaseArtifactsAddResponseSchema,
        400: ErrorResponse,
        403: ErrorResponse,
        404: ErrorResponse,
    },
    auth=None,
    # Replaces the global list, so both of its throttles are named again.
    throttle=[AccessTokenRateThrottle(), AccessTokenHeavyRateThrottle(), AnonymousIPRateThrottle()],
    tags=["Releases"],
)
@decorate_view(optional_token_auth)
def add_many_artifacts_to_release(request: HttpRequest, release_id: str, payload: ReleaseArtifactsAddSchema) -> Any:
    """Add several artifacts to a release: SBOMs, documents and remote artifacts, by id.

    Each one is added as it would be on its own, in the order sent, so what
    cannot be added does not hold back the rest. The answer lists the ids added,
    and the others with the reason.
    """
    release = _release_to_tag(request, release_id)
    if isinstance(release, tuple):
        return release

    from sbomify.apps.tea.subscriptions_api import PinIn, add_pin

    each: list[tuple[str, Callable[..., Any], Any]] = [
        *((pk, add_artifacts_to_release, ReleaseArtifactCreateSchema(sbom_id=pk)) for pk in payload.sbom_ids),
        *((pk, add_artifacts_to_release, ReleaseArtifactCreateSchema(document_id=pk)) for pk in payload.document_ids),
        *((pk, add_pin, PinIn(remote_artifact_id=pk)) for pk in payload.remote_artifact_ids),
    ]
    added: list[str] = []
    errors: list[dict[str, Any]] = []
    for pk, add, artifact in each:
        try:
            status_code, answer = add(request, release_id, artifact)
        except Exception:
            # The ones before it are in the release by now, so the caller still gets the answer that says so.
            log.exception(f"Error adding an artifact to release {release_id}")
            status_code = 500
            answer = {"detail": "Error processing artifact", "error_code": ErrorCode.INTERNAL_ERROR}
        if status_code == 201:
            added.append(pk)
        else:
            errors.append({"id": pk, "detail": answer["detail"], "error_code": answer.get("error_code")})
    return 200, {"added": added, "errors": errors}


@router.delete(
    "/releases/{release_id}/artifacts/{artifact_id}",
    response={204: None, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse},
    auth=None,
    tags=["Releases"],
)
@decorate_view(optional_token_auth)
def remove_artifact_from_release(request: HttpRequest, release_id: str, artifact_id: str) -> Any:
    """Remove an artifact from a release."""
    try:
        release = Release.objects.select_related("product").get(pk=release_id)
    except Release.DoesNotExist:
        return 404, {"detail": "Release not found", "error_code": ErrorCode.RELEASE_NOT_FOUND}

    try:
        artifact = ReleaseArtifact.objects.get(pk=artifact_id, release=release)
    except ReleaseArtifact.DoesNotExist:
        return 404, {"detail": "Artifact not found", "error_code": ErrorCode.NOT_FOUND}

    if not can(request, "release:manage", release.product):
        return 403, {
            "detail": "You don't have permission to manage this release's artifacts",
            "error_code": ErrorCode.FORBIDDEN,
        }

    # Prevent removing artifacts from latest releases
    if release.is_latest:
        return 400, {
            "detail": "Cannot remove artifacts from 'latest' release",
            "error_code": ErrorCode.RELEASE_MODIFICATION_NOT_ALLOWED,
        }

    artifact.delete()
    _broadcast_release_updated(release)
    return 204, None


# =============================================================================
# LINKED RELEASES - A RELEASE THAT SHIPS WITH ANOTHER PRODUCT'S RELEASE
# =============================================================================


def _release_link_response(link: Any) -> dict[str, Any]:
    linked = link.linked_release
    return {
        "id": str(linked.id),
        "name": linked.name,
        "version": linked.version,
        "product_id": str(linked.product_id),
        "product_name": linked.product.name,
        "is_prerelease": linked.is_prerelease,
        "linked_at": link.created_at,
    }


_LINK_ERROR_CODES = {
    400: ErrorCode.BAD_REQUEST,
    403: ErrorCode.FORBIDDEN,
    404: ErrorCode.NOT_FOUND,
    409: ErrorCode.CONFLICT,
}


@router.get(
    "/releases/{release_id}/links",
    response={200: list[ReleaseLinkSchema], 403: ErrorResponse, 404: ErrorResponse},
    auth=None,
    tags=["Releases"],
)
@decorate_view(optional_token_auth)
def list_release_links(request: HttpRequest, release_id: str) -> Any:
    """List the releases of other products this release links to."""
    from sbomify.apps.core.services.release_links import release_links

    try:
        release = Release.objects.select_related("product").get(pk=release_id)
    except Release.DoesNotExist:
        return 404, {"detail": "Release not found", "error_code": ErrorCode.RELEASE_NOT_FOUND}

    signed_in = bool(getattr(request, "user", None) and request.user.is_authenticated)
    if not release.product.is_public and not (signed_in and _can_read_release(request, release.product)):
        return 403, {"detail": "Access denied", "error_code": ErrorCode.FORBIDDEN}

    # A reader from outside the workspace, on a public product, sees links to public products only.
    include_private = signed_in and _can_read_release(request, release.product)
    return 200, [_release_link_response(link) for link in release_links(release, include_private=include_private)]


@router.post(
    "/releases/{release_id}/links",
    response={
        201: ReleaseLinkSchema,
        400: ErrorResponse,
        403: ErrorResponse,
        404: ErrorResponse,
        409: ErrorResponse,
    },
    auth=None,
    tags=["Releases"],
)
@decorate_view(optional_token_auth)
def link_release_to_release(request: HttpRequest, release_id: str, payload: ReleaseLinkCreateSchema) -> Any:
    """Link a release of another product, by its id or by product and version.

    The linked release is listed with this one, and its SBOMs are included in this
    release's aggregate SBOM. Linking does not move or copy any artifact.
    """
    from sbomify.apps.core.services.release_links import find_release, link_release

    try:
        release = Release.objects.select_related("product").get(pk=release_id)
    except Release.DoesNotExist:
        return 404, {"detail": "Release not found", "error_code": ErrorCode.RELEASE_NOT_FOUND}

    if not can(request, "release:tag", release.product):
        return 403, {
            "detail": "You do not have permission to link releases to this release",
            "error_code": ErrorCode.FORBIDDEN,
        }

    # An OIDC bot may link from the releases it may tag, the products holding its
    # component. The linked product does not have to hold it: that is the point.
    from sbomify.apps.oidc.permissions import is_authorised_for_product

    if not is_authorised_for_product(request, release.product):
        return 403, {
            "detail": "This OIDC token cannot change releases of a product its component is not part of",
            "error_code": ErrorCode.FORBIDDEN,
        }

    linked = find_release(
        release.product.team_id,
        release_id=payload.release_id,
        product_id=payload.product_id,
        version=payload.version,
    )
    if linked is None:
        return 404, {"detail": "Release to link not found", "error_code": ErrorCode.RELEASE_NOT_FOUND}

    result = link_release(release, linked)
    if not result.ok:
        status = result.status_code or 400
        return status, {"detail": result.error, "error_code": _LINK_ERROR_CODES.get(status, ErrorCode.BAD_REQUEST)}

    _broadcast_release_updated(release)
    _broadcast_linked_releases_updated(linked)
    return 201, _release_link_response(result.value)


@router.delete(
    "/releases/{release_id}/links/{linked_release_id}",
    response={204: None, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse},
    auth=None,
    tags=["Releases"],
)
@decorate_view(optional_token_auth)
def unlink_release_from_release(request: HttpRequest, release_id: str, linked_release_id: str) -> Any:
    """Remove a linked release."""
    from sbomify.apps.core.services.release_links import unlink_release

    try:
        release = Release.objects.select_related("product").get(pk=release_id)
    except Release.DoesNotExist:
        return 404, {"detail": "Release not found", "error_code": ErrorCode.RELEASE_NOT_FOUND}

    if not can(request, "release:manage", release.product):
        return 403, {
            "detail": "You don't have permission to manage this release's links",
            "error_code": ErrorCode.FORBIDDEN,
        }

    result = unlink_release(release, linked_release_id)
    if not result.ok:
        status = result.status_code or 400
        return status, {"detail": result.error, "error_code": _LINK_ERROR_CODES.get(status, ErrorCode.BAD_REQUEST)}

    # The link's own delete tells the linked release and every release it kept monitored.
    _broadcast_release_updated(release)
    return 204, None


# =============================================================================
# REVERSE LOOKUP ENDPOINTS - WHAT RELEASES CONTAIN THESE ARTIFACTS
# =============================================================================


@router.get(
    "/documents/{document_id}/releases",
    response={200: PaginatedDocumentReleasesResponse, 403: ErrorResponse, 404: ErrorResponse},
    auth=None,
    tags=["Releases"],
)
@decorate_view(optional_token_auth)
def list_document_releases(
    request: HttpRequest,
    document_id: str,
    page: int = Query(1),  # type: ignore[type-arg]
    page_size: int = Query(15),  # type: ignore[type-arg]
) -> Any:
    """List all releases that contain this document."""
    from sbomify.apps.documents.models import Document

    try:
        document = Document.objects.select_related("component").get(pk=document_id)
    except Document.DoesNotExist:
        return 404, {"detail": "Document not found", "error_code": ErrorCode.NOT_FOUND}

    # If component allows public access (public or gated), allow unauthenticated access
    if not document.component.public_access_allowed:
        if not request.user or not request.user.is_authenticated:
            return 403, {"detail": "Authentication required", "error_code": ErrorCode.UNAUTHORIZED}

        if not can(request, "document:read", document.component):
            return 403, {"detail": "Access denied", "error_code": ErrorCode.FORBIDDEN}

    # One disclosure policy across every "which releases contain this artifact"
    # endpoint: if the caller cannot see the product, they do not see its releases
    # at all. Blanking product_id/product_name was not enough — release names and
    # descriptions routinely carry the product codename, so the identity stayed
    # reconstructible, and a UI building a link from an empty product_id rendered
    # a broken href. Filtered before pagination so the counts describe rows the
    # caller can actually receive.
    has_workspace_access = can(request, "release:read", document.component).allowed

    # Get all releases containing this document
    release_artifacts_queryset = (
        ReleaseArtifact.objects.filter(document=document)
        .select_related("release", "release__product")
        .order_by("-release__released_at", "-release__created_at")
    )
    if not has_workspace_access:
        release_artifacts_queryset = release_artifacts_queryset.filter(release__product__is_public=True)

    # Apply pagination
    paginated_artifacts, pagination_meta = _paginate_queryset(
        release_artifacts_queryset, page, page_size, request=request
    )

    items = []
    for artifact in paginated_artifacts:
        product = artifact.release.product
        items.append(
            {
                "id": str(artifact.release.id),
                "name": artifact.release.name,
                "description": artifact.release.description,
                "is_prerelease": artifact.release.is_prerelease,
                "is_latest": artifact.release.is_latest,
                "product_id": str(product.id),
                "product_name": product.name,
                "is_public": product.is_public,
            }
        )

    return {"items": items, "pagination": pagination_meta}


@router.post(
    "/documents/{document_id}/releases",
    response={201: DocumentReleaseTaggingResponseSchema, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse},
    tags=["Releases"],
)
def add_document_to_releases(request: HttpRequest, document_id: str, payload: DocumentReleaseTaggingSchema) -> Any:
    """Add a document to multiple releases."""
    from sbomify.apps.documents.models import Document

    try:
        document = Document.objects.select_related("component").get(pk=document_id)
    except Document.DoesNotExist:
        return 404, {"detail": "Document not found", "error_code": ErrorCode.NOT_FOUND}

    if not can(request, "document:manage", document.component):
        return 403, {
            "detail": "You don't have permission to manage this document's releases",
            "error_code": ErrorCode.FORBIDDEN,
        }

    from sbomify.apps.core.utils import add_artifact_to_release

    created_artifacts = []
    replaced_artifacts = []
    errors = []

    for release_id in payload.release_ids:
        try:
            release = Release.objects.select_related("product__team").get(pk=release_id)

            # Verify release belongs to same team as the document's component
            if str(release.product.team_id) != str(document.component.team_id):
                errors.append("Access denied")
                continue

            # Prevent adding to latest releases
            if release.is_latest:
                errors.append(f"Cannot add document to 'latest' release {release.name}")
                continue

            result = add_artifact_to_release(release, document=document, allow_replacement=True)
            if result["created"]:
                created_artifacts.append(result["artifact"])
                _broadcast_release_updated(release)
            elif result["replaced"]:
                replaced_artifacts.append(result)
                _broadcast_release_updated(release)
            else:
                errors.append(f"Document already exists in release {release.name}")

        except Release.DoesNotExist:
            errors.append(f"Release {release_id} not found")
        except Exception:
            log.exception("Error adding document %s to release %s", document_id, release_id)
            errors.append(f"Error adding to release {release_id}")

    if not created_artifacts and not replaced_artifacts:
        return 400, {"detail": "No artifacts were created or replaced", "error_code": ErrorCode.BAD_REQUEST}

    return 201, {
        "created_artifacts": [
            {
                "artifact_id": str(artifact.id),
                "release_id": str(artifact.release.id),
                "release_name": artifact.release.name,
                "product_id": str(artifact.release.product.id),
                "product_name": artifact.release.product.name,
                "created_at": artifact.created_at,
            }
            for artifact in created_artifacts
        ],
        "replaced_artifacts": [
            {
                "artifact_id": str(result["artifact"].id),
                "release_id": str(result["artifact"].release.id),
                "release_name": result["artifact"].release.name,
                "product_id": str(result["artifact"].release.product.id),
                "product_name": result["artifact"].release.product.name,
                "created_at": result["artifact"].created_at,
                "replaced_document": result["replaced_info"]["replaced_document"]
                if result.get("replaced_info")
                else None,
            }
            for result in replaced_artifacts
        ],
        "errors": errors,
    }


@router.delete(
    "/documents/{document_id}/releases/{release_id}",
    response={204: None, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse},
    tags=["Releases"],
)
def remove_document_from_release(request: HttpRequest, document_id: str, release_id: str) -> Any:
    """Remove a document from a specific release."""
    from sbomify.apps.documents.models import Document

    try:
        document = Document.objects.select_related("component").get(pk=document_id)
    except Document.DoesNotExist:
        return 404, {"detail": "Document not found", "error_code": ErrorCode.NOT_FOUND}

    try:
        release = Release.objects.select_related("product__team").get(pk=release_id)
    except Release.DoesNotExist:
        return 404, {"detail": "Release not found", "error_code": ErrorCode.RELEASE_NOT_FOUND}

    if not can(request, "document:manage", document.component):
        return 403, {
            "detail": "You don't have permission to manage this document's releases",
            "error_code": ErrorCode.FORBIDDEN,
        }

    # Prevent removing from latest releases
    if release.is_latest:
        return 400, {
            "detail": "Cannot remove document from 'latest' release",
            "error_code": ErrorCode.RELEASE_MODIFICATION_NOT_ALLOWED,
        }

    try:
        artifact = ReleaseArtifact.objects.get(release=release, document=document)
        artifact.delete()
        _broadcast_release_updated(release)
        return 204, None
    except ReleaseArtifact.DoesNotExist:
        return 404, {"detail": "Document not in this release"}


@router.get(
    "/sboms/{sbom_id}/releases",
    response={200: PaginatedSBOMReleasesResponse, 403: ErrorResponse, 404: ErrorResponse},
    auth=None,
    tags=["Releases"],
)
@decorate_view(optional_token_auth)
def list_sbom_releases(request: HttpRequest, sbom_id: str, page: int = Query(1), page_size: int = Query(15)) -> Any:  # type: ignore[type-arg]
    """List all releases that contain this SBOM."""
    from sbomify.apps.sboms.models import SBOM

    try:
        sbom = SBOM.objects.select_related("component").get(pk=sbom_id)
    except SBOM.DoesNotExist:
        return 404, {"detail": "SBOM not found", "error_code": ErrorCode.NOT_FOUND}

    # If component allows public access (PUBLIC or GATED), allow unauthenticated access
    # Gated components are publicly viewable but downloads require access
    if not sbom.component.public_access_allowed:
        if not request.user or not request.user.is_authenticated:
            return 403, {"detail": "Authentication required", "error_code": ErrorCode.UNAUTHORIZED}

        # PRIVATE component: internal members only. This is a role check, not
        # the gated/NDA path — public and gated components already returned
        # above via public_access_allowed. Guests hold no read tier, so they
        # are denied here and reach gated content through that earlier branch.
        if not can(request, "sbom:read", sbom.component):
            return 403, {"detail": "Access denied", "error_code": ErrorCode.FORBIDDEN}

    # Same disclosure policy as the sibling release listings: a caller who cannot
    # see the product does not see its releases at all. Filtered before pagination
    # so the counts describe rows the caller can actually receive.
    has_workspace_access = can(request, "release:read", sbom.component).allowed

    # Get all releases containing this SBOM
    release_artifacts_queryset = (
        ReleaseArtifact.objects.filter(sbom=sbom)
        .select_related("release", "release__product")
        .order_by("-release__released_at", "-release__created_at")
    )
    if not has_workspace_access:
        release_artifacts_queryset = release_artifacts_queryset.filter(release__product__is_public=True)

    # Apply pagination
    paginated_artifacts, pagination_meta = _paginate_queryset(
        release_artifacts_queryset, page, page_size, request=request
    )

    items = []
    for artifact in paginated_artifacts:
        product = artifact.release.product
        items.append(
            {
                "id": str(artifact.release.id),
                "name": artifact.release.name,
                "description": artifact.release.description,
                "is_prerelease": artifact.release.is_prerelease,
                "is_latest": artifact.release.is_latest,
                "product_id": str(product.id),
                "product_name": product.name,
                "is_public": product.is_public,
            }
        )

    return {"items": items, "pagination": pagination_meta}


@router.post(
    "/sboms/{sbom_id}/releases",
    response={201: SBOMReleaseTaggingResponseSchema, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse},
    tags=["Releases"],
)
def add_sbom_to_releases(request: HttpRequest, sbom_id: str, payload: SBOMReleaseTaggingSchema) -> Any:
    """Add an SBOM to multiple releases."""
    from sbomify.apps.sboms.models import SBOM

    try:
        sbom = SBOM.objects.select_related("component").get(pk=sbom_id)
    except SBOM.DoesNotExist:
        return 404, {"detail": "SBOM not found", "error_code": ErrorCode.NOT_FOUND}

    if not can(request, "sbom:manage", sbom.component):
        return 403, {
            "detail": "You don't have permission to manage this SBOM's releases",
            "error_code": ErrorCode.FORBIDDEN,
        }

    from sbomify.apps.core.utils import add_artifact_to_release

    created_artifacts = []
    replaced_artifacts = []
    errors = []

    for release_id in payload.release_ids:
        try:
            release = Release.objects.select_related("product__team").get(pk=release_id)

            # Verify release belongs to same team as the SBOM's component
            if str(release.product.team_id) != str(sbom.component.team_id):
                errors.append("Access denied")
                continue

            # Prevent adding to latest releases
            if release.is_latest:
                errors.append(f"Cannot add SBOM to 'latest' release {release.name}")
                continue

            result = add_artifact_to_release(release, sbom=sbom, allow_replacement=True)
            if result["created"]:
                created_artifacts.append(result["artifact"])
                _broadcast_release_updated(release)
            elif result["replaced"]:
                replaced_artifacts.append(result)
                _broadcast_release_updated(release)
            else:
                errors.append(f"SBOM already exists in release {release.name}")

        except Release.DoesNotExist:
            errors.append(f"Release {release_id} not found")
        except Exception:
            log.exception("Error adding SBOM %s to release %s", sbom_id, release_id)
            errors.append(f"Error adding to release {release_id}")

    if not created_artifacts and not replaced_artifacts:
        return 400, {"detail": "No artifacts were created or replaced", "error_code": ErrorCode.BAD_REQUEST}

    return 201, {
        "created_artifacts": [
            {
                "artifact_id": str(artifact.id),
                "release_id": str(artifact.release.id),
                "release_name": artifact.release.name,
                "product_id": str(artifact.release.product.id),
                "product_name": artifact.release.product.name,
                "created_at": artifact.created_at,
            }
            for artifact in created_artifacts
        ],
        "replaced_artifacts": [
            {
                "artifact_id": str(result["artifact"].id),
                "release_id": str(result["artifact"].release.id),
                "release_name": result["artifact"].release.name,
                "product_id": str(result["artifact"].release.product.id),
                "product_name": result["artifact"].release.product.name,
                "created_at": result["artifact"].created_at,
                "replaced_sbom": result["replaced_info"]["replaced_sbom"] if result.get("replaced_info") else None,
            }
            for result in replaced_artifacts
        ],
        "errors": errors,
    }


@router.delete(
    "/sboms/{sbom_id}/releases/{release_id}",
    response={204: None, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse},
    tags=["Releases"],
)
def remove_sbom_from_release(request: HttpRequest, sbom_id: str, release_id: str) -> Any:
    """Remove an SBOM from a specific release."""
    from sbomify.apps.sboms.models import SBOM

    try:
        sbom = SBOM.objects.select_related("component").get(pk=sbom_id)
    except SBOM.DoesNotExist:
        return 404, {"detail": "SBOM not found", "error_code": ErrorCode.NOT_FOUND}

    try:
        release = Release.objects.select_related("product__team").get(pk=release_id)
    except Release.DoesNotExist:
        return 404, {"detail": "Release not found", "error_code": ErrorCode.RELEASE_NOT_FOUND}

    if not can(request, "sbom:manage", sbom.component):
        return 403, {
            "detail": "You don't have permission to manage this SBOM's releases",
            "error_code": ErrorCode.FORBIDDEN,
        }

    # Verify release belongs to same team as the SBOM's component
    if str(release.product.team_id) != str(sbom.component.team_id):
        return 403, {"detail": "Access denied", "error_code": ErrorCode.FORBIDDEN}

    # Prevent removing from latest releases
    if release.is_latest:
        return 400, {
            "detail": "Cannot remove SBOM from automatically managed release",
            "error_code": ErrorCode.RELEASE_MODIFICATION_NOT_ALLOWED,
        }

    try:
        artifact = ReleaseArtifact.objects.get(release=release, sbom=sbom)
        artifact.delete()
        _broadcast_release_updated(release)
        return 204, None
    except ReleaseArtifact.DoesNotExist:
        return 404, {"detail": "SBOM not in this release"}


@router.get(
    "/components/{component_id}/sboms",
    response={
        200: PaginatedSBOMsResponse,
        400: ErrorResponse,
        403: ErrorResponse,
        404: ErrorResponse,
        500: ErrorResponse,
        503: ErrorResponse,
    },
    auth=None,
    tags=["Components"],
)
@decorate_view(optional_token_auth)
def list_component_sboms(
    request: HttpRequest,
    component_id: str,
    page: int = Query(1),  # type: ignore[type-arg]
    page_size: int = Query(15),  # type: ignore[type-arg]
    include_all_types: bool = Query(False),  # type: ignore[type-arg]
    version: str | None = None,
    format: str | None = None,
) -> Any:
    """List a component's artifacts with pagination.

    SBOMs only by default; ``include_all_types`` also returns VEX, CBOM and any
    other bom types so the merged "Artifacts & security" table can list them.

    Optional `version` and `format` query parameters narrow the result to
    exact matches (no prefix or fuzzy matching — 'v1.2.3' and '1.2.3' are
    distinct versions). Filters are applied before pagination, so a filtered
    miss returns an empty first page and a hit returns the newest match first.
    Omitting both parameters returns the full, unfiltered listing.
    """
    return component_sboms_page(request, component_id, page, page_size, include_all_types, version, format)


def component_sboms_page(
    request: HttpRequest,
    component_id: str,
    page: int,
    page_size: int,
    include_all_types: bool,
    version: str | None = None,
    format: str | None = None,
    *,
    only: Q | None = None,
) -> Any:
    """What ``list_component_sboms`` answers, for our own pages too.

    ``only`` narrows it to the rows a page shows. It is not a parameter of the
    endpoint, where it would become part of the API.
    """
    try:
        component = Component.objects.get(pk=component_id)
    except Component.DoesNotExist:
        return 404, {"detail": "Component not found", "error_code": ErrorCode.NOT_FOUND}
    except (DatabaseError, OperationalError) as db_err:
        # Handle database connection errors gracefully
        error_msg = str(db_err).lower()
        connection_indicators = [
            "server closed the connection unexpectedly",
            "connection terminated",
            "connection reset by peer",
            "could not connect to server",
            "connection refused",
            "connection timed out",
            "network is unreachable",
        ]

        is_connection_error = any(indicator in error_msg for indicator in connection_indicators)

        if is_connection_error:
            log.warning(f"Database connection error fetching component {component_id}: {db_err}")
            return 503, {
                "detail": "Service temporarily unavailable due to database connection issues",
                "error_code": ErrorCode.SERVICE_UNAVAILABLE,
            }
        else:
            log.error(f"Database error fetching component {component_id}: {db_err}")
            return 500, {"detail": "Database error occurred", "error_code": ErrorCode.INTERNAL_ERROR}

    # If component allows public access (PUBLIC or GATED), allow unauthenticated access
    # Gated components are publicly viewable but downloads require access
    if component.public_access_allowed:
        pass
    else:
        # For private components, require authentication and team access
        if not request.user or not request.user.is_authenticated:
            return 403, {"detail": "Authentication required for private items", "error_code": ErrorCode.UNAUTHORIZED}

        # PRIVATE component: internal members only. This is a role check, not
        # the gated/NDA path — public and gated components already returned
        # above via public_access_allowed. Guests hold no read tier, so they
        # are denied here and reach gated content through that earlier branch.
        if not can(request, "component:read_internal", component):
            return 403, {"detail": "Access denied", "error_code": ErrorCode.FORBIDDEN}

    # Same disclosure policy as the standalone release listings: the nested
    # releases[] below must not name a product this caller cannot see. Both
    # endpoints are reachable unauthenticated whenever the component is public or
    # gated, so without this an anonymous caller read private product names.
    has_workspace_access = can(request, "release:read", component).allowed

    try:
        from collections import defaultdict
        from datetime import timedelta

        from django.utils import timezone

        from sbomify.apps.sboms.models import SBOM

        try:
            sboms_queryset = SBOM.objects.filter(component_id=component_id)
            if not include_all_types:
                sboms_queryset = sboms_queryset.filter(bom_type=SBOM.BomType.SBOM)
            if version is not None:
                sboms_queryset = sboms_queryset.filter(version=version)
            if format is not None:
                sboms_queryset = sboms_queryset.filter(format=format)
            if only is not None:
                sboms_queryset = sboms_queryset.filter(only)
            sboms_queryset = sboms_queryset.order_by("-created_at")
            # Apply pagination
            paginated_sboms, pagination_meta = _paginate_queryset(sboms_queryset, page, page_size, request=request)
        except (DatabaseError, OperationalError) as db_err:
            # Handle database connection errors gracefully
            error_msg = str(db_err).lower()
            connection_indicators = [
                "server closed the connection unexpectedly",
                "connection terminated",
                "connection reset by peer",
                "could not connect to server",
                "connection refused",
                "connection timed out",
                "network is unreachable",
            ]

            is_connection_error = any(indicator in error_msg for indicator in connection_indicators)

            if is_connection_error:
                log.warning(f"Database connection error fetching SBOMs for component {component_id}: {db_err}")
                return 503, {
                    "detail": "Service temporarily unavailable due to database connection issues",
                    "error_code": ErrorCode.SERVICE_UNAVAILABLE,
                }
            else:
                log.error(f"Database error fetching SBOMs for component {component_id}: {db_err}")
                return 500, {"detail": "Database error occurred", "error_code": ErrorCode.INTERNAL_ERROR}

        # Import assessment helpers
        from sbomify.apps.plugins.apis import _compute_status_summary, _is_run_failing, _is_run_skipped
        from sbomify.apps.plugins.latest import latest_run_ids
        from sbomify.apps.plugins.models import AssessmentRun, RegisteredPlugin, TeamPluginSettings
        from sbomify.apps.plugins.schemas import AssessmentStatusSummary
        from sbomify.apps.plugins.sdk.enums import RunStatus
        from sbomify.apps.plugins.services.access import plugins_within_plan
        from sbomify.apps.vulnerability_scanning.utils import (
            reconstruct_result_summary,
        )

        # Build response items with vulnerability status, releases, and assessments.
        # Everything below is batched by sbom-id so the cost is constant in
        # the number of SBOMs on the page (~5 queries total) instead of the
        # earlier ~4 queries × N SBOMs N+1 pattern.
        items: list[dict[str, Any]] = []
        sbom_ids = [str(s.id) for s in paginated_sboms]

        # 1. Team-level plugin enablement (already a single query)
        # Only the plugins the plan includes count: an entry it excludes is kept across
        # a downgrade so it resumes on upgrade, and nothing runs it meanwhile, so
        # "no_plugins_enabled" is the honest default status for a workspace holding
        # only those.
        team_has_enabled_plugins = False
        try:
            team = component.team
            if team:
                plugin_settings = TeamPluginSettings.objects.filter(team=team).first()
                if plugin_settings:
                    team_has_enabled_plugins = bool(plugins_within_plan(team, plugin_settings.enabled_plugins or []))
        except Exception as e:
            team_id = getattr(component, "team_id", None) or "unknown"
            log.warning(f"Error checking plugin settings for team {team_id}: {e}")

        # 2. Vulnerability-report presence — one EXISTS-style query for ALL SBOMs.
        recent_threshold = timezone.now() - timedelta(hours=24)
        vuln_sbom_ids: set[str] = set()
        try:
            vuln_sbom_ids = set(
                AssessmentRun.objects.filter(
                    sbom_id__in=sbom_ids,
                    category="security",
                    status="completed",
                    created_at__gte=recent_threshold,
                )
                # Unsorted, or the default -created_at joins the DISTINCT and
                # every scan of the last day comes back, not one row per SBOM.
                .order_by()
                .values_list("sbom_id", flat=True)
                .distinct()
            )
        except (DatabaseError, OperationalError) as db_err:
            log.warning(f"Database error checking vulnerability reports for component {component_id}: {db_err}")

        # 3. Release artifacts — one query, indexed into a per-SBOM list.
        releases_by_sbom: dict[str, list[dict[str, Any]]] = defaultdict(list)
        try:
            artifact_releases_qs = ReleaseArtifact.objects.filter(sbom_id__in=sbom_ids).select_related(
                "release", "release__product"
            )
            if not has_workspace_access:
                artifact_releases_qs = artifact_releases_qs.filter(release__product__is_public=True)
            for artifact in artifact_releases_qs:
                releases_by_sbom[str(artifact.sbom_id)].append(
                    {
                        "id": str(artifact.release.id),
                        "name": artifact.release.name,
                        "product_id": str(artifact.release.product.id),
                        "product_name": artifact.release.product.name,
                        "is_latest": artifact.release.is_latest,
                        "is_prerelease": artifact.release.is_prerelease,
                        "is_public": artifact.release.product.is_public,
                    }
                )
        except (DatabaseError, OperationalError) as db_err:
            log.warning(f"Database error fetching release artifacts for component {component_id}: {db_err}")

        # 4. Latest AssessmentRun per (sbom_id, plugin_name) across ALL SBOMs.
        runs_by_sbom: dict[str, list[AssessmentRun]] = defaultdict(list)
        plugin_names_seen: set[str] = set()
        try:
            # Two-phase on purpose: the summary annotations extract JSON keys
            # from ``result``, and computing them across the run history made
            # Postgres de-TOAST every historical run's multi-MB blob only to
            # discard the losers, >100s for a component with hundreds of SBOM
            # versions. Phase 1 picks the winning run ids, one probe per pair,
            # touching no JSON; phase 2 annotates just those winners.
            winner_ids = latest_run_ids(AssessmentRun.objects.all(), sbom_ids)
            latest_runs = list(
                AssessmentRun.objects.filter(id__in=winner_ids)
                .defer("result")
                # id__in has undefined row order; keep the per-SBOM plugin lists
                # stable across requests.
                .order_by("sbom_id", "plugin_name")
            )
            for run in latest_runs:
                # Rebuild the small summary slice from the SQL annotations so the
                # status helpers below never lazy-load the deferred multi-MB
                # ``result`` blob — one fat de-TOAST per row was part of what made
                # this endpoint take tens of seconds.
                run.result = reconstruct_result_summary(run)
                runs_by_sbom[str(run.sbom_id)].append(run)
                plugin_names_seen.add(run.plugin_name)
        except (DatabaseError, OperationalError) as db_err:
            log.warning(f"Database error fetching assessment runs for component {component_id}: {db_err}")

        # 5. Plugin display names — one query for every plugin actually used.
        display_names: dict[str, str] = {}
        if plugin_names_seen:
            try:
                display_names = {
                    p.name: p.display_name
                    for p in RegisteredPlugin.objects.filter(name__in=plugin_names_seen).only("name", "display_name")
                }
            except (DatabaseError, OperationalError) as db_err:
                log.warning(f"Database error fetching plugin display names: {db_err}")

        default_status = "no_plugins_enabled" if not team_has_enabled_plugins else "no_assessments"

        for sbom in paginated_sboms:
            sbom_id = str(sbom.id)
            sbom_runs = runs_by_sbom.get(sbom_id, [])

            # Compose per-SBOM assessment payload from the batched lookups.
            try:
                if not sbom_runs:
                    final_overall_status = default_status
                    status_summary = AssessmentStatusSummary(
                        overall_status=final_overall_status,
                        total_assessments=0,
                        passing_count=0,
                        failing_count=0,
                        pending_count=0,
                        in_progress_count=0,
                    )
                else:
                    status_summary = _compute_status_summary(sbom_runs)
                    final_overall_status = status_summary.overall_status

                plugins = []
                for run in sbom_runs:
                    if run.status == RunStatus.COMPLETED.value:
                        if _is_run_skipped(run):
                            plugin_status = "skipped"
                            findings_count = 0
                        elif _is_run_failing(run):
                            plugin_status = "fail"
                            findings_count = (run.result or {}).get("summary", {}).get("total_findings", 0)
                        else:
                            plugin_status = "pass"
                            findings_count = (run.result or {}).get("summary", {}).get("total_findings", 0)
                    elif run.status in (RunStatus.PENDING.value, RunStatus.RUNNING.value):
                        plugin_status = "pending"
                        findings_count = 0
                    else:
                        plugin_status = "error"
                        findings_count = 0

                    plugins.append(
                        {
                            "name": run.plugin_name,
                            "display_name": display_names.get(run.plugin_name, run.plugin_name),
                            "status": plugin_status,
                            "findings_count": findings_count,
                            "fail_count": (run.result or {}).get("summary", {}).get("fail_count", 0),
                            "category": run.category,
                        }
                    )

                assessment_data = {
                    "sbom_id": sbom_id,
                    "overall_status": final_overall_status,
                    "total_assessments": status_summary.total_assessments,
                    "passing_count": status_summary.passing_count,
                    "failing_count": status_summary.failing_count,
                    "pending_count": status_summary.pending_count,
                    # ``skipped_count`` is exposed here so the SBOMs-table
                    # context layer doesn't have to re-query the same data
                    # via ``get_sbom_assessment_badge`` to discover it.
                    "skipped_count": status_summary.skipped_count,
                    "plugins": plugins,
                }
            except Exception as e:
                log.warning(f"Error composing assessment data for SBOM {sbom_id}: {e}")
                assessment_data = {
                    "sbom_id": sbom_id,
                    "overall_status": default_status,
                    "total_assessments": 0,
                    "passing_count": 0,
                    "failing_count": 0,
                    "pending_count": 0,
                    "skipped_count": 0,
                    "plugins": [],
                }

            items.append(
                {
                    "sbom": {
                        "id": sbom_id,
                        "name": sbom.name,
                        "format": sbom.format,
                        "format_version": sbom.format_version,
                        "version": sbom.version,
                        "created_at": sbom.created_at,
                        "bom_type": sbom.bom_type,
                    },
                    "has_vulnerabilities_report": sbom_id in vuln_sbom_ids,
                    "releases": releases_by_sbom.get(sbom_id, []),
                    "assessments": assessment_data,
                }
            )

        return 200, {"items": items, "pagination": pagination_meta}

    except Exception:
        log.exception("Error listing component SBOMs")
        return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


@router.get(
    "/components/{component_id}/documents",
    response={
        200: PaginatedDocumentsResponse,
        400: ErrorResponse,
        403: ErrorResponse,
        404: ErrorResponse,
        500: ErrorResponse,
    },
    auth=None,
    tags=["Components"],
)
@decorate_view(optional_token_auth)
def list_component_documents(
    request: HttpRequest,
    component_id: str,
    page: int = Query(1),  # type: ignore[type-arg]
    page_size: int = Query(15),  # type: ignore[type-arg]
) -> Any:
    """List all documents for a specific component with pagination."""
    try:
        component = Component.objects.get(pk=component_id)
    except Component.DoesNotExist:
        return 404, {"detail": "Component not found", "error_code": ErrorCode.NOT_FOUND}

    # If component allows public access (PUBLIC or GATED), allow unauthenticated access
    # Gated components are publicly viewable but downloads require access
    if component.public_access_allowed:
        pass
    else:
        # For private components, require authentication and team access
        if not request.user or not request.user.is_authenticated:
            return 403, {"detail": "Authentication required for private items", "error_code": ErrorCode.UNAUTHORIZED}

        # PRIVATE component: internal members only. This is a role check, not
        # the gated/NDA path — public and gated components already returned
        # above via public_access_allowed. Guests hold no read tier, so they
        # are denied here and reach gated content through that earlier branch.
        if not can(request, "component:read_internal", component):
            return 403, {"detail": "Access denied", "error_code": ErrorCode.FORBIDDEN}

    # Same disclosure policy as the standalone release listings: the nested
    # releases[] below must not name a product this caller cannot see. Both
    # endpoints are reachable unauthenticated whenever the component is public or
    # gated, so without this an anonymous caller read private product names.
    has_workspace_access = can(request, "release:read", component).allowed

    try:
        from sbomify.apps.documents.models import Document

        documents_queryset = Document.objects.filter(component_id=component_id).order_by("-created_at")

        # Apply pagination
        paginated_documents, pagination_meta = _paginate_queryset(documents_queryset, page, page_size, request=request)

        # Build response items with releases
        items = []
        # Releases that contain these documents, in one query for the page
        release_artifacts = ReleaseArtifact.objects.filter(document__in=paginated_documents).select_related(
            "release", "release__product"
        )
        if not has_workspace_access:
            release_artifacts = release_artifacts.filter(release__product__is_public=True)
        artifacts_by_document: dict[Any, list[ReleaseArtifact]] = {}
        for artifact in release_artifacts:
            artifacts_by_document.setdefault(artifact.document_id, []).append(artifact)

        for document in paginated_documents:
            releases = []
            for artifact in artifacts_by_document.get(document.id, []):
                releases.append(
                    {
                        "id": str(artifact.release.id),
                        "name": artifact.release.name,
                        "product_id": str(artifact.release.product.id),
                        "product_name": artifact.release.product.name,
                        "is_latest": artifact.release.is_latest,
                        "is_prerelease": artifact.release.is_prerelease,
                        "is_public": artifact.release.product.is_public,
                    }
                )

            items.append(
                {
                    "document": {
                        "id": str(document.id),
                        "name": document.name,
                        "document_type": document.document_type,
                        "document_type_display": document.get_document_type_display(),
                        "compliance_subcategory": document.compliance_subcategory or "",
                        # The documents table's edit form round-trips this field.
                        # Without it the textarea bound to `undefined`, posted an
                        # empty string, and every save silently cleared the
                        # description — harmless only while the modal's HTMX form
                        # was never wired at all.
                        "description": document.description,
                        "content_type": document.content_type,
                        "file_size": document.file_size,
                        "version": document.version,
                        "created_at": document.created_at,
                    },
                    "releases": releases,
                }
            )

        return 200, {"items": items, "pagination": pagination_meta}

    except Exception:
        log.exception("Error listing component documents")
        return 500, {"detail": "Internal server error", "error_code": ErrorCode.INTERNAL_ERROR}


class DeleteAccountRequest(BaseModel):
    """Request schema for account deletion."""

    confirmation: str


class DeleteAccountResponse(BaseModel):
    """Response schema for successful account deletion."""

    success: bool
    message: str


@router.post(
    "/user/delete",
    response={
        200: DeleteAccountResponse,
        400: ErrorResponse,
        403: ErrorResponse,
        409: ErrorResponse,
        500: ErrorResponse,
    },
    auth=django_auth,  # Session-only auth intentional: destructive operation requires active session with CSRF
    tags=["User"],
)
def delete_account(request: HttpRequest, data: DeleteAccountRequest) -> Any:
    """Soft-delete the currently authenticated user's account.

    Requires typing 'delete' to confirm. Account will be deactivated immediately
    and permanently deleted after a 14-day grace period.

    **Immediate effects:**
    - Account deactivated (cannot log in)
    - Personal access tokens revoked
    - Pending invitations removed
    - Workspaces where you are the sole member will be deleted
    - Stripe subscriptions for deleted workspaces will be canceled

    **After 14 days:**
    - Account permanently deleted
    - Contact support to cancel deletion within the grace period.
    """
    from sbomify.apps.core.services.account_deletion import delete_user_account

    user = cast(User, request.user)

    if data.confirmation.lower() != "delete":
        return 400, {
            "detail": "Please type 'delete' to confirm account deletion",
            "error_code": ErrorCode.VALIDATION_ERROR,
        }

    result = delete_user_account(user)

    if result.ok:
        # Fired AFTER soft-delete; the user's other sessions have been invalidated
        # (see delete_user_account), but this request's in-memory user object still
        # resolves a stable distinct_id via request.user.pk.
        capture_for_request(request, "user:account_deleted")

        return 200, {"success": True, "message": result.value}
    elif result.status_code == 403:
        return 403, {"detail": result.error, "error_code": ErrorCode.FORBIDDEN}
    elif result.status_code == 409:
        return 409, {"detail": result.error, "error_code": ErrorCode.CONFLICT}
    else:
        return 500, {"detail": result.error, "error_code": ErrorCode.INTERNAL_ERROR}


@router.get(
    "/user/export",
    response={200: dict, 500: ErrorResponse},
    auth=django_auth,  # Session-only auth intentional: export contains sensitive personal data
    tags=["User"],
)
def export_user_data_endpoint(request: HttpRequest) -> Any:
    """Export all user data for GDPR data portability.

    Returns a JSON object containing the user's profile, workspace memberships,
    API token metadata, SBOMs, and documents from their workspaces.
    """
    from sbomify.apps.core.services.data_export import export_user_data

    user = cast(User, request.user)

    try:
        data = export_user_data(user)
        return 200, data
    except Exception:
        log.exception("Data export failed for user %s", user.id)
        return 500, {
            "detail": "Failed to export user data. Please try again later.",
            "error_code": ErrorCode.INTERNAL_ERROR,
        }


# ---------------------------------------------------------------------------
# CSV exports — auditor-facing tabular downloads
# ---------------------------------------------------------------------------


def _export_team(request: HttpRequest) -> tuple[Any, tuple[int, ErrorResponse] | None]:
    """The caller's workspace for an export, or an error pair."""
    from sbomify.apps.teams.models import Workspace

    team_id = _get_user_team_id(request)
    if not team_id:
        return None, (403, ErrorResponse(detail="No workspace context"))
    team = Workspace.objects.filter(id=team_id).first()
    if team is None:
        return None, (403, ErrorResponse(detail="No workspace context"))
    if not can(request, "workspace:read", team):
        return None, (403, ErrorResponse(detail="Forbidden"))
    return team, None


def _csv_response(csv_text: str, filename: str) -> HttpResponse:
    response = HttpResponse(csv_text, content_type="text/csv; charset=utf-8")
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    # Workspace-scoped data behind session/token auth. Without an explicit
    # Cache-Control, CDNs cache .csv by extension and ignore Vary: Cookie, so
    # one user's export could be served stale — or to another user.
    response["Cache-Control"] = "private, no-store"
    return response


@router.get(
    "/exports/inventory.csv",
    # 200 is the CSV itself, an HttpResponse passed through unvalidated.
    response={200: None, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse},
    openapi_extra=CSV_RESPONSE_DOCS,
    summary="Export the package inventory as CSV",
    tags=["Exports"],
)
def export_inventory(request: HttpRequest, product_id: str | None = None) -> HttpResponse | tuple[int, ErrorResponse]:
    """Package inventory across the newest SBOM per component: name, version,
    supplier, licenses and PURL — workspace-wide, or one product."""
    from sbomify.apps.core.services import csv_exports

    team, err = _export_team(request)
    if err:
        return err

    product = None
    if product_id:
        product = Product.objects.filter(id=product_id, team=team).first()
        if product is None:
            return 404, ErrorResponse(detail="Product not found")

    result = csv_exports.export_inventory_csv(team, product=product)
    if not result.ok:
        return result.status_code or 400, ErrorResponse(detail=result.error or "Export failed")
    scope = product.name if product else team.name
    safe = re.sub(r"[^a-zA-Z0-9\-]+", "-", scope.lower()).strip("-") or "workspace"
    return _csv_response(result.value or "", f"{safe}-inventory.csv")


@router.get(
    "/exports/licenses.csv",
    # 200 is the CSV itself, an HttpResponse passed through unvalidated.
    response={200: None, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse},
    openapi_extra=CSV_RESPONSE_DOCS,
    summary="Export the license list as CSV",
    tags=["Exports"],
)
def export_licenses(
    request: HttpRequest, product_id: str | None = None, release_id: str | None = None
) -> HttpResponse | tuple[int, ErrorResponse]:
    """Distinct licenses in scope with package and component counts —
    workspace-wide, one product, or one release."""
    from sbomify.apps.core.services import csv_exports

    team, err = _export_team(request)
    if err:
        return err

    product = None
    release = None
    if release_id:
        release = Release.objects.filter(id=release_id, product__team=team).first()
        if release is None:
            return 404, ErrorResponse(detail="Release not found")
    elif product_id:
        product = Product.objects.filter(id=product_id, team=team).first()
        if product is None:
            return 404, ErrorResponse(detail="Product not found")

    result = csv_exports.export_licenses_csv(team, product=product, release=release)
    if not result.ok:
        return result.status_code or 400, ErrorResponse(detail=result.error or "Export failed")
    return _csv_response(result.value or "", "licenses.csv")


@router.get(
    "/exports/findings.csv",
    # 200 is the CSV itself, an HttpResponse passed through unvalidated.
    response={200: None, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse},
    openapi_extra=CSV_RESPONSE_DOCS,
    summary="Export assessment findings as CSV",
    tags=["Exports"],
)
def export_findings(request: HttpRequest, sbom_id: str) -> HttpResponse | tuple[int, ErrorResponse]:
    """Latest compliance findings per plugin for one SBOM (NTIA, BSI, FDA...)."""
    from sbomify.apps.core.services import csv_exports
    from sbomify.apps.sboms.models import SBOM as SBOMModel

    team, err = _export_team(request)
    if err:
        return err

    sbom = SBOMModel.objects.filter(id=sbom_id, component__team=team).select_related("component").first()
    if sbom is None:
        return 404, ErrorResponse(detail="SBOM not found")

    result = csv_exports.export_findings_csv(sbom)
    if not result.ok:
        return result.status_code or 400, ErrorResponse(detail=result.error or "Export failed")
    return _csv_response(result.value or "", f"{sbom_id}-findings.csv")


@router.get(
    "/exports/vulnerabilities.csv",
    # 200 is the CSV itself, an HttpResponse passed through unvalidated.
    response={200: None, 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse},
    openapi_extra=CSV_RESPONSE_DOCS,
    summary="Export vulnerability findings as CSV",
    tags=["Exports"],
)
def export_vulnerabilities(
    request: HttpRequest, component_id: str | None = None, release_id: str | None = None
) -> HttpResponse | tuple[int, ErrorResponse]:
    """Vulnerability findings with the post-VEX analysis state — the same
    alias-merged numbers the dashboards show."""
    from sbomify.apps.core.services import csv_exports

    team, err = _export_team(request)
    if err:
        return err

    component = None
    release = None
    if release_id:
        release = Release.objects.filter(id=release_id, product__team=team).first()
        if release is None:
            return 404, ErrorResponse(detail="Release not found")
    elif component_id:
        component = Component.objects.filter(id=component_id, team=team).first()
        if component is None:
            return 404, ErrorResponse(detail="Component not found")

    result = csv_exports.export_vulnerabilities_csv(team, component=component, release=release)
    if not result.ok:
        return result.status_code or 400, ErrorResponse(detail=result.error or "Export failed")
    return _csv_response(result.value or "", "vulnerabilities.csv")


@router.get(
    "/exports/notice",
    response={400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse},
    summary="Export a third-party NOTICE document",
    tags=["Exports"],
)
def export_notice(
    request: HttpRequest,
    product_id: str | None = None,
    release_id: str | None = None,
    format: str = "text",
) -> HttpResponse | tuple[int, ErrorResponse]:
    """Attribution document derived from stored artifacts: name, version,
    licenses and copyright, with license-less components in their own section.
    `format` is "text" or "html"."""
    from sbomify.apps.core.services import csv_exports

    team, err = _export_team(request)
    if err:
        return err

    product = None
    release = None
    if release_id:
        release = Release.objects.filter(id=release_id, product__team=team).select_related("product").first()
        if release is None:
            return 404, ErrorResponse(detail="Release not found")
    elif product_id:
        product = Product.objects.filter(id=product_id, team=team).first()
        if product is None:
            return 404, ErrorResponse(detail="Product not found")

    if format == "html":
        result = csv_exports.export_notice_html(team, product=product, release=release)
        content_type, filename = "text/html; charset=utf-8", "NOTICE.html"
    elif format == "text":
        result = csv_exports.export_notice_text(team, product=product, release=release)
        content_type, filename = "text/plain; charset=utf-8", "NOTICE.txt"
    else:
        # A typo must not silently produce the default format — automation
        # would never notice it asked for something else.
        return 400, ErrorResponse(detail='Unknown format; expected "text" or "html".')
    if not result.ok:
        return result.status_code or 400, ErrorResponse(detail=result.error or "Export failed")
    response = HttpResponse(result.value, content_type=content_type)
    response["Content-Disposition"] = f'attachment; filename="{filename}"'
    # The same workspace-scoped data as the CSV exports: keep it out of shared caches.
    response["Cache-Control"] = "private, no-store"
    return response


@router.get(
    "/release-diff",
    response={200: dict[str, Any], 400: ErrorResponse, 403: ErrorResponse, 404: ErrorResponse},
    summary="Diff two releases of a product",
    tags=["Releases"],
)
def get_release_diff(
    request: HttpRequest, from_release_id: str, to_release_id: str
) -> dict[str, Any] | tuple[int, ErrorResponse]:
    """Components added, removed and version-changed plus vulnerabilities
    introduced and resolved between two releases of one product. Vulnerabilities
    on a package version both releases ship, where only the scans differ, are
    listed apart as newly reported or no longer reported."""
    from sbomify.apps.core.services import release_diff

    # Resolved from the releases, as the release endpoints are, and readable by the
    # same identities their content endpoints serve: CI bots included, an OIDC bot
    # only on the products it publishes to. Anyone who may not read either release
    # gets the 404 a missing one gets.
    releases = {
        release.id: release
        for release in Release.objects.filter(id__in=[from_release_id, to_release_id]).select_related("product__team")
    }
    from_release = releases.get(from_release_id)
    to_release = releases.get(to_release_id)
    if (
        from_release is None
        or to_release is None
        or not _can_read_release(request, from_release.product)
        or not _can_read_release(request, to_release.product)
    ):
        return 404, ErrorResponse(detail="Release not found")

    result = release_diff.diff_releases(to_release.product.team, from_release, to_release)
    if not result.ok:
        return result.status_code or 400, ErrorResponse(detail=result.error or "Diff failed")
    return result.value or {}
