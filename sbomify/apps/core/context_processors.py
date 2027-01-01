from __future__ import annotations

import asyncio
import os
from functools import wraps
from importlib.metadata import PackageNotFoundError, version
from typing import Any, Callable

from django.conf import settings
from django.http import HttpRequest

from sbomify.logging import getLogger

logger = getLogger(__name__)


def once_per_request(processor: Callable[[Any], Any]) -> Callable[[Any], Any]:
    """Run a context processor once per request rather than once per render.

    Cotton builds a fresh ``RequestContext`` for every component it renders, and
    binding one runs every processor in this module again. A page is hundreds of
    components, so the counts here were being recomputed hundreds of times:
    measured at 443 invitation lookups and 889 member lookups on one artifact
    scan report, 3,116 queries for a single page.

    Cache only within the same user and workspace scope. A session repair or
    workspace switch must not reuse another workspace's capability flags.
    """
    name = processor.__name__

    @wraps(processor)
    def wrapper(request: Any) -> Any:
        session = getattr(request, "session", {})
        resolver_match = getattr(request, "resolver_match", None)
        scope = (
            getattr(getattr(request, "user", None), "pk", None),
            (session.get("current_workspace") or {}).get("key"),
            resolver_match.kwargs.get("workspace_key") if resolver_match else None,
        )
        cache = getattr(request, "_ctx_cache", None)
        if not isinstance(cache, dict) or getattr(request, "_ctx_cache_scope", None) != scope:
            # A plain attribute would be read straight off a Mock, which answers
            # every getattr, and the processor would never run under test. A
            # dict has to be one we put there.
            cache = {}
            try:
                request._ctx_cache = cache
                request._ctx_cache_scope = scope
            except AttributeError:
                # Not every object handed to a processor accepts attributes.
                return processor(request)
        if name not in cache:
            cache[name] = processor(request)
        return cache[name]

    return wrapper


def app_context(request: HttpRequest) -> dict[str, Any]:
    """Build shared context once per request, including nested Cotton renders.

    Isolated components create their own RequestContext. Repeating the app
    processors there multiplies workspace queries by the number of components.
    Keep the result on this request only, so each new request reads live roles.
    A user or workspace switch within a request also gets a fresh context.
    """
    # The upload dialog opens from more than one page and checks a file against the number the API enforces.
    context: dict[str, Any] = {"sbom_max_upload_size_mb": settings.SBOM_MAX_UPLOAD_SIZE // (1024 * 1024)}
    for processor in (
        version_context,
        pending_invitations_context,
        pending_access_requests_context,
        global_modals_context,
        team_context,
        sentry_context,
        posthog_context,
    ):
        context.update(processor(request))
    return context


@once_per_request
def version_context(request: Any) -> Any:
    """Add version and build information to template context.

    Provides the following context variables:
    - app_version: The semantic version from package metadata
    - git_commit: Short git commit hash (7 characters)
    - git_commit_full: Full git commit SHA
    - git_ref: Git ref name (tag or branch)
    - build_type: 'release' for tag builds, 'branch' for branch builds
    - build_date: Build timestamp in RFC 3339 format
    """
    try:
        app_version = version("sbomify")
    except PackageNotFoundError:
        app_version = None  # Don't show version if package not found

    # Get build metadata from environment variables (set during Docker build)
    git_commit_short = os.environ.get("SBOMIFY_GIT_COMMIT_SHORT", "")
    git_commit_full = os.environ.get("SBOMIFY_GIT_COMMIT", "")
    git_ref = os.environ.get("SBOMIFY_GIT_REF", "")
    build_type = os.environ.get("SBOMIFY_BUILD_TYPE", "")
    build_date = os.environ.get("SBOMIFY_BUILD_DATE", "")

    return {
        "app_version": app_version,
        "git_commit": git_commit_short if git_commit_short else None,
        "git_commit_full": git_commit_full if git_commit_full else None,
        "git_ref": git_ref if git_ref else None,
        "build_type": build_type if build_type else None,
        "build_date": build_date if build_date else None,
    }


@once_per_request
def pending_invitations_context(request: Any) -> Any:
    """Add pending invitations count to template context."""
    if not request.user.is_authenticated:
        return {}

    from django.conf import settings
    from django.core.cache import cache
    from django.utils import timezone

    from sbomify.apps.core.utils import sanitize_email_for_cache_key
    from sbomify.apps.teams.models import Invitation
    from sbomify.apps.teams.queries import invitation_email

    email = invitation_email(request.user)
    sanitized_email = sanitize_email_for_cache_key(email, user_id=getattr(getattr(request, "user", None), "id", None))
    if not sanitized_email:
        return {
            "pending_invitations_count": 0,
            "has_pending_invitations": False,
        }
    cache_key = f"pending_invitations:{sanitized_email}"
    cached = cache.get(cache_key)
    if cached is not None:
        count = cached
    else:
        count = Invitation.objects.filter(email__iexact=email, expires_at__gt=timezone.now()).count()
        ttl = getattr(settings, "PENDING_INVITATIONS_CACHE_TTL", 60)
        cache.set(cache_key, count, ttl)

    return {
        "pending_invitations_count": count,
        "has_pending_invitations": count > 0,  # Boolean for cache key to avoid key explosion
    }


@once_per_request
def global_modals_context(request: Any) -> Any:
    """Add global modals forms to template context."""
    if not request.user.is_authenticated:
        return {}

    from sbomify.apps.teams.forms import AddTeamForm

    return {
        "add_workspace_form": AddTeamForm(),
    }


@once_per_request
def pending_access_requests_context(request: Any) -> Any:
    """Add pending access requests count to template context for owners/admins."""
    if not request.user.is_authenticated:
        return {
            "pending_access_requests_count": 0,
            "has_pending_access_requests": False,
        }

    current_team_data = request.session.get("current_workspace", {})
    workspace_key = current_team_data.get("key")

    if not workspace_key:
        return {
            "pending_access_requests_count": 0,
            "has_pending_access_requests": False,
        }

    try:
        from django.conf import settings
        from django.core.cache import cache

        from sbomify.apps.core.authz import ADMINISTER
        from sbomify.apps.documents.access_models import AccessRequest
        from sbomify.apps.teams.models import Member, Workspace

        # Only show count for owners/admins
        team = Workspace.objects.get(key=workspace_key)
        member = Member.objects.filter(team=team, user=request.user).first()

        if not member or member.role not in ADMINISTER:
            return {
                "pending_access_requests_count": 0,
                "has_pending_access_requests": False,
            }

        # Cache the count to avoid querying on every page load
        cache_key = f"pending_access_requests:{workspace_key}:{request.user.id}"
        cached = cache.get(cache_key)
        if cached is not None:
            count = cached
        else:
            from sbomify.apps.documents.access_models import NDASignature

            # Check if team requires NDA
            company_nda = team.get_company_nda_document()
            requires_nda = company_nda is not None

            # Filter pending requests
            # If NDA is required, only count requests that have been signed
            # If NDA is not required, count all pending requests
            if requires_nda:
                # Only count requests that have NDA signature (request is complete)
                signed_request_ids = NDASignature.objects.live().values_list("access_request_id", flat=True).distinct()
                count = AccessRequest.objects.filter(
                    team=team, status=AccessRequest.Status.PENDING, id__in=signed_request_ids
                ).count()
            else:
                # Count all pending requests (no NDA required)
                count = AccessRequest.objects.filter(team=team, status=AccessRequest.Status.PENDING).count()

            ttl = getattr(settings, "PENDING_ACCESS_REQUESTS_CACHE_TTL", 60)
            cache.set(cache_key, count, ttl)

        return {
            "pending_access_requests_count": count,
            "has_pending_access_requests": count > 0,
        }
    except Exception:
        # Fail silently to avoid crashing unrelated pages
        return {
            "pending_access_requests_count": 0,
            "has_pending_access_requests": False,
        }


@once_per_request
def team_context(request: Any) -> Any:
    """
    Add current team, user role, and derived capability flags to context.

    This enables global access to 'team', 'is_owner' and the ``can_*`` flags for
    banners/navigation without requiring every view to pass them explicitly.

    The ``can_*`` flags are derived from the capability tiers in
    ``sbomify.apps.core.authz`` rather than from hardcoded role strings, so a
    template gate and the ``can()`` check guarding the same action can't drift
    apart. Templates should branch on these, not on
    ``request.session.current_team.role`` — the session role is a cache with a
    300s TTL, while the role read here comes from the live ``Member`` row.

    Reads billing status from the DB only — no Stripe API calls. ``billing_plan_limits``
    is kept current by Stripe webhooks plus a daily safety-net sync task.
    """
    if not request.user.is_authenticated:
        return {}

    current_team_data = request.session.get("current_workspace", {})
    session_team_key = current_team_data.get("key")

    # The workspace this page is *about*, which is not always the one in the
    # session. TeamRoleRequiredMixin authorizes the URL's workspace, so flags
    # derived from the session would describe a different workspace than the
    # page renders — an admin in A viewing B would be shown B's admin controls
    # and refused when they used them.
    url_team_key = None
    resolver_match = getattr(request, "resolver_match", None)
    if resolver_match is not None:
        url_team_key = resolver_match.kwargs.get("workspace_key")

    workspace_key = url_team_key or session_team_key
    if not workspace_key:
        return {}

    try:
        from sbomify.apps.teams.models import Member, Workspace

        try:
            team = Workspace.objects.get(key=workspace_key)
        except Workspace.DoesNotExist:
            # A ``workspace_key`` kwarg that names no workspace isn't necessarily a
            # workspace key at all. Fall back rather than dropping the whole
            # context and stripping the chrome off the page.
            if not url_team_key or not session_team_key:
                raise
            team = Workspace.objects.get(key=session_team_key)

        # Determine if owner. Billing status (banners/notifications) is read
        # straight from team.billing_plan_limits below; it is NOT synced from
        # Stripe here. That blocking 1-5s API call ran on EVERY authenticated
        # request — degrading page loads and causing ASGI CancelledError on
        # client disconnect. The DB is kept current by Stripe webhooks
        # (customer.subscription.updated / invoice.*) plus a daily safety-net
        # task (billing.cron.daily_subscription_sync).
        member = Member.objects.filter(team=team, user=request.user).first()
        role = member.role if member else None

        from django.conf import settings

        from sbomify.apps.billing.config import is_billing_enabled
        from sbomify.apps.core.authz import ADMINISTER, DELETE, MANAGE, READ_INTERNAL, ROLE_OWNER, TRIAGE

        return {
            "team": team,
            "workspace_role": role,
            "is_owner": role == ROLE_OWNER,
            # Capability flags — see the docstring. Keep these derived from the
            # authz tiers; never re-introduce a hardcoded role list here.
            "can_administer": role in ADMINISTER,
            "can_manage": role in MANAGE,
            "can_delete": role in DELETE,
            "can_read_internal": role in READ_INTERNAL,
            # Not can_triage: views pass that name per component, and this one
            # is the workspace role's, for surfaces such as the Overview.
            "can_triage_vulnerabilities": role in TRIAGE,
            "grace_period_days": getattr(settings, "PAYMENT_GRACE_PERIOD_DAYS", 3),
            "billing_enabled": is_billing_enabled(),
        }
    except asyncio.CancelledError:
        # Client disconnected under ASGI — re-raise to properly abort the request.
        # Must be caught before Exception (on Python <3.14, CancelledError IS an Exception).
        raise
    except Exception:
        # Fail silently to avoid crashing unrelated pages if session is stale
        return {}


@once_per_request
def sentry_context(request: Any) -> Any:
    """Add Sentry configuration for frontend.

    Provides the DSN and version for frontend Sentry initialization.
    The DSN is injected at runtime so the same Docker image works across environments.
    """
    from sbomify.apps.plugins.utils import get_sbomify_version

    return {
        "sentry_dsn_frontend": os.environ.get("SENTRY_DSN_FRONTEND", ""),
        "sbomify_version": get_sbomify_version(),
    }


def _posthog_ui_host(configured: str, api_hostname: str) -> str:
    """The PostHog app host for links and the toolbar; empty lets posthog-js use api_host."""
    configured = configured.strip().rstrip("/")
    if configured:
        return configured
    if api_hostname == "t.sbomify.com":
        return "https://us.posthog.com"
    if api_hostname.endswith(".i.posthog.com"):
        return "https://" + api_hostname.removesuffix(".i.posthog.com") + ".posthog.com"
    return ""


@once_per_request
def posthog_context(request: Any) -> dict[str, Any]:
    """Add PostHog analytics configuration for frontend.

    Provides the API key, host, and user identity for PostHog initialization.
    When POSTHOG_API_KEY is empty, the snippet is not rendered.
    """
    from django.conf import settings

    api_key: str = getattr(settings, "POSTHOG_API_KEY", "")
    if not api_key:
        return {"posthog_api_key": "", "posthog_host": "", "posthog_ui_host": "", "posthog_identify": None}

    from urllib.parse import urlparse

    default_host = "https://t.sbomify.com"
    raw_host: str = getattr(settings, "POSTHOG_HOST", default_host).strip().rstrip("/")

    # Normalize: ensure scheme is present, parse to validate, preserve path for reverse-proxy setups
    if raw_host and not raw_host.startswith(("https://", "http://")):
        raw_host = f"https://{raw_host}"

    # Enforce HTTPS in production (consistent with posthog_service._get_client)
    if raw_host.startswith("http://") and not getattr(settings, "DEBUG", False):
        raw_host = raw_host.replace("http://", "https://", 1)

    parsed = urlparse(raw_host)
    path = parsed.path.rstrip("/")
    if not parsed.netloc:
        # An empty or unparsable POSTHOG_HOST falls back to the default; derive
        # everything below from that effective host, not from the raw setting.
        parsed = urlparse(default_host)
        path = ""
    host = f"{parsed.scheme}://{parsed.netloc}{path}"

    # Derive origin (scheme + netloc, no path) for preconnect/dns-prefetch
    origin = f"{parsed.scheme}://{parsed.netloc}"
    dns_host = f"//{parsed.netloc}"
    # Derive the assets origin. PostHog Cloud serves its SDK from *-assets.i.posthog.com;
    # a reverse proxy such as t.sbomify.com serves it from its own origin.
    assets_host = origin.replace(".i.posthog.com", "-assets.i.posthog.com")

    # Build identify payload for logged-in users (PII-minimized: hashed email, no name)
    identify: dict[str, Any] | None = None
    if hasattr(request, "user") and request.user.is_authenticated:
        from sbomify.apps.core.posthog_service import hash_email

        user = request.user
        workspace_key = request.session.get("current_workspace", {}).get("key", "")
        identify = {
            "distinct_id": str(user.pk),
            "email_hash": hash_email(getattr(user, "email", "")),
            "workspace_key": workspace_key,
        }

    from functools import cache, partial

    from sbomify.apps.core.posthog_service import get_installation_id, take_client_events

    return {
        "posthog_api_key": api_key,
        "posthog_installation_id": get_installation_id(),
        "posthog_host": host,
        "posthog_ui_host": _posthog_ui_host(getattr(settings, "POSTHOG_UI_HOST", ""), parsed.hostname or ""),
        "posthog_dns_host": dns_host,
        "posthog_assets_host": assets_host,
        "posthog_identify": identify,
        # Called only by the template that sends them, so an HTMX partial
        # rendered in between cannot take the events off the session.
        "posthog_client_events": cache(partial(take_client_events, request)),
    }
