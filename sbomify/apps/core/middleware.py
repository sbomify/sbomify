from __future__ import annotations

import io
import ipaddress
import json
import logging
import re
import time
import zlib
from typing import TYPE_CHECKING, Any, Callable, Protocol

import requests
from django.conf import settings
from django.contrib import messages
from django.core.exceptions import DisallowedHost
from django.http import HttpRequest, HttpResponse, HttpResponseBadRequest, JsonResponse
from django.utils.deprecation import MiddlewareMixin
from django.utils.http import http_date

from sbomify.apps.core.errors import error_response
from sbomify.apps.core.parse_budget import WorkingMemory
from sbomify.apps.core.request_body import read_body
from sbomify.apps.core.schemas import ErrorCode
from sbomify.apps.core.utils import get_client_ip
from sbomify.apps.teams.utils import normalize_host

if TYPE_CHECKING:
    from sbomify.apps.teams.models import Workspace


class CustomDomainRequest(Protocol):
    """
    Protocol documenting the custom domain attributes added to HttpRequest by middleware.

    These attributes are dynamically added by CustomDomainContextMiddleware using setattr().
    To access them safely in views, use getattr() with defaults:

        is_custom_domain = getattr(request, "is_custom_domain", False)
        is_trust_center_subdomain = getattr(request, "is_trust_center_subdomain", False)
        custom_domain_team = getattr(request, "custom_domain_team", None)

    Note: This protocol is for documentation purposes. Type checkers won't enforce it
    because we're adding attributes dynamically to Django's HttpRequest.
    """

    is_custom_domain: bool
    is_trust_center_subdomain: bool
    custom_domain_team: "Workspace | None"


logger = logging.getLogger(__name__)
performance_logger = logging.getLogger("sbomify.performance")


class RequestTimingLoggingMiddleware:
    """Log request duration and query count for non-production profiling."""

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        if not getattr(settings, "REQUEST_TIMING_LOGGING_ENABLED", False):
            return self.get_response(request)

        start_time = time.monotonic()
        response = self.get_response(request)
        duration_ms = (time.monotonic() - start_time) * 1000

        query_count = None
        try:
            from django.db import connections

            query_count = sum(len(conn.queries) for conn in connections.all())
        except Exception:
            query_count = None

        performance_logger.info(
            "request_timing method=%s path=%s status=%s duration_ms=%.2f queries=%s",
            request.method,
            request.path,
            response.status_code,
            duration_ms,
            query_count,
        )

        return response


def _comparable_trust_center_domain() -> str:
    """TRUST_CENTER_DOMAIN in the same form incoming hosts take after
    normalize_host: lowercase, port stripped. The setting itself keeps the
    port because URL generation embeds it in links."""
    domain = getattr(settings, "TRUST_CENTER_DOMAIN", "") or ""
    return normalize_host(domain) if domain else ""


class DynamicHostValidationMiddleware:
    """
    Validate Host headers dynamically using Redis-backed cache.

    Performance:
    - Static hosts: O(1) in-memory set lookup (no cache/DB hit)
    - Cached domains: Single Redis GET (microseconds)
    - Cache miss: Single DB query, then cached for 1 hour

    The vast majority of requests hit Redis cache with no DB access.

    Note: This replaces the incompatible DynamicAllowedHosts approach.
    Django 4.0+ requires ALLOWED_HOSTS to be a plain list, so we use
    middleware for dynamic validation instead.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

        # Static hosts checked in-memory (no cache/DB hit)
        static_hosts: set[str] = {
            "sbomify-backend",
            "localhost",
            "127.0.0.1",
            "testserver",
        }

        playwright_host = getattr(settings, "PLAYWRIGHT_DJANGO_HOST", None)
        if getattr(settings, "TESTING", False) and playwright_host:
            static_hosts.add(playwright_host)

        self.static_hosts = frozenset(static_hosts)

        # Parse APP_BASE_URL once at initialization instead of on first request
        self._app_host: str | None = None
        try:
            from urllib.parse import urlparse

            if settings.APP_BASE_URL:
                self._app_host = urlparse(settings.APP_BASE_URL).hostname
        except (ImportError, AttributeError, ValueError) as e:
            # During tests or early startup, settings might not be ready
            # or APP_BASE_URL might be malformed
            logger.debug(f"Could not parse APP_BASE_URL during middleware init: {e}")

        # The setting keeps its port on purpose (URL generation needs
        # ``slug.127.0.0.1:8000`` in dev). Every comparison below is against a
        # host normalize_host has stripped the port from, so strip it here the
        # same way — otherwise a ported domain can never match and its
        # subdomains are rejected as invalid hosts.
        self._trust_center_domain: str = _comparable_trust_center_domain()

    def __call__(self, request: HttpRequest) -> HttpResponse:
        try:
            host = self.get_host_from_request(request)
        except DisallowedHost:
            # Malformed host header (e.g., XSS attack attempts with <script> tags)
            # Log at debug level since these are common automated attack attempts
            logger.debug("Rejected malformed host header (RFC 1034/1035 violation)")
            return HttpResponseBadRequest("Invalid host header")

        if not self.is_valid_host(host):
            logger.warning(f"Invalid host header rejected: {host}")
            return HttpResponseBadRequest("Invalid host header")

        return self.get_response(request)

    def get_host_from_request(self, request: HttpRequest) -> str:
        """
        Extract and normalize the host from the request.

        Normalization performed:
        - Strips any port from the host (e.g., 'example.com:8000' -> 'example.com')
        - Converts the host to lowercase

        Returns:
            str: The normalized, lowercased hostname with any port removed.
        """
        return normalize_host(request.get_host())

    def is_valid_host(self, host: str) -> bool:
        """
        Check if host is allowed with three-tier validation:
        1. Static hosts (in-memory set) - instant
        2. APP_BASE_URL check (parsed once at init) - instant
        3. Redis cache - microseconds
        4. Database query - only on cache miss

        Security: IP addresses are only allowed in the static hosts list.
        Custom domains must be FQDNs, not IPs.
        """
        # Tier 1: Static hosts (O(1) set lookup, no external calls)
        # These can include IPs for internal/development use
        if host in self.static_hosts:
            return True

        # Tier 2: Check APP_BASE_URL (parsed once at init, simple comparison)
        if self._app_host and host == self._app_host:
            return True

        # Tier 2.5: Trust center subdomains — pure string check, no DB
        if self._trust_center_domain:
            if host == self._trust_center_domain or host.endswith(f".{self._trust_center_domain}"):
                return True

        # Security check: Reject IP addresses for custom domains
        # Custom domains must be FQDNs only
        if self._is_ip_address(host):
            logger.warning(f"Rejected IP address in Host header: {host}")
            return False

        # Tier 3: Custom domains (Redis cache + DB fallback)
        return self._check_custom_domain(host)

    def _is_ip_address(self, host: str) -> bool:
        """
        Check if host is an IP address (IPv4 or IPv6).

        Returns:
            bool: True if host is an IP address, False otherwise.
        """
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return False

    def _check_custom_domain(self, host: str) -> bool:
        """
        Check if a custom domain is allowed, using Redis-backed caching.

        Returns:
            bool: True if the domain is allowed, False otherwise.

        Caching behavior:
        - Valid domains are cached for 24 hours (86400 seconds).
        - Invalid domains are cached for 5 minutes (300 seconds).

        Cache is explicitly invalidated when domains are added/removed/updated
        via the API (see invalidate_custom_domain_cache in teams.utils).
        """
        from django.core.cache import cache

        cache_key = f"allowed_host:{host}"

        # Try Redis cache first
        cached = cache.get(cache_key)
        if cached is not None:
            return cached  # type: ignore[no-any-return]

        # Cache miss - query database
        from sbomify.apps.teams.models import Workspace

        exists = Workspace.objects.filter(custom_domain=host).exists()

        # Cache result for 24 hours (valid domains) or 5 min (invalid)
        # Valid domains cached aggressively since they rarely change
        # Cache is invalidated explicitly when domains change
        # Invalid domains cached shorter to allow quick addition of new domains
        ttl = 86400 if exists else 300
        cache.set(cache_key, exists, ttl)

        return exists


class CustomDomainContextMiddleware:
    """
    Middleware to detect custom domains and attach workspace context to requests.

    This middleware runs after DynamicHostValidationMiddleware, so we know the host
    is already validated. It checks if the host is a custom domain and attaches
    the associated Team to the request.

    Performance:
    - Uses Redis caching similar to DynamicHostValidationMiddleware
    - Cache hit: microseconds (no DB query)
    - Cache miss: Single DB query to fetch Team, cached for 24 hours

    Attributes added to request:
    - request.is_custom_domain: Boolean indicating if on a custom domain
    - request.custom_domain_team: Team instance if on custom domain, None otherwise
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response
        # Parse APP_BASE_URL once at initialization
        self._app_host: str | None = None
        try:
            from urllib.parse import urlparse

            from django.conf import settings

            if settings.APP_BASE_URL:
                self._app_host = urlparse(settings.APP_BASE_URL).hostname
        except (ImportError, AttributeError, ValueError) as e:
            logger.debug(f"Could not parse APP_BASE_URL during middleware init: {e}")

        # Port-stripped like the hosts it is compared against — see the same
        # assignment in DynamicHostValidationMiddleware.
        self._trust_center_domain: str = _comparable_trust_center_domain()

    def __call__(self, request: HttpRequest) -> HttpResponse:
        try:
            host = normalize_host(request.get_host())
        except DisallowedHost:
            # Malformed host header - DynamicHostValidationMiddleware should have
            # caught this already, but handle it gracefully just in case
            logger.debug("Rejected malformed host header in CustomDomainContextMiddleware")
            return HttpResponseBadRequest("Invalid host header")

        # Short-circuit: trust center subdomains are handled here without
        # hitting _is_custom_domain (which would do a wasted DB/cache lookup
        # and pollute the is_custom_domain cache with negative entries).
        if self._trust_center_domain and host.endswith(f".{self._trust_center_domain}"):
            slug = host[: -(len(self._trust_center_domain) + 1)]
            team = self._get_team_for_slug(slug)
            if team is None:
                from django.http import HttpResponseNotFound

                return HttpResponseNotFound("Workspace not found")
            setattr(request, "is_custom_domain", True)
            setattr(request, "is_trust_center_subdomain", True)
            setattr(request, "custom_domain_team", team)
            return self.get_response(request)

        # Check BYOD custom domain (only reached for non-trust-center hosts)
        is_custom_domain = self._is_custom_domain(host)

        # Add custom domain attributes to request (see CustomDomainRequest protocol)
        # Using setattr to avoid type errors - this is a standard Django middleware pattern
        if is_custom_domain:
            team = self._get_team_for_domain(host)
            setattr(request, "is_custom_domain", True)
            setattr(request, "is_trust_center_subdomain", False)
            setattr(request, "custom_domain_team", team)

            if team and not team.custom_domain_validated and team.custom_domain_verification_failures:
                self._probe_soon(team, host)

            return self.get_response(request)

        # Not a custom domain or trust center subdomain
        setattr(request, "is_custom_domain", False)
        setattr(request, "is_trust_center_subdomain", False)
        setattr(request, "custom_domain_team", None)

        return self.get_response(request)

    def _is_custom_domain(self, host: str) -> bool:
        """
        Check if the host is a custom domain (not the main app domain).

        Returns:
            bool: True if this is a custom domain, False if it's the main app domain
        """
        # If it's the main app host, it's not a custom domain
        if self._app_host and host == self._app_host:
            return False

        # Static hosts are not custom domains
        static_hosts = frozenset(["sbomify-backend", "localhost", "127.0.0.1", "testserver"])
        if host in static_hosts:
            return False

        # If we get here, it could be a custom domain
        # We'll verify by checking if a team exists with this domain
        from django.core.cache import cache

        cache_key = f"is_custom_domain:{host}"
        cached = cache.get(cache_key)
        if cached is not None:
            return cached  # type: ignore[no-any-return]

        # Query database
        from sbomify.apps.teams.models import Workspace

        exists = Workspace.objects.filter(custom_domain=host).exists()
        cache.set(cache_key, exists, 86400)  # Cache for 24 hours

        return exists

    def _get_team_for_domain(self, host: str) -> "Workspace | None":
        """
        Get the Team instance associated with a custom domain.

        Uses Redis caching to minimize database queries.

        Returns:
            Team instance or None if not found
        """
        from django.core.cache import cache

        cache_key = f"custom_domain_team:{host}"

        # Try cache first
        cached_team_id = cache.get(cache_key)
        if cached_team_id is not None:
            from sbomify.apps.teams.models import Workspace

            try:
                team = Workspace.objects.get(pk=cached_team_id)
                if team.custom_domain == host:
                    return team
                # Domain was reassigned — cache is stale
                cache.delete(cache_key)
            except Workspace.DoesNotExist:
                # Cache is stale, clear it
                cache.delete(cache_key)

        # Cache miss or stale - query database
        from sbomify.apps.teams.models import Workspace

        try:
            team = Workspace.objects.get(custom_domain=host)
            # Cache the team ID for 24 hours
            cache.set(cache_key, team.pk, 86400)
            return team
        except Workspace.DoesNotExist:
            return None

    _SLUG_PATTERN = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?$")

    def _get_team_for_slug(self, slug: str) -> "Workspace | None":
        """Get a public Team instance for a trust center subdomain slug.

        Uses Redis caching to minimise database queries.  Invalid slugs and
        cache misses for non-existent slugs are negative-cached with a short
        TTL to prevent repeated DB lookups from random subdomain probing.

        Only returns teams with is_public=True, since trust center subdomains
        are only intended for public Trust Centers.
        """
        # Fast reject: validate slug format before any cache/DB lookup
        if not slug or len(slug) < 3 or len(slug) > 63 or not self._SLUG_PATTERN.match(slug):
            return None

        from django.core.cache import cache

        cache_key = f"trust_center_team:{slug}"
        cached_value = cache.get(cache_key)

        # Sentinel value for negative cache (slug doesn't exist)
        if cached_value == "__none__":
            return None

        if cached_value is not None:
            from sbomify.apps.teams.models import Workspace

            try:
                team = Workspace.objects.get(pk=cached_value, is_public=True)
                if team.slug == slug:
                    return team
                cache.delete(cache_key)
            except Workspace.DoesNotExist:
                cache.delete(cache_key)

        from sbomify.apps.teams.models import Workspace

        try:
            team = Workspace.objects.get(slug=slug, is_public=True)
            cache.set(cache_key, team.pk, 86400)
            return team
        except Workspace.DoesNotExist:
            # Negative-cache for 5 minutes to avoid repeated DB lookups
            cache.set(cache_key, "__none__", 300)
            return None

    def _probe_soon(self, team: "Workspace", host: str) -> None:
        """Clear the verification backoff of a domain that received a request.

        The client picks the Host header, so the request proves nothing and only
        the probe in teams.tasks can validate the domain. It does suggest DNS now
        points here, which is what the backoff was waiting for.
        """
        from sbomify.apps.teams.models import Workspace

        try:
            Workspace.objects.filter(pk=team.pk, custom_domain=host, custom_domain_validated=False).update(
                custom_domain_verification_failures=0
            )
        except Exception as e:
            logger.warning(f"Failed to reset verification backoff for {host}: {e}")


class RealIPMiddleware(MiddlewareMixin):
    """
    Middleware to correct the REMOTE_ADDR using X-Real-IP header set by Caddy.

    This ensures that logging, Sentry, and views see the correct client IP.
    """

    def process_request(self, request: Any) -> Any:
        client_ip = get_client_ip(request)
        if client_ip:
            request.META["REMOTE_ADDR"] = client_ip


_OIDC_URL_NAMES = frozenset({"openid_connect_login", "openid_connect_callback"})


def _provider_unreachable(exception: Exception) -> bool:
    """A network failure or a 5xx from the provider; bad URLs and 4xx are configuration errors and stay 500s."""
    if isinstance(exception, requests.HTTPError):
        return exception.response is not None and exception.response.status_code >= 500
    return isinstance(exception, (requests.ConnectionError, requests.Timeout))


class IdentityProviderUnavailableMiddleware(MiddlewareMixin):
    """
    Answer 503 instead of 500 when the identity provider cannot be reached during sign-in.

    allauth fetches the OpenID discovery document on every login and callback without
    catching network errors, so a provider outage surfaces as an unhandled exception.
    """

    def process_exception(self, request: HttpRequest, exception: Exception) -> HttpResponse | None:
        match = request.resolver_match
        if not _provider_unreachable(exception) or not match or match.url_name not in _OIDC_URL_NAMES:
            return None
        logger.warning("Identity provider unreachable during sign-in: %s", exception)
        return error_response(request, HttpResponse("Sign-in is unavailable. Try again in a minute.", status=503))


def _policy_has_report_uri(policy: str) -> bool:
    """True if any ``;``-separated directive in ``policy`` is a report-uri.

    Directive names are case-insensitive per the CSP spec; matching the directive
    at the start of each segment avoids false positives from a URL value in
    another directive that happens to contain the substring "report-uri".
    """
    return any(directive.strip().lower().startswith("report-uri") for directive in policy.split(";"))


class ContentSecurityPolicyMiddleware(MiddlewareMixin):
    """Attach a Content-Security-Policy header to responses.

    Ships in Report-Only mode by default (``settings.CSP_ENFORCE`` is False) so
    violations can be collected before the policy is enforced. The policy string
    itself comes from ``settings.CONTENT_SECURITY_POLICY``, with a ``report-uri``
    directive appended when ``settings.CSP_REPORT_URI`` is set (otherwise
    Report-Only violations only surface in the browser console). Responses that
    already carry a CSP header are left untouched.
    """

    def process_response(self, request: Any, response: HttpResponse) -> HttpResponse:
        policy = getattr(settings, "CONTENT_SECURITY_POLICY", "")
        if not policy:
            return response

        already_present = "Content-Security-Policy" in response or "Content-Security-Policy-Report-Only" in response
        if already_present:
            return response

        report_uri = getattr(settings, "CSP_REPORT_URI", "")
        # Only append when the policy doesn't already carry a report-uri directive
        # (it may come from the CONTENT_SECURITY_POLICY env var), and normalize any
        # trailing separator so we don't emit "…; ; report-uri …". The check is
        # directive-bound and case-insensitive so it won't false-match a URL that
        # happens to contain "report-uri" inside another directive's value.
        if report_uri and not _policy_has_report_uri(policy):
            policy = f"{policy.rstrip(' ;')}; report-uri {report_uri}"

        header = (
            "Content-Security-Policy"
            if getattr(settings, "CSP_ENFORCE", False)
            else "Content-Security-Policy-Report-Only"
        )
        response[header] = policy
        return response


class HtmxMessagesMiddleware:
    """Convert Django session messages to HX-Trigger for HTMX requests.

    Without this, views using messages.success()/error() with HTMX partial
    responses store messages in the session — they only appear on the next
    full page load instead of immediately as a toast.

    Views that already use htmx_success_response()/htmx_error_response() are
    unaffected — the middleware skips injection when the HX-Trigger already
    contains a "messages" key.
    """

    _REDIRECT_CODES = frozenset({301, 302, 303, 307, 308})

    _LEVEL_MAP: dict[int, str] = {
        messages.constants.SUCCESS: "success",
        messages.constants.ERROR: "error",
        messages.constants.WARNING: "warning",
        messages.constants.INFO: "info",
    }

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        response = self.get_response(request)

        if request.headers.get("HX-Request") != "true":
            return response

        # Redirect responses: convert to HX-Redirect so HTMX does a full
        # page navigation — messages stay in session for the new page.
        # Mutate in-place to preserve all headers and cookies.
        if response.status_code in self._REDIRECT_CODES:
            redirect_url = response.get("Location", "/")
            response.status_code = 200
            del response["Location"]
            response["HX-Redirect"] = redirect_url
            return response

        # Non-redirect: consume pending messages, inject into HX-Trigger
        storage = messages.get_messages(request)
        msg_list = []
        for message in storage:
            msg_type = self._LEVEL_MAP.get(message.level, "info")
            msg_list.append({"type": msg_type, "message": str(message)})

        if not msg_list:
            return response

        # Merge into existing HX-Trigger (don't override existing messages).
        # HX-Trigger supports two formats: plain event names ("my-event")
        # and JSON objects ({"my-event": true}). Non-dict JSON (arrays,
        # scalars) is not valid per the HTMX spec and is discarded.
        existing = response.get("HX-Trigger", "")
        if existing:
            try:
                trigger_data = json.loads(existing)
                if not isinstance(trigger_data, dict):
                    trigger_data = {}
            except (json.JSONDecodeError, ValueError):
                # Plain string may be comma-separated event names (e.g. "foo,bar")
                events = [name.strip() for name in existing.split(",") if name.strip()]
                trigger_data = {name: True for name in events}
            if "messages" not in trigger_data:
                trigger_data["messages"] = msg_list
        else:
            trigger_data = {"messages": msg_list}

        response["HX-Trigger"] = json.dumps(trigger_data)
        return response


def _carries_signed_token(request: HttpRequest) -> bool:
    """Whether the request's bearer token passes ``decode_personal_access_token()``.

    That checks the signature and the required claims, plus the expiry and
    audience on an OIDC token. It reads no database row, so a revoked token still
    passes here; the view's own auth refuses it before anything keeps the inflated
    body. A full check here would record every authentication twice.

    A token that fails here is refused before the view's auth ever sees it, so
    this records that rejection as the ``token_auth`` audit event itself, the same
    event (and level) the view would have written.
    """
    import jwt
    from jwt.exceptions import DecodeError

    from sbomify.apps.access_tokens.utils import _emit_token_auth_event, decode_personal_access_token

    scheme, _, token = request.META.get("HTTP_AUTHORIZATION", "").partition(" ")
    token = token.strip()
    if scheme.casefold() != "bearer" or not token:
        return False
    try:
        decode_personal_access_token(token)
    except DecodeError as e:
        _emit_token_auth_event(
            "failure",
            token=token,
            reason="expired" if isinstance(e.__cause__, jwt.ExpiredSignatureError) else "decode",
            source_ip=get_client_ip(request),
            attempted_action=f"{request.method} {request.path}",
        )
        return False
    return True


_GZIP_CHUNK = 64 * 1024

# How many gzip members one body may be made of. Clients write one. Files joined
# or compressed in blocks have more, and each costs work even when it is empty.
MAX_GZIP_MEMBERS = 1000


class _TooManyGzipMembers(ValueError):
    """The body has more than ``MAX_GZIP_MEMBERS`` members."""


class _InflatedBody(io.RawIOBase):
    """A gzip body inflated as it is read, a little at a time however much is asked for.

    Not ``gzip.GzipFile``, which goes through any number of empty members in one
    read, so the caller cannot stop it, and copies what is left at each of them.
    """

    def __init__(self, compressed: bytes) -> None:
        self._compressed = io.BytesIO(compressed)
        self._pending = b""
        self._members = 0
        self._member: Any = None

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        while pending := self._pending or self._compressed.read(_GZIP_CHUNK):
            if self._member is None:
                # Zeros may follow a member. Anything else begins another one.
                self._pending = pending = pending.lstrip(b"\0") if self._members else pending
                if not pending:
                    continue
                self._members += 1
                if self._members > MAX_GZIP_MEMBERS:
                    raise _TooManyGzipMembers
                self._member = zlib.decompressobj(wbits=31)  # 31: a gzip header and checksum
            chunk: bytes = self._member.decompress(pending, min(len(buffer), _GZIP_CHUNK))
            if self._member.eof:
                self._pending, self._member = self._member.unused_data, None
            else:
                self._pending = self._member.unconsumed_tail
            if chunk:
                buffer[: len(chunk)] = chunk
                return len(chunk)
        if self._member is not None:
            raise EOFError("The body ends inside a gzip member")
        return 0


class GzipRequestDecompressionMiddleware:
    """Decompress gzip-encoded request bodies.

    Clients sending large payloads (e.g. 50 MB+ SBOMs) can gzip the request
    body and set ``Content-Encoding: gzip``.  This middleware transparently
    decompresses the body so downstream code (CSRF, Django Ninja, views)
    sees normal uncompressed data.

    A size limit (``settings.GZIP_REQUEST_MAX_SIZE``, the ceiling an uncompressed
    body gets) guards against zip bombs, and ``MAX_GZIP_MEMBERS`` against a body
    of many members that inflate to little.

    This runs before any view checks who is asking, so only a caller holding a
    token we signed gets this far, and the body is measured here, not kept. It is
    inflated into memory by the view that reads it, which has its own auth and
    its own ceiling. Browsers never compress request bodies; the upload clients
    that do all send a bearer token.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        raw_encoding = request.META.get("HTTP_CONTENT_ENCODING", "")
        if not raw_encoding:
            return self.get_response(request)

        encodings = [part.strip().lower() for part in raw_encoding.split(",") if part.strip()]
        if not encodings or "gzip" not in encodings:
            return self.get_response(request)

        if encodings != ["gzip"]:
            logger.warning("Rejected unsupported multiple Content-Encoding: %s", raw_encoding)
            return HttpResponseBadRequest("Unsupported multiple Content-Encoding values")

        if not _carries_signed_token(request):
            return JsonResponse(
                {
                    "detail": "A compressed request body needs a valid API token",
                    "error_code": ErrorCode.UNAUTHORIZED.value,
                },
                status=401,
            )

        max_size: int = getattr(settings, "GZIP_REQUEST_MAX_SIZE", 200 * 1024 * 1024)

        # Not request.body: that is held to the ceiling for forms and JSON
        # calls, and a compressed artifact is larger than that.
        try:
            compressed = read_body(request, max_size)
        except Exception:
            return HttpResponseBadRequest("Failed to read request body")
        if compressed is None:
            return HttpResponseBadRequest(f"Compressed request body exceeds the {max_size} byte limit")

        inflated = WorkingMemory()
        try:
            with _InflatedBody(compressed) as body:
                while chunk := body.read(_GZIP_CHUNK):
                    inflated.add(chunk)
                    if inflated.length > max_size:
                        logger.warning("Gzip request body exceeded %d byte limit from %s", max_size, request.path)
                        return HttpResponseBadRequest(f"Decompressed request body exceeds the {max_size} byte limit")
        except _TooManyGzipMembers:
            logger.warning("Gzip request body for %s has more than %d members", request.path, MAX_GZIP_MEMBERS)
            return HttpResponseBadRequest(f"Compressed request body has more than {MAX_GZIP_MEMBERS:,} gzip members")
        except (EOFError, zlib.error):
            logger.warning("Invalid gzip data in request body for %s", request.path)
            return HttpResponseBadRequest("Invalid gzip data in request body")

        logger.debug("Gzip request body for %s: %d -> %d bytes", request.path, len(compressed), inflated.length)
        # Handed on as an unread stream of a stated length, not as request.body.
        # Whatever reads it next then holds the inflated size to its own
        # ceiling: DATA_UPLOAD_MAX_MEMORY_SIZE for request.body, the route's own
        # for read_body. Left in request._body it would skip both.
        del request._body  # noqa: SLF001 (intentional Django internal access)
        request._stream = io.BufferedReader(_InflatedBody(compressed))  # noqa: SLF001
        request._read_started = False  # type: ignore[attr-defined]  # noqa: SLF001 (not in django-stubs)
        request.META["CONTENT_LENGTH"] = str(inflated.length)
        request.working_memory = inflated  # type: ignore[attr-defined]  # for LargeUploadMiddleware
        del request.META["HTTP_CONTENT_ENCODING"]

        return self.get_response(request)


class BearerAuthCsrfExemptMiddleware:
    """Exempt bearer/token API requests from CSRF enforcement.

    ``NinjaAPI(csrf=True)`` enforces CSRF for *every* request (it is global and runs
    before auth), including Personal Access Token clients that carry no CSRF cookie —
    which would 403 every programmatic API mutation. CSRF only protects
    cookie/session-authenticated requests: a CSRF attacker rides the victim's cookies
    and *cannot* set an ``Authorization`` header (browsers never send it cross-site and
    CORS preflight blocks it). So a request bearing a token header is, by construction,
    not a CSRF vector.

    For such requests we set ``request._dont_enforce_csrf_checks`` — honoured both by
    Django's ``CsrfViewMiddleware`` and by Ninja's ``check_csrf`` (which delegates to
    it) — leaving full CSRF enforcement in place for cookie/session requests.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        if request.META.get("HTTP_AUTHORIZATION", "").lower().startswith(("bearer ", "token ")):
            # Django-internal flag honoured by CsrfViewMiddleware / Ninja's check_csrf.
            request._dont_enforce_csrf_checks = True  # type: ignore[attr-defined]  # noqa: SLF001
        return self.get_response(request)


class ApiVersionDeprecationMiddleware:
    """Announce that /api/v1/ is going away, on every v1 response.

    RFC 9745 (Deprecation) and RFC 8594 (Sunset) describe a resource, not a
    field, so they belong on the whole version rather than on the handful of
    endpoints v2 renamed. A client that never reads our docs still sees the
    date and the replacement in the headers of every call it already makes.

    The dates live in settings so ops can move them without a code change.
    ``API_V1_DEPRECATED_ON`` unset turns the headers off entirely;
    ``API_V1_SUNSET`` stays unset until a retirement date is actually
    committed to, because Sunset is a promise and Deprecation is not.
    """

    #: rel values per RFC 8288. "successor-version" is the replacement, and
    #: "deprecation" points at the human explanation. Relative references,
    #: which the RFC permits: an absolute form would need the scheme and host
    #: reconstructed from the request, and both lie behind a proxy.
    _LINK = '</api/v2/docs>; rel="successor-version", </api/v1/docs>; rel="deprecation"'

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        response = self.get_response(request)
        if not request.path.startswith("/api/v1/"):
            return response

        deprecation = getattr(settings, "API_V1_DEPRECATED_ON", None)
        if deprecation is None:
            return response

        # RFC 9745 carries a Structured Fields Date, which is "@" and a unix
        # timestamp. Not an HTTP-date; that is Sunset's format.
        response["Deprecation"] = f"@{int(deprecation.timestamp())}"

        # Deprecation and Sunset are separate statements on purpose: v1 is
        # deprecated, and v1 is not going away for a long time. A Sunset
        # header is a promise of a date, so none is sent until one is set.
        sunset = getattr(settings, "API_V1_SUNSET", None)
        if sunset is not None:
            response["Sunset"] = http_date(sunset.timestamp())

        # Appended, not assigned: Link is comma-joinable and a view may
        # already carry one (pagination, hypermedia).
        existing = response.get("Link")
        response["Link"] = f"{existing}, {self._LINK}" if existing else self._LINK
        return response


class RenamedSessionKeysMiddleware:
    """Move session values written under a key's old name to its new one.

    Removable once every session older than this middleware has expired (SESSION_COOKIE_AGE).
    """

    _RENAMED = {"current_team": "current_workspace", "user_teams": "user_workspaces"}

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        # A request without a session cookie has no session to load or migrate.
        if settings.SESSION_COOKIE_NAME in request.COOKIES:
            session = request.session
            for old, new in self._RENAMED.items():
                if old in session:
                    session.setdefault(new, session.pop(old))
        return self.get_response(request)


class TrustCenterSessionScopeMiddleware:
    """Keep a Trust Center session to its own host, routes and workspace.

    A session handed over to a Trust Center host (see
    ``core/services/trust_center_session.py``) is anonymous wherever it may not
    act. Anywhere it may, the request carries the one workspace it is scoped to,
    which ``check_component_access`` holds every artifact to.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        from django.contrib.auth.models import AnonymousUser

        from sbomify.apps.core.services.trust_center_session import SESSION_HOST_KEY, scoped_session_allows

        if request.session.get(SESSION_HOST_KEY):
            if scoped_session_allows(request):
                setattr(request, "trust_center_scope_team", getattr(request, "custom_domain_team", None))
            else:
                request.user = AnonymousUser()
        return self.get_response(request)
