import json
import math
from copy import deepcopy
from datetime import datetime, timedelta
from enum import Enum
from importlib.metadata import PackageNotFoundError, version
from typing import Any

from django.conf import settings
from django.core.exceptions import RequestDataTooBig
from django.core.serializers.json import DjangoJSONEncoder
from django.http import HttpRequest, HttpResponse
from django.utils.module_loading import import_string
from ninja import NinjaAPI
from ninja.errors import Throttled, ValidationErrorContext
from ninja.errors import ValidationError as NinjaValidationError
from ninja.parser import Parser
from ninja.renderers import JSONRenderer

from sbomify.api_schema_variants import SchemaVariants
from sbomify.api_versioning import clone_router
from sbomify.apps.access_tokens.throttling import AccessTokenRateThrottle, AnonymousIPRateThrottle
from sbomify.apps.core.parse_budget import parsed_size_estimate
from sbomify.apps.core.schemas import DEFAULT_ERROR_CODE_BY_STATUS

try:
    __version__ = version("sbomify")
except PackageNotFoundError:
    __version__ = "0.2.0"  # Fallback to current version


class _UTCZEncoder(DjangoJSONEncoder):
    """JSON encoder that serializes UTC datetimes with Z suffix per RFC 3339."""

    def default(self, o: Any) -> Any:
        if isinstance(o, datetime) and o.tzinfo is not None and o.utcoffset() == timedelta(0):
            return o.strftime("%Y-%m-%dT%H:%M:%SZ")
        if isinstance(o, Enum):
            return o.value
        return super().default(o)


class UTCZRenderer(JSONRenderer):
    encoder_class = _UTCZEncoder

    def render(self, request: HttpRequest, data: Any, *, response_status: int) -> Any:
        """Fill in ``error_code`` when the view left it out.

        Around two hundred error returns ship a bare ``detail``, so a client
        branching on the code reads null and has to fall back to matching the
        prose, which is not a contract. Deriving it from the status here covers
        every route at once, including ninja's own 422 and the throttle
        handler below, and means a new error cannot ship uncoded. A view that
        names its own code always wins.
        """
        if response_status >= 400 and isinstance(data, dict) and "detail" in data and data.get("error_code") is None:
            if default := DEFAULT_ERROR_CODE_BY_STATUS.get(response_status):
                data = {**data, "error_code": default.value}
        return super().render(request, data, response_status=response_status)


# How a 422 for a payload that fails its schema is kept short: the first few
# errors, each clipped, and past a thousand only the count, because building
# the list is itself a dict for every error.
_VALIDATION_ERRORS_SHOWN = 10
_VALIDATION_ERRORS_LISTED_UP_TO = 1000
_VALIDATION_TEXT_MAX = 300
# A list of no more than the errors shown, and no longer than this in all, goes out as ninja wrote it.
_VALIDATION_UNCHANGED_UP_TO = 4096


def _clipped(value: Any) -> Any:
    return value[:_VALIDATION_TEXT_MAX] if isinstance(value, str) else value


class _TooManyValues(ValueError):
    """What ``BudgetedParser`` refuses a body with. Ninja wraps it, and ``on_exception`` reads it back."""


_TOO_MANY_VALUES = "This request holds too many small values to process at once. Send it in smaller parts."


class BudgetedParser(Parser):
    """Ninja's JSON parser, refusing a body that would parse into many times its size.

    Django holds the body to ``DATA_UPLOAD_MAX_MEMORY_SIZE``, but a body of tiny
    values still becomes a great many objects, and where they fail a schema
    pydantic keeps an error for each one: several hundred bytes apiece, and
    one for every member of a union that tried the value. Sized from the
    bytes, at five times the ceiling. The densest real call measured, four
    thousand full triage decisions, comes to two thirds of that, and a body
    of plain text at the ceiling to two fifths.
    """

    def parse_body(self, request: HttpRequest) -> Any:
        body = request.body
        if parsed_size_estimate(body) > 5 * settings.DATA_UPLOAD_MAX_MEMORY_SIZE:
            raise _TooManyValues
        return json.loads(body)


class CachedSchemaNinjaAPI(NinjaAPI):
    """NinjaAPI that builds its OpenAPI document once per process.

    ninja regenerates the whole document on every hit to ``/openapi.json``:
    one pydantic ``model_json_schema`` call per request and response model,
    each re-deduplicating its own definitions. With ~175 paths and ~630
    component schemas that is about a second of CPU per request, for a
    document that cannot change once the routers are mounted.

    Keyed on ``path_prefix`` because the same API object renders a different
    document for each prefix it is mounted under. Callers get a deep copy, so
    one that edits the dict it was handed cannot corrupt what the next request
    serves; copying costs milliseconds, generating costs the second.
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("parser", BudgetedParser())
        super().__init__(*args, **kwargs)
        self._openapi_schema_cache: dict[str, Any] = {}

    def validation_error_from_error_contexts(
        self, error_contexts: list[ValidationErrorContext[Any]]
    ) -> NinjaValidationError:
        """The 422 for a payload that fails its schema, in bounded space.

        Ninja's own lists every error. One invalid list item can be several
        errors, and an enum error spells out every allowed value twice, so
        2 KB of invalid licences was answered with 24 MB. A short list is
        ninja's own, unchanged. A longer one is cut to the first few errors,
        without their context and with long text clipped, and says how many
        more there are.
        """
        total = sum(context.pydantic_validation_error.error_count() for context in error_contexts)
        if total > _VALIDATION_ERRORS_LISTED_UP_TO:
            return NinjaValidationError([{"type": "too_many_errors", "loc": [], "msg": f"{total} validation errors"}])
        own = super().validation_error_from_error_contexts(error_contexts)
        if total <= _VALIDATION_ERRORS_SHOWN and len(str(own.errors)) <= _VALIDATION_UNCHANGED_UP_TO:
            return own
        errors = own.errors
        shown: list[dict[str, Any]] = [
            {"type": error["type"], "loc": [_clipped(part) for part in error["loc"]], "msg": _clipped(error["msg"])}
            for error in errors[:_VALIDATION_ERRORS_SHOWN]
        ]
        if total > len(shown):
            shown.append({"type": "more_errors", "loc": [], "msg": f"and {total - len(shown)} more"})
        return NinjaValidationError(shown)

    def on_exception(self, request: HttpRequest, exc: Any) -> HttpResponse:
        """Tell the caller why ``BudgetedParser`` refused a body.

        Ninja answers whatever a parser raises with "Cannot parse request
        body", which sends the owner of valid JSON looking for a syntax error.
        """
        if isinstance(getattr(exc, "__cause__", None), _TooManyValues):
            return self.create_response(request, {"detail": _TOO_MANY_VALUES}, status=400)
        return super().on_exception(request, exc)

    def get_openapi_schema(self, *, path_prefix: str | None = None, path_params: dict[str, Any] | None = None) -> Any:
        if path_prefix is None:
            path_prefix = self.get_root_path(path_params or {})
        schema = self._openapi_schema_cache.get(path_prefix)
        if schema is None:
            # Racing threads may both build it; the result is identical, so
            # the last write winning is harmless and no lock is needed.
            schema = super().get_openapi_schema(path_prefix=path_prefix)
            self._openapi_schema_cache[path_prefix] = schema
        return deepcopy(schema)


api = CachedSchemaNinjaAPI(
    # CSRF protects cookie/session-authenticated requests. Personal Access Token
    # (bearer) clients are exempted by BearerAuthCsrfExemptMiddleware so the API stays
    # usable for programmatic clients (which carry no CSRF cookie and cannot be a CSRF
    # vector). See sbomify/apps/core/middleware.py.
    csrf=True,
    # Two complementary global throttles, because each returns no cache key for
    # the other's population: the token one keys on the AccessToken pk and skips
    # anonymous callers, the anonymous one keys on client IP and skips requests
    # that resolved a token. Together they cover every route, including the
    # auth=None public ones, without decorating each endpoint.
    #
    # A per-operation throttle replaces this whole list rather than adding to
    # it, so any endpoint declaring its own must re-list every global throttle
    # it still wants. The artifact-upload routes are the example: they pass
    # AccessTokenRateThrottle alongside AccessTokenHeavyRateThrottle for that
    # reason, and being PAT-only they have no need of the anonymous one.
    throttle=[AccessTokenRateThrottle(), AnonymousIPRateThrottle()],
    renderer=UTCZRenderer(),
    title="sbomify API",
    version=__version__,
    description="""
A comprehensive API for managing Software Bill of Materials (SBOM) and document artifacts.

## Features

- **Product Management**: Create and organize products with identifiers and external links
- **Component & Artifact Management**: Handle components, SBOMs, and documents with security analysis
- **Release Management**: Tag and organize artifacts by product releases with download capabilities
- **Workspace Collaboration**: Multi-user access with role-based permissions
- **Public & Private Access**: Flexible sharing and access controls with signed URLs for private components
- **Vulnerability Scanning**: Integrated security analysis with OSV database
- **Signed URL Security**: Time-limited, secure access to private components without authentication

## Authentication

This API supports two authentication methods:

- **Session Authentication**: For web application users (login required)
- **Personal Access Tokens**: For programmatic API access (Bearer token in Authorization header)

Most endpoints require authentication. Public endpoints are clearly marked.

## Rate Limiting

API requests are subject to rate limiting to ensure fair usage and system stability.
    """.strip(),
    openapi_url="/openapi.json",
    docs_url="/docs",
    urls_namespace="api-1",
    openapi_extra={
        "info": {
            "contact": {
                "name": "sbomify Support",
                "url": "https://sbomify.com",
                "email": "hello@sbomify.com",
            },
            "license": {
                "name": "Apache 2.0 with Commons Clause",
                "url": "https://raw.githubusercontent.com/sbomify/sbomify/refs/heads/master/LICENSE",
            },
        },
        "tags": [
            {
                "name": "SBOMs",
                "description": "Manage Software Bill of Materials with upload, validation, and security analysis. "
                "SBOMs are automatically scanned for vulnerabilities and compliance.",
            },
            {
                "name": "Documents",
                "description": "Upload and manage document artifacts like security advisories, compliance reports, "
                "and technical documentation associated with your components.",
            },
            {
                "name": "Components",
                "description": "Organize and manage software components that contain SBOMs and documents. "
                "Components provide logical grouping and access control.",
            },
            {
                "name": "Products",
                "description": "Structure your software inventory with products that group components and "
                "are organized by releases.",
            },
            {
                "name": "Releases",
                "description": "Tag and manage product releases with downloadable artifacts and version tracking. "
                "Create public or private releases with secure access controls.",
            },
            {
                "name": "Access Tokens",
                "description": "Manage API authentication tokens for programmatic access to sbomify. "
                "Create and revoke personal access tokens for secure API integration.",
            },
            {
                "name": "Workspaces",
                "description": "Manage workspace settings, members, branding, and collaboration features. "
                "Control access and permissions across your organization.",
            },
            {
                "name": "Billing",
                "description": "Manage subscription plans, usage tracking, and billing operations. "
                "View current plan limits and upgrade options.",
            },
            {
                "name": "Notifications",
                "description": "Retrieve system notifications, alerts, and updates relevant to the "
                "current user and workspace.",
            },
            {
                "name": "Vulnerability Scanning",
                "description": "Configure and manage vulnerability scanning providers including OSV and "
                "Dependency Track. View scanning statistics and configure workspace preferences.",
            },
            {
                "name": "Audit Log",
                "description": "Read and export a workspace's append-only audit log, and set how long it is kept. "
                "Owners and admins on the Enterprise plan.",
            },
            {
                "name": "Licensing",
                "description": "List licenses and validate license expressions.",
            },
            {
                "name": "Internal",
                "description": "Internal endpoints for infrastructure integration. These endpoints are "
                "restricted from external access at the proxy level.",
            },
        ],
    },
)


def _register_throttle_handler(api_object: NinjaAPI) -> None:
    """429 with a Retry-After header (#1060); ninja's default HttpError handler drops exc.wait.

    Registered per API object, because an exception handler belongs to the
    instance it is registered on: v2 declares the same global throttles, and
    without its own handler a throttled /api/v2/ call answered a bare 429
    with no backoff hint, the regression #1060 fixed once already.
    """

    @api_object.exception_handler(Throttled)
    def _on_throttled(request: Any, exc: Throttled) -> Any:
        response = api_object.create_response(request, {"detail": "Too many requests."}, status=429)
        if exc.wait is not None:
            # Round up (never below 1s) so a fractional wait doesn't truncate to 0
            # and invite clients to retry too early into the throttle.
            response["Retry-After"] = str(max(1, math.ceil(exc.wait)))
        return response


def _register_too_big_handler(api_object: NinjaAPI) -> None:
    """413 in the API's own JSON for a body over ``DATA_UPLOAD_MAX_MEMORY_SIZE``.

    Django raises it when ninja reaches for the body, before anything is
    parsed. Ninja has no handler of its own, so the caller got Django's bare
    400 page. Registered per API object, for the reason given above.
    """

    @api_object.exception_handler(RequestDataTooBig)
    def _on_too_big(request: Any, exc: RequestDataTooBig) -> Any:
        detail = f"Request body over {settings.DATA_UPLOAD_MAX_MEMORY_SIZE} bytes."
        return api_object.create_response(request, {"detail": detail}, status=413)


_register_throttle_handler(api)
_register_too_big_handler(api)


# Every router is mounted once per API version. v1 is the surface we shipped;
# v2 serves the same views under the vocabulary the product actually uses.
MOUNTS: tuple[tuple[str, str], ...] = (
    ("/sboms", "sbomify.apps.sboms.apis.router"),
    ("/documents", "sbomify.apps.documents.apis.router"),
    ("/", "sbomify.apps.documents.access_apis.router"),
    ("/workspaces", "sbomify.apps.teams.apis.router"),
    ("/", "sbomify.apps.core.apis.router"),
    ("/", "sbomify.apps.core.cle_apis.router"),
    ("/billing", "sbomify.apps.billing.apis.router"),
    ("/notifications", "sbomify.apps.notifications.apis.router"),
    ("/vulnerability-scanning", "sbomify.apps.vulnerability_scanning.apis.router"),
    ("/licensing", "sbomify.apps.licensing.api.router"),
    ("/plugins", "sbomify.apps.plugins.apis.router"),
    ("/compliance", "sbomify.apps.compliance.apis.router"),
    ("/controls", "sbomify.apps.controls.apis.router"),
    ("/advisories", "sbomify.apps.security_advisories.apis.router"),
    ("/tea-subscriptions", "sbomify.apps.tea.subscriptions_api.router"),
    ("/audit", "sbomify.apps.audit.apis.router"),
    ("/internal", "sbomify.apps.teams.apis.internal_router"),
    ("/auth/oidc", "sbomify.apps.oidc.apis.router"),
)

# Both API objects are bound before either is mounted, and that ordering is
# load-bearing rather than tidy. add_router resolves and attaches its routers
# straight away, so the mount below mutates module-level Router objects. If
# anything imported during that mount reaches sbomify.urls, its
# ``from sbomify.apis import api, api_v2`` runs against a half-executed module:
# with api_v2 defined further down, that is an ImportError, python drops
# sbomify.apis from sys.modules, and the retry finds the routers already
# attached and dies with a ConfigError naming /sboms. The real fault is then
# invisible, buried under a cascade blaming the wrong line.

api_v2 = CachedSchemaNinjaAPI(
    version="2.0.0",
    urls_namespace="api-2",
    csrf=True,
    throttle=[AccessTokenRateThrottle(), AnonymousIPRateThrottle()],
    renderer=UTCZRenderer(),
    title="sbomify API",
    description=(
        "Version 2 of the sbomify API. Same resources as v1, named the way the "
        "product names them: artifacts rather than sboms, workspaces rather "
        "than teams.\n\n"
        "See /api/v1/docs for the version this replaces."
    ),
)

for _prefix, _dotted in MOUNTS:
    api.add_router(_prefix, _dotted)


# ---------------------------------------------------------------------------
# v2
#
# Same views, same handlers, one vocabulary. The v1 surface grew a prefix named
# for SBOMs that now holds eight artifact types, a path parameter still called
# team_key under a prefix already renamed to /workspaces/, and a resource that
# answers on both /sboms/{id} and /sboms/sbom/{id}. None of that can be fixed
# in place without breaking callers, which is what a second version is for.
# ---------------------------------------------------------------------------

# Prefixes that differ from v1. Anything absent keeps its v1 prefix.
V2_PREFIXES: dict[str, str] = {
    "sbomify.apps.sboms.apis.router": "/artifacts",
}

# Path parameters renamed across every router. The view keeps its own argument
# name; ``clone_router`` wraps it so ninja sees the new one.
V2_PARAM_RENAMES: dict[str, str] = {
    "team_key": "workspace_key",
    "sbom_id": "artifact_id",
}

# Literal segments rewritten inside a router's own paths, applied longest
# first so /artifact/vex is not shortened before /artifact is considered.
V2_SEGMENTS: dict[str, dict[str, str]] = {
    # The prefix already says artifacts, so the segment repeating it goes, and
    # /sbom/{id} collapses onto /{id} where the other verbs already live.
    "sbomify.apps.sboms.apis.router": {"/artifact/": "/", "/sbom/": "/"},
    # Access requests are the last routes still under the old noun.
    "sbomify.apps.documents.access_apis.router": {"/teams/": "/workspaces/"},
    # An artifact's releases are declared in the core router, which mounts at
    # the root, so the /artifacts prefix above never reaches them. Renaming the
    # mount is not enough: a literal path inside another router keeps whatever
    # noun it was written with.
    "sbomify.apps.core.apis.router": {"/sboms/": "/artifacts/"},
}


def _v2_path_rewriter(dotted: str) -> Any:
    segments = V2_SEGMENTS.get(dotted)
    if not segments:
        return None

    def rewrite(path: str) -> str:
        for old, new in sorted(segments.items(), key=lambda kv: -len(kv[0])):
            if path.startswith(old):
                return new + path[len(old) :]
        return path

    return rewrite


# One instance for the whole version, because it caches: the OpenAPI document
# keys components by model name, so a schema converted twice would render as
# two components that only differ by identity.
_register_throttle_handler(api_v2)
_register_too_big_handler(api_v2)

_v2_schemas = SchemaVariants()

# Replayed for v2 with one exception. The internal router is auth=None on
# purpose, secured by proxy rules pinned to /api/v1/internal/* with a client
# allowlist; replaying it would publish those endpoints, unauthenticated, at
# /api/v2/internal/* where no rule matches. Operators call v1 directly.
V2_EXCLUDED: frozenset[str] = frozenset({"sbomify.apps.teams.apis.internal_router"})

for _prefix, _dotted in MOUNTS:
    if _dotted in V2_EXCLUDED:
        continue
    api_v2.add_router(
        V2_PREFIXES.get(_dotted, _prefix),
        clone_router(
            import_string(_dotted),
            rewrite_path=_v2_path_rewriter(_dotted),
            param_renames=V2_PARAM_RENAMES,
            rewrite_response=lambda _path, _status, schema: _v2_schemas.response(schema),
            convert_request=_v2_schemas.request,
        ),
    )


# Struck through in /api/v1/docs and flagged in generated clients. This runs
# after the v2 block on purpose: clone_router builds new Operation objects, so
# marking the originals now touches v1 alone. Doing it before the clone would
# have marked v2 deprecated on the day it shipped.
#
# Keyed on the deprecation, not the sunset: v1 is deprecated the day v2 ships,
# while a retirement date may never be set at all.
if getattr(settings, "API_V1_DEPRECATED_ON", None) is not None:
    for _prefix, _router in api._routers:
        for _path_view in _router.path_operations.values():
            for _operation in _path_view.operations:
                _operation.deprecated = True
