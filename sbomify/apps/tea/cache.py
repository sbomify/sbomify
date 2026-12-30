"""TEA API response caching utilities.

Provides namespaced cache keys, a ``@tea_cached`` decorator for Django Ninja
endpoints, and workspace-wide invalidation.

Every key carries its workspace's generation, a random value kept under a key of
its own. Invalidating a workspace deletes that one key: the next request starts a
new generation, and the entries of the old one are never read again and expire.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable
from functools import wraps
from importlib.metadata import version
from typing import TYPE_CHECKING, Any
from uuid import uuid4

from django.conf import settings
from django.core.cache import cache
from django.http import HttpRequest

from sbomify.apps.core.url_utils import is_workspace_host
from sbomify.logging import getLogger

if TYPE_CHECKING:
    from sbomify.apps.teams.models import Workspace

log = getLogger(__name__)

TEA_CACHE_PREFIX = "tea"

# Entries are pickled libtea models, so each libtea release reads only its own: an
# older release's pickle loads without error into the new classes and then
# serializes without the fields that were renamed.
LIBTEA_VERSION = version("libtea")

# Attribute name used to pass the resolved Team from the decorator to the endpoint.
# Set on HttpRequest by @tea_cached; read by endpoints as ``request.tea_team``.
TEA_TEAM_ATTR = "tea_team"


def _generation_key(workspace_key: str) -> str:
    return f"{TEA_CACHE_PREFIX}:{workspace_key}:generation"


def tea_cache_key(workspace_key: str, *parts: str) -> str | None:
    """Build a TEA cache key in the workspace's current generation. None while nothing can be cached.

    Build it before reading what the response is made of. A change that lands in
    between then leaves the response under the old generation, where nothing looks.

    A generation is random, not a count: Redis may evict it, and a count starting
    over would bring back entries that were invalidated.
    """
    ttl = settings.TEA_CACHE_TTL
    if not ttl:
        return None
    try:
        generation = cache.get_or_set(_generation_key(workspace_key), lambda: uuid4().hex, ttl)
    except Exception:
        log.exception("Failed to read the TEA cache generation of workspace %s", workspace_key)
        return None
    return f"{TEA_CACHE_PREFIX}:{workspace_key}:{generation}:{LIBTEA_VERSION}:{':'.join(parts)}"


def hash_key_part(value: str) -> str:
    """Hash a user-controlled value for safe use in cache keys."""
    return hashlib.sha256(value.encode()).hexdigest()[:16]


def cache_origin(request: HttpRequest, team: Workspace) -> str | None:
    """The key part for the address a response's links start with. None when the response must not be cached.

    On a workspace's own domain the links repeat the Host header, and a caller can
    spell one domain in any number of ways (case, port). Only the
    workspace's spelling is cached: the others would each add a key, and folded into
    one they would hand a caller's port to everyone. On any other host the links
    come from settings, so the host does not matter.
    """
    if not getattr(request, "is_custom_domain", False):
        return "app"
    host = request.get_host()
    if not is_workspace_host(host, team):
        return None
    return hash_key_part(f"{request.scheme}://{host}")


def get_tea_cache(key: str | None) -> Any | None:
    """Get from cache. Returns None on a cache miss, and for a response that is not cached (no key)."""
    if key is None:
        return None
    try:
        return cache.get(key)
    except Exception:
        log.exception("Failed to read TEA cache key %s", key)
        return None


def set_tea_cache(key: str | None, value: Any) -> None:
    """Set cache with configured TTL. No-op for a response that is not cached (no key)."""
    if key is None:
        return
    try:
        cache.set(key, value, settings.TEA_CACHE_TTL)
    except Exception:
        log.exception("Failed to write TEA cache key %s", key)


def invalidate_tea_cache(workspace_key: str) -> None:
    """Stop serving every TEA cache entry of a workspace, with one Redis command."""
    if not settings.TEA_CACHE_TTL:
        return
    try:
        cache.delete(_generation_key(workspace_key))
    except Exception:
        log.exception("Failed to invalidate TEA cache for workspace %s", workspace_key)


# ---------------------------------------------------------------------------
# Decorator
# ---------------------------------------------------------------------------


def tea_cached(key_builder: Callable[..., tuple[str, ...] | None]) -> Callable[..., Any]:
    """Caching decorator for TEA API endpoints.

    Handles workspace resolution and response caching so that endpoints
    contain only business logic.

    ``key_builder`` receives the **same keyword arguments** as the endpoint
    (excluding ``request``) and must return a tuple of strings that form the end
    of the cache key, or None not to cache the response. These endpoints are
    anonymous, so a key may hold only what this server published or a parameter
    with few values, never free text a caller chose.

    The resolved ``Workspace`` instance is set on ``request.tea_team`` so the
    endpoint can access it without calling ``get_team_or_400`` itself.

    Only explicit ``(200, body)`` response tuples are cached; error responses
    pass through uncached.

    Note: This decorator relies on ``@functools.wraps`` to preserve the
    original function's signature, which Django Ninja uses for parameter
    introspection and OpenAPI schema generation.

    Usage::

        @router.get("/product/{uuid}", ...)
        @tea_cached(lambda uuid, **_: ("product", uuid))
        def get_product(request, uuid, workspace_key=None):
            team = request.tea_team
            ...
    """
    from sbomify.apps.tea.utils import get_team_or_400

    def decorator(func: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(func)
        def wrapper(request: HttpRequest, **kwargs: Any) -> Any:
            workspace_key = kwargs.get("workspace_key")
            team_or_error = get_team_or_400(request, workspace_key, func.__name__)
            if isinstance(team_or_error, tuple):
                return team_or_error
            team = team_or_error
            setattr(request, TEA_TEAM_ATTR, team)

            try:
                parts = key_builder(**kwargs)
            except Exception:
                log.exception("Failed to build cache key for %s with kwargs=%s", func.__name__, list(kwargs.keys()))
                return func(request, **kwargs)

            origin = cache_origin(request, team)
            cache_key = tea_cache_key(team.key, origin, *parts) if parts and origin else None
            cached = get_tea_cache(cache_key)
            if cached is not None:
                return cached

            response = func(request, **kwargs)

            # Only cache explicit (200, body) tuples — the Django Ninja convention.
            is_cacheable = isinstance(response, tuple) and len(response) == 2 and response[0] == 200
            if is_cacheable:
                set_tea_cache(cache_key, response)

            return response

        return wrapper

    return decorator
