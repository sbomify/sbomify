"""Serve the last good copy of a public Trust Center page when Postgres is down.

A Trust Center is read far more than it changes, and nearly all of its traffic
is anonymous. When the database stops answering — a failover, a host stalled by
a snapshot, a connection storm — every page still fails, because the workspace
lookup in ``CustomDomainContextMiddleware`` and the session load both query it
before a view runs. Visitors then get an error page for content that has not
changed in days.

``TrustCenterStaleCacheMiddleware`` keeps a copy of each public page in the
default cache (Redis in production, a separate service from Postgres) and, when
a request fails because the database is unavailable, answers with that copy
instead. Only content any anonymous visitor would see is stored:

* the host is a Trust Center (custom domain or Trust Center subdomain), spelled
  as the workspace spells it,
* the path is one of a fixed set, or its view vouches for it with
  ``keep_outage_copy``,
* a plain ``GET`` with no query string, no session or auth credentials and no
  HTMX headers,
* a complete ``200`` response that sets no cookie, is not marked private or
  ``no-store``, and is at most ``TRUST_CENTER_STALE_CACHE_MAX_BYTES``.

Anything else — gated documents behind a Trust Center session, signed-in users,
forms, downloads — is never cached, so it can never be replayed to someone else.

A visitor writes the URL, and any number of URLs can lead to one page: a slug is
normalised before it is looked up, so ``/product/acme!/`` is ``/product/acme/``.
A copy under each would let anyone fill the cache, so a path with an identifier in
it is stored only if that is the object's own. The APIs are left out altogether.

What a copy shows can stop being public while it is kept, and nothing can check
that during an outage. So a copy carries its host's generation, a random value
kept under a key of its own, and is replayed only while that is still the current
one. ``forget_outage_copies`` starts a new one.

It sits at the top of the stack because the database errors it is there for are
raised in middleware as well as views. Django turns each of those into a 500
response before it reaches the next layer out, so the cause is recorded on the
request by a ``got_request_exception`` receiver and read back here.
"""

from __future__ import annotations

import hashlib
import logging
import sys
import time
from typing import Any, Callable
from uuid import uuid4

from django.conf import settings
from django.core.cache import cache
from django.core.exceptions import DisallowedHost
from django.core.signals import got_request_exception
from django.db import InterfaceError, OperationalError, transaction
from django.http import HttpRequest, HttpResponse

from sbomify.apps.core.middleware import CustomDomainContextMiddleware
from sbomify.apps.core.url_utils import is_workspace_host
from sbomify.apps.teams.utils import normalize_host, trust_center_hosts

logger = logging.getLogger(__name__)

# Database failures that mean "unavailable", not "this query is wrong".
DATABASE_UNAVAILABLE_ERRORS: tuple[type[BaseException], ...] = (OperationalError, InterfaceError)

_DB_UNAVAILABLE_ATTR = "_sbomify_database_unavailable"
_KEEP_ATTR = "_sbomify_keep_outage_copy"
_KEY_PREFIX = "tc-stale:v1:"
_FRESH_KEY_PREFIX = "tc-stale-fresh:v1:"
_GENERATION_KEY_PREFIX = "tc-stale-generation:v1:"

# Headers recomputed for the replayed response, or that must not be replayed.
_SKIPPED_HEADERS = frozenset({"content-length", "set-cookie", "date", "age", "cache-control", "x-cache"})


def _mark_database_unavailable(sender: Any, request: HttpRequest | None = None, **kwargs: Any) -> None:
    """Remember on the request that it failed because the database is unavailable.

    Sent from inside Django's exception handling, so ``sys.exc_info()`` is the
    exception being converted into a 500.
    """
    if request is None:
        return
    if isinstance(sys.exc_info()[1], DATABASE_UNAVAILABLE_ERRORS):
        setattr(request, _DB_UNAVAILABLE_ATTR, True)


got_request_exception.connect(_mark_database_unavailable, dispatch_uid="sbomify.trust_center_stale_cache")


def _ttl() -> int:
    return int(getattr(settings, "TRUST_CENTER_STALE_CACHE_TTL", 0) or 0)


def _cache_key(prefix: str, host: str, path: str) -> str:
    digest = hashlib.sha256(f"{host.lower()}\n{path}".encode()).hexdigest()
    return f"{prefix}{digest}"


def _request_key(prefix: str, request: HttpRequest) -> str:
    # get_host() was validated by the time a response is stored; when serving,
    # an unvalidated host simply misses.
    return _cache_key(prefix, request.get_host(), request.path)


def _generation_key(host: str) -> str:
    return f"{_GENERATION_KEY_PREFIX}{normalize_host(host)}"


def forget_outage_copies(*hosts: str | None) -> None:
    """Replay none of the copies kept of these hosts' pages, because something on them stopped being public.

    Writes a new generation instead of deleting the old one: a page that was read
    before the change and is still being rendered finds it, and is not kept.
    """
    try:
        cache.set_many({_generation_key(host): uuid4().hex for host in hosts if host}, _ttl())
    except Exception:
        logger.exception("Could not drop the Trust Center stale copies of %s", hosts)


def forget_outage_copies_of(workspace: Any) -> None:
    """The same for every host of a workspace, once the change is committed."""
    transaction.on_commit(lambda: forget_outage_copies(*trust_center_hosts(workspace)))


def keep_outage_copy(request: HttpRequest, *named: tuple[str, Any]) -> None:
    """Vouch for the path of a page that names an object, so that a copy of it may be kept.

    ``named`` pairs each identifier in the path that is looked up loosely with the
    object it led to. Only the object's own id or slug counts, as those are what
    sbomify links to.
    """
    setattr(request, _KEEP_ATTR, all(identifier in (obj.pk, obj.slug) for identifier, obj in named))


def _is_page_address(request: HttpRequest) -> bool:
    """Whether the path is one of as many as there are pages, and not one of many for the same page."""
    match = request.resolver_match
    if match is None or request.path_info.startswith(("/api/", "/tea/")):
        return False
    # A route without parameters reads the same as the only path it matches.
    return request.path_info == f"/{match.route}" or bool(getattr(request, _KEEP_ATTR, False))


def _is_anonymous_shareable_request(request: HttpRequest) -> bool:
    """Whether the request could only ever be answered with public content."""
    if request.META.get("QUERY_STRING"):
        return False
    if request.META.get("HTTP_AUTHORIZATION"):
        return False
    if request.META.get("HTTP_HX_REQUEST"):
        return False
    # A session cookie means a signed-in user or a Trust Center session that may
    # unlock gated content; neither response may be shared.
    if settings.SESSION_COOKIE_NAME in request.COOKIES:
        return False
    return True


def _is_storable_response(response: HttpResponse) -> bool:
    if response.status_code != 200:
        return False
    if getattr(response, "streaming", False):
        return False
    if response.cookies:
        return False
    cache_control = response.get("Cache-Control", "").lower()
    if "private" in cache_control or "no-store" in cache_control:
        return False
    max_bytes = int(getattr(settings, "TRUST_CENTER_STALE_CACHE_MAX_BYTES", 1024 * 1024))
    return len(response.content) <= max_bytes


class TrustCenterStaleCacheMiddleware:
    """Replay a stored public Trust Center page when the database is unavailable."""

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        self.get_response = get_response
        self._hosts = CustomDomainContextMiddleware(get_response)

    def __call__(self, request: HttpRequest) -> HttpResponse:
        shareable = _ttl() > 0 and request.method == "GET" and _is_anonymous_shareable_request(request)
        # Before the page is read, so that a change made meanwhile leaves the copy with a generation that is over.
        generation = self._generation(request) if shareable else None
        response = self.get_response(request)

        if _ttl() <= 0 or request.method not in ("GET", "HEAD"):
            return response

        if getattr(request, _DB_UNAVAILABLE_ATTR, False) and response.status_code >= 500:
            return self._serve_stale(request) or response

        workspace = getattr(request, "custom_domain_team", None)
        if (
            shareable
            and getattr(request, "is_custom_domain", False)
            and workspace is not None
            and is_workspace_host(request.get_host(), workspace)
            and _is_page_address(request)
            and _is_storable_response(response)
        ):
            self._store(request, response, generation)

        return response

    def _generation(self, request: HttpRequest) -> str | None:
        """The generation of the request's host. None where there is none yet, and for the app's own hosts."""
        try:
            host = normalize_host(request.get_host())
            generation: str | None = None if self._hosts.is_app_host(host) else cache.get(_generation_key(host))
            return generation
        except DisallowedHost:
            return None
        except Exception:  # pragma: no cover - the cache must never cost the page
            logger.warning("Could not read the Trust Center stale copy generation", exc_info=True)
            return None

    def _store(self, request: HttpRequest, response: HttpResponse, generation: str | None) -> None:
        refresh = int(getattr(settings, "TRUST_CENTER_STALE_CACHE_REFRESH", 60))
        generation_key = _generation_key(request.get_host())
        try:
            if generation is None:
                generation = uuid4().hex
                if not cache.add(generation_key, generation, _ttl()):
                    # Started while this page was rendered, perhaps because of what it shows.
                    return
            # One small SET NX per URL per refresh window, rather than rewriting
            # the whole page into Redis on every hit. A new generation starts a new window.
            if refresh > 0 and not cache.add(_request_key(f"{_FRESH_KEY_PREFIX}{generation}:", request), 1, refresh):
                return
            headers = [(k, v) for k, v in response.items() if k.lower() not in _SKIPPED_HEADERS]
            entry = {
                "content": response.content,
                "headers": headers,
                "stored_at": time.time(),
                "generation": generation,
            }
            cache.touch(generation_key, _ttl())  # So that it lasts as long as the copy.
            cache.set(_request_key(_KEY_PREFIX, request), entry, _ttl())
        except Exception:  # pragma: no cover - the cache must never cost the page
            logger.warning("Could not store Trust Center stale copy", exc_info=True)

    def _serve_stale(self, request: HttpRequest) -> HttpResponse | None:
        # The stored copy is public, so it is served whoever is asking — only the
        # partial responses HTMX expects would be the wrong shape.
        if request.META.get("HTTP_HX_REQUEST") or request.META.get("QUERY_STRING"):
            return None
        try:
            generation = cache.get(_generation_key(request.get_host()))
            entry = cache.get(_request_key(_KEY_PREFIX, request))
        except Exception:  # pragma: no cover
            logger.warning("Could not read Trust Center stale copy", exc_info=True)
            return None
        if not entry or generation is None or entry.get("generation") != generation:
            return None

        age = max(0, int(time.time() - entry["stored_at"]))
        # The body is the exact bytes a view already rendered (through the template
        # engine) for this same host and path, written to the cache only by _store.
        # nosemgrep: opengrep-rules.python.django.security.audit.xss.direct-use-of-httpresponse
        response = HttpResponse(b"" if request.method == "HEAD" else entry["content"], status=200)
        for name, value in entry["headers"]:
            response[name] = value
        response["Content-Length"] = str(len(entry["content"]))
        response["Age"] = str(age)
        # The copy is only for the length of the outage; nothing downstream should keep it.
        response["Cache-Control"] = "no-store"
        response["X-Cache"] = "STALE"
        logger.warning(
            "Database unavailable; served stale Trust Center copy for %s%s (age %ss)",
            request.get_host(),
            request.path,
            age,
        )
        return response
