"""Logging filter helpers used by the Django LOGGING config.

Kept out of ``sbomify.settings`` so tests can import the filter without
loading the full settings module (which would bypass ``sbomify.test_settings``).
"""

from __future__ import annotations

import copy
import logging
import re

from sbomify.backend_outage import unavailable_backend


def is_benign_shielded_future_error(record: logging.LogRecord) -> bool:
    # CancelledError comes from asgiref when clients disconnect mid-request;
    # ConnectionClosed (and its subclasses ConnectionClosedError/ConnectionClosedOK)
    # from websockets on keepalive ping timeout or normal client close.
    message = record.getMessage()
    return "exception in shielded future" in message and any(
        exc in message for exc in ("CancelledError", "ConnectionClosed")
    )


# Caddy's on-demand TLS `ask` endpoint (see Caddyfile: `ask
# http://sbomify-backend:8000/api/v1/internal/domains`). Caddy calls it before
# issuing a certificate for an unrecognised SNI, and a 404 is the documented way
# to answer "do not issue one" — a successful answer, not a failure.
_ON_DEMAND_TLS_ASK_PATH = "/api/v1/internal/domains"


def is_on_demand_tls_ask_denial(record: logging.LogRecord) -> bool:
    """``True`` for Django's 404 warning on the on-demand TLS ask endpoint.

    Django logs every 4xx it returns through ``django.request`` as
    "Not Found: <path>". For every other endpoint that is a useful signal. For
    this one it is the opposite: refusing a certificate is the endpoint's whole
    job, and anything on the internet that opens a TLS connection to our IP with
    an unknown SNI makes Caddy ask once.

    It was a third of the entire production log stream — 49,835 of 152,128
    messages in a week, roughly one every twelve seconds — and it says nothing
    the endpoint has not already said better: ``check_domain_allowed`` logs each
    denial *with the domain*, deduplicated by the resolve cache, which is the
    line worth having. A bare repeated path is not.

    Matched on the exact line Django writes for a 404 and nothing else. The
    level is not a proxy for the status: ``log_response`` writes *every* 4xx at
    WARNING, and this endpoint answers 422 when Caddy calls it without a
    ``domain`` (``test_internal_apis.py``), so keying on WARNING alone would
    also discard "Unprocessable Entity" - a misconfigured proxy, silently
    swallowed. Only "Not Found" is the expected denial; every other status here
    is a genuine failure of the ask endpoint and stays visible.
    """
    if record.name != "django.request":
        return False
    # django.core.handlers.base logs `log_response("%s: %s", reason_phrase, path)`.
    if record.getMessage() != f"Not Found: {_ON_DEMAND_TLS_ASK_PATH}":
        return False

    # The message alone cannot tell the endpoint's answer from the route having
    # gone missing: a URL-resolver 404 writes the identical line. That failure
    # makes Caddy refuse a certificate for every custom domain, so it is the
    # last thing that should be swallowed as routine.
    #
    # ``_get_response`` assigns ``request.resolver_match`` once a route matches
    # and before the view runs, so a 404 the view returned has one and a 404
    # from resolution failing does not. No match means the ask endpoint is not
    # registered, and that line stays.
    request = getattr(record, "request", None)
    return getattr(request, "resolver_match", None) is not None


# Signed download URLs carry their credential in the ``token`` query parameter,
# which is percent-encoded when the link sits inside a ``next`` parameter, once
# more for each link around that one (``%253F``). A span keeps the query without
# its ``?``, so the parameter can also start the text.
_TOKEN_QUERY_VALUE = re.compile(
    r"((?:^|[?&]|%(?:25)*3F|%(?:25)*26)token(?:=|%(?:25)*3D))(?:(?!%(?:25)*26)[^&\s\"])*", re.IGNORECASE
)

# Routes whose next path segment is the credential: invitation links, the
# emailed unsubscribe link, and allauth's email confirmation and password reset
# keys. ``%2F`` covers the same paths URL-encoded inside a ``next`` parameter,
# where the key's own characters are percent-encoded too, so the segment ends
# at the next separator, raw or encoded, rather than at the first ``%``.
# A bug bounty researcher's confirmation and private links work the same way.
_SLASH = r"(?:/|%2F)"
_SECRET_PATH_SEGMENT = re.compile(
    rf"((?:accept_invite|onboarding{_SLASH}unsubscribe|accounts{_SLASH}confirm-email"
    rf"|accounts{_SLASH}password{_SLASH}reset{_SLASH}key|report{_SLASH}(?:confirm|r)){_SLASH})"
    rf"(?!done{_SLASH})(?:(?!%2F)[^/?&#\s\"])+",
    re.IGNORECASE,
)


# allauth provider callbacks (``/accounts/<provider>/login/callback/`` and
# ``/accounts/oidc/<id>/login/callback/``) carry the one-time authorization
# ``code`` and the ``state`` in the query string, and so does the callback that
# connects an integration (``/integrations/oauth/<provider>/callback``).
_OAUTH_CALLBACK_QUERY = re.compile(
    r"((?:/accounts/(?:[\w.-]+/){1,2}login|/integrations/oauth/[\w.-]+)/callback/?\?)([^\s\"#]*)"
)
_OAUTH_CALLBACK_PARAM = re.compile(r"((?:^|&)(?:code|state)=)[^&]*")


# The password of a cache, database or proxy address: ``redis://user:password@host``.
_URL_PASSWORD = re.compile(r"(://[^/?#\s\"'@:]*:)[^/?#\s\"'@]+(?=@)")


def redact_url_secrets(value: str, found: set[str] | None = None) -> str:
    """Replace credentials carried in a URL with ``[redacted]``.

    ``found`` collects what was replaced, for a caller that has to remove the
    same values from text that is not a URL.
    """

    def hide(match: re.Match[str]) -> str:
        if found is not None:
            found.add(match.group(0).removeprefix(match.group(1)))
        return match.group(1) + "[redacted]"

    def hide_oauth_callback(match: re.Match[str]) -> str:
        return match.group(1) + _OAUTH_CALLBACK_PARAM.sub(hide, match.group(2))

    value = _URL_PASSWORD.sub(hide, value)
    value = _TOKEN_QUERY_VALUE.sub(hide, value)
    value = _OAUTH_CALLBACK_QUERY.sub(hide_oauth_callback, value)
    return _SECRET_PATH_SEGMENT.sub(hide, value)


def redact_access_log_secrets(record: logging.LogRecord) -> bool:
    """Replace credentials carried in a URL with ``[redacted]`` in the record's args.

    The server's access log writes the full request path, query string
    included, so signed and emailed links would otherwise be stored with the
    credential that grants them.
    """
    if isinstance(record.args, tuple):
        record.args = tuple(redact_url_secrets(arg) if isinstance(arg, str) else arg for arg in record.args)
    return True


# The two lines that carry a traceback for each request or task attempt that
# failed: Django's "Internal Server Error: <path>" and dramatiq's "Failed to
# process message ... with unhandled exception".
_PER_FAILURE_TRACEBACK_LOGGERS = ("django.request", "dramatiq.worker.WorkerThread")


def is_backend_outage_traceback(record: logging.LogRecord) -> bool:
    """``True`` for a per-request or per-task traceback caused by a backend outage.

    During an outage every request in flight and every task attempt writes one,
    and each says what the shared outage line from ``sbomify.backend_outage``
    already said, throttled to one per window. Anything not classified as an
    outage by ``unavailable_backend`` stays, so a real error is never dropped.

    A task that runs out of retries is still visible: ``Retries`` writes its own
    "Retries exceeded" line, and Sentry keeps that attempt's event.
    """
    if record.levelno < logging.ERROR or not record.name.startswith(_PER_FAILURE_TRACEBACK_LOGGERS):
        return False
    exc_info = record.exc_info
    if not exc_info or exc_info[1] is None:
        return False
    return unavailable_backend(exc_info[1]) is not None


#: The logger dramatiq's worker writes "Failed to process message ... with
#: unhandled exception" on, at ERROR, for every attempt that raises.
_DRAMATIQ_WORKER_LOGGER = "dramatiq.worker.WorkerThread"


def is_retried_task_failure(record: logging.LogRecord) -> bool:
    """``True`` for the worker's failure line on an attempt dramatiq will retry.

    Only for the actors in ``sentry_config.REPORT_ON_RETRY_EXHAUSTION_ONLY``,
    whose retries are expected to get through a transient failure: an SMTP 4xx,
    or a Dependency-Track restart or outage. Sentry already ignores their
    attempts until the last one. The console did not, and the log pipeline
    alerts on ERROR. During the Dependency-Track outage of December 2026,
    ``sync_dt_release_tree`` wrote 18,904 of these lines in ten days, one per
    attempt, and kept prod's "sustained application errors" alert at its grace
    cap of 48 Slack posts a day.

    The worker writes the line before ``Retries`` has run, so the message still
    carries the count of attempts already *retried*: absent on the first
    attempt, then 1, 2, ... ``Retries`` gives up once that count has reached
    ``max_retries``, so this attempt will be retried while it is below. The
    attempt that loses the message is not matched, and stays an ERROR.

    Anything that cannot be read (no message, an actor this process does not
    know, a ``retry_when`` that decides instead of the count, a ``throws`` that
    can fail the message without a retry) is not matched either, so the line
    stays as dramatiq wrote it. The actor has to be readable even when the
    message carries its own ``max_retries``: ``Retries`` reads ``retry_when``
    and ``throws`` off the actor, so without it nothing says the count decides.
    """
    if record.name != _DRAMATIQ_WORKER_LOGGER or record.levelno < logging.ERROR:
        return False
    args = record.args
    if not isinstance(args, tuple) or not args:
        return False
    message = args[0]
    actor_name = getattr(message, "actor_name", None)
    options = getattr(message, "options", None)
    if not isinstance(actor_name, str) or not isinstance(options, dict):
        return False

    # Imported here: ``sentry_config`` is imported by ``settings`` before
    # Django is configured, and this module must stay importable on its own.
    from sbomify.sentry_config import REPORT_ON_RETRY_EXHAUSTION_ONLY, _actor_max_retries, _actor_options

    if actor_name not in REPORT_ON_RETRY_EXHAUSTION_ONLY:
        return False
    actor_options = _actor_options(actor_name)
    if actor_options is None:
        return False
    if actor_options.get("retry_when") is not None:
        return False
    # An exception listed in ``throws`` fails the message on this attempt, and
    # this line is written before the exception's type is weighed against it.
    if options.get("throws") or actor_options.get("throws"):
        return False
    actor_max_retries = _actor_max_retries(actor_name)
    if actor_max_retries is None:
        return False
    max_retries = options.get("max_retries", actor_max_retries)
    if not isinstance(max_retries, int) or isinstance(max_retries, bool):
        return False

    retried = options.get("retries", 0)
    if not isinstance(retried, int) or isinstance(retried, bool):
        return False
    return retried < max_retries


class DemoteRetriedTaskFailures(logging.Filter):
    """Write the worker's failure line at WARNING while dramatiq will retry it.

    See ``is_retried_task_failure``. The traceback is kept; only the level
    changes, and only on the handler this filter is attached to: the record is
    copied, so Sentry's logging integration and any other handler see the
    original.
    """

    def filter(self, record: logging.LogRecord) -> bool | logging.LogRecord:
        if not is_retried_task_failure(record):
            return True
        demoted = copy.copy(record)
        demoted.levelno = logging.WARNING
        demoted.levelname = logging.getLevelName(logging.WARNING)
        return demoted
