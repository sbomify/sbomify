"""Pure helpers for Sentry startup wiring and self-healing-notice throttling.

Extracted from ``settings.py`` so regression tests can pin the actual
resolution logic instead of duplicating it locally.

The throttle below started as a Sentry ``before_send`` hook and now serves the
log stream as well; it lives here rather than in ``logging_filters`` because
what it needs is the fault taxonomy at the bottom of this module, not the
filter plumbing.
"""

from __future__ import annotations

import logging
import os
import re
import sys
import threading
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import quote, unquote

from sbomify.backend_outage import OUTAGE_LOGGER_NAME, OUTAGE_MESSAGE_PREFIX, unavailable_backend
from sbomify.logging_filters import redact_url_secrets


def resolve_environment(*, debug: bool) -> str | None:
    """Return the value to pass as ``environment`` to ``sentry_sdk.init``.

    Passing ``None`` lets sentry-sdk read ``SENTRY_ENVIRONMENT`` itself and,
    if that is also unset, fall back to ``"production"``. We only apply a
    ``"development"`` fallback when Django is running in DEBUG mode, so a
    developer who exports ``SENTRY_DSN`` locally without also setting
    ``SENTRY_ENVIRONMENT`` does not ship events tagged ``"production"`` into
    real production alert rules.
    """
    explicit = os.environ.get("SENTRY_ENVIRONMENT")
    if explicit:
        return explicit
    if debug:
        return "development"
    return None


def should_warn_missing_dsn(dsn: str | None, *, debug: bool) -> bool:
    """Return ``True`` when the missing-DSN startup warning should fire.

    Suppressed when a DSN is set, when Django is in DEBUG mode (dev
    workflows opt out of error reporting on purpose), and when pytest is
    the process driver (tests import settings and would otherwise emit the
    warning at every collection).
    """
    if dsn or debug:
        return False
    if "pytest" in sys.modules:
        return False
    return True


# How long one repeating outage notice stands for. A broker that is down keeps
# producing the same line every second from every consumer thread, so the first
# one is the alert and the rest are the same alert again, in the tens of
# thousands over a long enough outage. Five minutes is short enough that a
# fresh outage after a recovery is still reported promptly.
_OUTAGE_REPORT_INTERVAL_SECONDS = 300

# Logs that a healthy system produces while it recovers on its own. Each entry
# is (logger prefix, substring of the message).
#
# Dramatiq's consumer restarts itself once a second for as long as the broker is
# unreachable, logging at CRITICAL each time — the reconnect loop working, not a
# fault. The first line says the broker is gone, which is worth a log line; the
# thousands behind it say nothing the first one did not. It is worth a Sentry
# issue only once the broker has stayed gone for a full window, which is what
# the sustained-fault line below reports: production's consumers lose Redis for
# under a second on every Valkey restart and reconnect, and a "fatal" issue for
# each of those was the noise this taxonomy exists to remove.
#
# django-redis writes the second one, at error level, for each failure the
# default cache alias deliberately swallows. That alias exists so an unreachable
# Redis costs a page its cached fragments rather than costing the user the page,
# and DJANGO_REDIS_LOG_IGNORED_EXCEPTIONS is on so the outage is visible at all —
# but every cache read on every request in flight writes one, which is the same
# alert once per request. Throttling keeps the visibility and drops the volume.
#
# Only the alias that swallows is listed. The throttle alias re-raises on
# purpose, so its failures are a decision the app made about a request and are
# reported every time.
#
# The third is the shared outage line every caller writes through
# ``sbomify.backend_outage.report_backend_outage``: web requests, tasks,
# WebSocket consumers and the rate limiter, once per failure each.
_SELF_HEALING_NOTICES = (
    ("dramatiq.worker.ConsumerThread", "Consumer encountered a connection error"),
    ("sbomify.cache", "Exception ignored"),
    (OUTAGE_LOGGER_NAME, OUTAGE_MESSAGE_PREFIX),
)

# Dramatiq's reconnect notice has its exception in the formatting arguments
# instead of exc_info. ConnectionError also wraps permanent credential errors.
_CONSUMER_NOTICE_LOGGER = "dramatiq.worker.ConsumerThread"

# Keys are namespaced by consumer ("sentry:…", "log:…"). Sentry and the log
# handler are different consumers of the same taxonomy and must not share a
# window: a filter on the console handler cannot see what Sentry decided, and a
# shared window would mean whichever one asked first spent the other's report.
_last_reported: dict[str, float] = {}
_last_reported_lock = threading.Lock()


def _fault_name(record: logging.LogRecord) -> str:
    """What actually went wrong, as far as the record says.

    django-redis logs the same fixed line — "Exception ignored" — for every
    failure it swallows, so the message alone cannot tell a refused connection
    from a read-only replica after a failover or an "OOM command not allowed".
    Without this, all of them share one throttling window and a genuinely new
    fault arriving during an ongoing outage is dropped rather than reported.

    It raises ``ConnectionInterrupted``, whose ``__cause__`` is the redis error
    and whose ``__str__`` is "Redis {cause type}: {cause message}" — so the
    cause is the informative half and the wrapper is the same every time.
    """
    exc = _notice_exception(record)
    if exc is None:
        return ""
    return type(exc.__cause__ or exc).__name__


def _notice_exception(record: logging.LogRecord) -> BaseException | None:
    if record.exc_info and record.exc_info[1] is not None:
        return record.exc_info[1]
    # The reconnect loop passes ConnectionClosed as a formatting argument,
    # without exc_info. Its driver exception is kept in args, not __cause__.
    if record.name.startswith(_CONSUMER_NOTICE_LOGGER) and isinstance(record.args, tuple) and record.args:
        exc = record.args[0]
        if isinstance(exc, BaseException):
            wrapped = exc.args[0] if exc.args else None
            return wrapped if isinstance(wrapped, BaseException) else exc
    return None


def _self_healing_notice_key(record: logging.LogRecord) -> str | None:
    """The throttling key for a repeating self-healing notice, else ``None``."""
    for logger_prefix, needle in _SELF_HEALING_NOTICES:
        if record.name.startswith(logger_prefix) and needle in record.getMessage():
            # Keyed on the notice, not on the logger: dramatiq names one logger
            # per queue, so keying on the name would let a six-queue worker
            # through six times per window for the one outage they all share.
            #
            # The fault is in the key so that one *kind* of failure is throttled
            # rather than the log line, which is what makes this a volume
            # reduction instead of a filter.
            return f"{logger_prefix}:{needle}:{_fault_name(record)}"
    return None


# Where the "this one did not recover" signal goes. Deliberately its own logger,
# outside the taxonomy above: it must never be throttled by the machinery that
# produced it, and Graylog alerts on it by name.
_SUSTAINED_LOGGER = logging.getLogger("sbomify.resilience")

# A report whose predecessor is older than two windows opens a new episode
# rather than continuing one. Production's dramatiq consumers drop their Redis
# connection on a ~15.5-hour cycle and recover within the same second; without
# this bound, the next cycle would read as the same outage still running half a
# day later.
_EPISODE_CONTINUES_WITHIN_SECONDS = 2 * _OUTAGE_REPORT_INTERVAL_SECONDS


def _open_window(key: str) -> tuple[bool, bool]:
    """``(report, still_failing)`` for one fault.

    ``report`` is ``False`` while the window opened by the last report is still
    running. ``still_failing`` says the last report was recent enough that the
    fault never stopped in between, so it has now outlived a full window.
    """
    now = time.monotonic()
    with _last_reported_lock:
        previous = _last_reported.get(key)
        if previous is not None and now - previous < _OUTAGE_REPORT_INTERVAL_SECONDS:
            return False, False
        _last_reported[key] = now
    return True, previous is not None and now - previous < _EPISODE_CONTINUES_WITHIN_SECONDS


#: Dramatiq actors that should raise a Sentry issue only once their retry
#: budget is gone, not on every attempt along the way.
#:
#: Each of these retries a transient failure -- an SMTP 4xx, a database that
#: went away -- and the retry is expected to fix it. Lowering the *log* level
#: for those attempts removes the LoggingIntegration event but not
#: DramatiqIntegration's: that one captures the exception every time the actor
#: raises, which is every attempt, because leaving by ``raise`` is how the
#: Retries middleware is told to try again. So four attempts meant four issues
#: for one delivery that then succeeded.
#:
#: Named explicitly rather than applied to every actor. Suppressing the first
#: failure of anything that happens to be retryable is a much wider change
#: than these senders, and for an actor whose retries are not expected to
#: succeed the per-attempt event is the signal.
REPORT_ON_RETRY_EXHAUSTION_ONLY = frozenset(
    {
        "send_welcome_email_task",
        "send_quick_start_email_task",
        "send_first_component_email_task",
        "send_first_sbom_email_task",
        "send_collaboration_email_task",
        # Dependency-Track tree writes retry through a DT restart or outage
        # (DT_SCOPE_RETRIES), so each attempt in between is not news.
        "sync_dt_release_tree",
        "retire_deleted_dt_collection",
        # Clean-up at another service after a deletion here, retried for hours.
        "cleanup_stripe_for_deleted_workspace",
    }
)

#: What dramatiq's own default is when an actor names no ``max_retries``.
_DRAMATIQ_DEFAULT_MAX_RETRIES = 20


def _actor_options(actor_name: str) -> dict[str, Any] | None:
    """The options ``actor_name`` was declared with, or ``None`` if they cannot be read.

    ``None`` means no broker in this process, or an actor it never declared. A
    caller has to treat that as "cannot tell", not as an actor without options.
    """
    try:
        import dramatiq

        actor = dramatiq.get_broker().get_actor(actor_name)
    except Exception:
        return None
    options = getattr(actor, "options", None)
    return options if isinstance(options, dict) else None


def _actor_max_retries(actor_name: str) -> int | None:
    """``max_retries`` for ``actor_name``, or None if it cannot be determined."""
    try:
        import dramatiq

        actor = dramatiq.get_broker().get_actor(actor_name)
    except Exception:
        # No broker in this process, or an actor this process never declared.
        # Either way there is nothing to decide with, so report the event.
        return None
    configured = actor.options.get("max_retries", _DRAMATIQ_DEFAULT_MAX_RETRIES)
    return configured if isinstance(configured, int) else None


def _dramatiq_will_retry(event: Any) -> bool:
    """Whether dramatiq is going to try this message again.

    Read off the message state the event already carries, because by the time
    this runs the verdict has been reached. ``Broker.emit_after`` walks
    middleware in *reverse*, and DramatiqIntegration inserts itself at index
    0, so its ``after_process_message`` -- the thing that captured this event
    -- runs after the Retries middleware has decided.

    Retries increments ``options["retries"]`` unconditionally and then gives
    up when the pre-increment count has reached ``max_retries``. So the count
    on the event is one higher than the number Retries compared, and
    "it gave up" is ``retries > max_retries``.
    """
    exceptions = ((event or {}).get("exception") or {}).get("values") or []
    if not any((value.get("mechanism") or {}).get("type") == "dramatiq" for value in exceptions):
        return False

    message = (((event or {}).get("contexts") or {}).get("dramatiq") or {}).get("data")
    if not isinstance(message, dict):
        return False

    actor_name = message.get("actor_name")
    if actor_name not in REPORT_ON_RETRY_EXHAUSTION_ONLY:
        return False

    max_retries = _actor_max_retries(actor_name)
    if max_retries is None:
        return False

    # The count has to be explicitly there. Defaulting a missing key to 0 made
    # "we cannot tell" indistinguishable from "this is the first attempt", and
    # 0 <= max_retries drops the event -- so if the Retries middleware were
    # absent, or Sentry stopped serializing this key, every event for a listed
    # actor would be suppressed including the terminal one, which is the only
    # one worth reading. Every other unreadable field here reports; this one
    # has to as well.
    #
    # 0 is not a value that occurs anyway: Retries does
    # ``setdefault("retries", 0)`` and then increments, both before this
    # middleware captures, so a real count is always 1 or more. Defaulting to
    # it was picking an impossible value that happened to mean "drop".
    options = message.get("options")
    if not isinstance(options, dict) or "retries" not in options:
        return False

    retries = options["retries"]
    # bool is an int in Python, and a True here would compare as 1.
    if not isinstance(retries, int) or isinstance(retries, bool):
        return False

    return retries <= max_retries


#: The logger dramatiq's worker writes "Failed to process message ... with
#: unhandled exception" on, at error level, for every attempt that raises.
_DRAMATIQ_WORKER_LOGGER = "dramatiq.worker.WorkerThread"


def _duplicates_the_dramatiq_event(event: Any) -> bool:
    """Whether this is the worker's log line about an exception already captured.

    ``DramatiqIntegration`` captures the exception itself; the worker then logs
    that it failed, and ``LoggingIntegration`` is wired at ``event_level=ERROR``
    in ``settings.py``, so the same failure arrives twice. Filtering only the
    first left four of these per outage: the integrations have to be considered
    together, which is why the regression test for this wires both rather than
    the one under discussion.

    Dropped on every attempt, not only the retried ones. On the attempt that
    gives up, the captured exception is the better of the two copies -- it
    carries the traceback rather than a sentence about it -- so this one is
    redundant there as well.

    Scoped to the same actors as ``REPORT_ON_RETRY_EXHAUSTION_ONLY``: elsewhere
    a per-attempt line is still how an actor's failures are seen.
    """
    if (event or {}).get("logger") != _DRAMATIQ_WORKER_LOGGER:
        return False

    message = (((event or {}).get("contexts") or {}).get("dramatiq") or {}).get("data")
    if not isinstance(message, dict):
        return False

    return message.get("actor_name") in REPORT_ON_RETRY_EXHAUSTION_ONLY


def _notice_is_an_outage(record: logging.LogRecord) -> bool:
    """Whether a self-healing notice reports a backend being unreachable.

    The cache notice is one fixed line for every failure django-redis swallows,
    so only its exception can say whether Redis was gone or answered with
    something else, an ``OOM`` or a read-only replica. Those are faults, not an
    outage, and stay reported.
    """
    exc = _notice_exception(record)
    if exc is not None:
        return unavailable_backend(exc) is not None
    return record.name.startswith(_CONSUMER_NOTICE_LOGGER)


def _event_exception(hint: Any) -> BaseException | None:
    """The exception an event is about, from the hint Sentry hands ``before_send``."""
    exc_info = (hint or {}).get("exc_info")
    if exc_info and len(exc_info) > 1 and isinstance(exc_info[1], BaseException):
        return exc_info[1]
    record = (hint or {}).get("log_record")
    if isinstance(record, logging.LogRecord) and record.exc_info and record.exc_info[1] is not None:
        return record.exc_info[1]
    return None


def _dramatiq_retry_pending(event: Any) -> bool | None:
    """For an event raised inside a dramatiq message: will the message be retried?

    ``None`` when the event did not come from a message or the answer cannot be
    read. The count is read the same way, and for the same reasons, as in
    ``_dramatiq_will_retry``; this one applies to any actor.
    """
    message = (((event or {}).get("contexts") or {}).get("dramatiq") or {}).get("data")
    if not isinstance(message, dict):
        return None
    max_retries = _actor_max_retries(message.get("actor_name") or "")
    options = message.get("options")
    if max_retries is None or not isinstance(options, dict):
        return False
    retries = options.get("retries")
    if not isinstance(retries, int) or isinstance(retries, bool):
        return False
    return retries <= max_retries


def _is_recoverable_outage(event: Any, hint: Any) -> bool:
    """Whether this event is a request or a task failing because a backend is down.

    Such an event says the same thing for every request in flight and every
    task attempt, and the shared outage line already said it once: the web
    middleware and the task middleware both write it for the failure being
    dropped here. A failure that outlives a window raises the sustained-fault
    line, which this hook does not touch.

    The exception is a task that has run out of retries. Its message is gone,
    and that is news even when the cause was an outage.
    """
    exc = _event_exception(hint)
    if exc is None or unavailable_backend(exc) is None:
        return False
    # The worker writes its "Failed to process message" line before Retries has
    # decided, so a first attempt carries no retry count to read. The
    # integration's event for the same attempt does, and is kept when the
    # message is lost, so this copy is never the one worth reading.
    if (event or {}).get("logger") == _DRAMATIQ_WORKER_LOGGER:
        return True
    return _dramatiq_retry_pending(event) is not False


def throttle_self_healing_notices(event: Any, hint: Any) -> Any:
    """``before_send`` hook: a backend outage reaches Sentry only if it lasts.

    Returns the event to send it, or ``None`` to drop it. Dropped:

    * a self-healing notice reporting a backend outage. The console keeps the
      first per window, and an outage still failing a window later raises the
      ``sbomify.resilience`` line, which is what reaches Sentry. A blip that has
      recovered before anyone could look is not an issue to triage, and
      reporting one per process per blip is what kept reopening this alert;
    * a request or a task attempt that failed because a backend was down
      (``_is_recoverable_outage``);
    * any other self-healing notice inside its throttling window;
    * the retry attempts of the actors in ``REPORT_ON_RETRY_EXHAUSTION_ONLY``,
      and the worker's own log line about an exception already captured for
      those actors.

    Everything else is returned untouched, so this cannot quietly swallow a real
    error: what counts as an outage is decided by ``unavailable_backend``, which
    matches only "could not reach the server".
    """
    if _dramatiq_will_retry(event) or _duplicates_the_dramatiq_event(event):
        return None

    record = (hint or {}).get("log_record")
    if isinstance(record, logging.LogRecord):
        key = _self_healing_notice_key(record)
        if key is not None:
            if _notice_is_an_outage(record):
                return None
            report, _ = _open_window(f"sentry:{key}")
            return event if report else None

    if _is_recoverable_outage(event, hint):
        return None

    return event


# A mangled link can leave a "secret" of a letter or two. Removing that from the
# whole report would blank out ordinary words, so only values long enough to be
# a real token are looked for outside the place that gave them away.
_MIN_SECRET_LENGTH = 8

# What a variable, header or form field that holds a credential is called. The
# SDK's own scrubber wants an exact name and reads only a frame's outermost
# variables, so it misses ``refresh_token`` and everything in a ``headers`` dict.
_SECRET_NAME = re.compile(
    r"(?:token(?:_set|_str)?|secret|passw(?:or)?d|(?:^|[_-])jwt|(?:api|access|private|secret)[_-]?key"
    r"|authorization|cookie|sessionid|session_key)$",
    re.IGNORECASE,
)

# Worth reading in a report, and nothing to hide.
_NO_VALUE = {"", "''", "None", "True", "False", "[Filtered]"}

# A frame's variables are kept as their ``repr``.
_QUOTED = re.compile(r"b?(['\"])(.*)\1", re.DOTALL)
_AUTH_SCHEME = re.compile(r"^(?:basic|bearer|token)\s+", re.IGNORECASE)

# ``authorization_code`` or ``openid``: the name of something, not a credential.
_PLAIN_NAME = re.compile(r"[a-z]+(?:[_-][a-z]+)*")


def _unquote_repr(text: str) -> str:
    match = _QUOTED.fullmatch(text)
    return match[2] if match else text


def _map_strings(value: Any, change: Callable[[str], str]) -> Any:
    if isinstance(value, str):
        return change(value)
    if isinstance(value, dict):
        return {key: _map_strings(item, change) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_map_strings(item, change) for item in value]
    return value


def _hide_named(value: Any, found: set[str], *, named: bool = False) -> Any:
    """Hide what stands under a credential's name, and collect it in ``found``."""
    if isinstance(value, str):
        if not named or value in _NO_VALUE:
            return value
        secret = _AUTH_SCHEME.sub("", _unquote_repr(value))
        # Text with spaces is an object's repr or a sentence, not a credential.
        if not re.search(r"\s", secret):
            found.add(secret)
        return "[redacted]"
    if isinstance(value, dict):
        return {key: _hide_named(item, found, named=_is_secret_name(key)) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        if len(value) == 2 and _is_secret_name(value[0]) and not _is_plain_name(value[1]):
            # An ASGI scope holds its headers as pairs. A list of grant types or
            # scopes can be two long as well, and its second item is no secret.
            return [value[0], _hide_named(value[1], found, named=True)]
        return [_hide_named(item, found, named=named) for item in value]
    return value


def _is_secret_name(name: Any) -> bool:
    return isinstance(name, str) and _SECRET_NAME.search(_unquote_repr(name)) is not None


def _is_plain_name(value: Any) -> bool:
    return isinstance(value, str) and _PLAIN_NAME.fullmatch(_unquote_repr(value)) is not None


def _hide_cut_short(text: str, secrets: set[str]) -> str:
    """Hide the start of a secret that the SDK's length limit cut through.

    The longest match of any secret, because one can be the tail of another and
    hiding only that would leave the start of the longer one.
    """
    kept = text.removesuffix("...")
    if kept == text:
        return text
    cut = max(
        (
            length
            for secret in secrets
            for length in range(_MIN_SECRET_LENGTH, len(secret))
            if kept.endswith(secret[:length])
        ),
        default=0,
    )
    return f"{kept[:-cut]}[redacted]..." if cut else text


#: Actors whose message holds what a visitor typed into a form.
PERSONAL_DATA_ACTORS = frozenset({"send_enterprise_inquiry_email", "report_unsent_enterprise_inquiry"})

#: In the address of the pages with that form, for visitors and for signed in users.
_PERSONAL_DATA_PATH = "enterprise-contact"


def _without_personal_data(event: Any) -> Any:
    """Leave out what a visitor typed into a form.

    The SDK adds the body of the request, or the whole message of the task, to every report.
    """
    request = event.get("request") or {}
    if "data" in request and _PERSONAL_DATA_PATH in f"{request.get('url')} {event.get('transaction')}":
        event = {**event, "request": {key: value for key, value in request.items() if key != "data"}}

    # Of the message only what names it is kept.
    contexts = event.get("contexts") or {}
    message = (contexts.get("dramatiq") or {}).get("data")
    if not isinstance(message, dict) or message.get("actor_name") not in PERSONAL_DATA_ACTORS:
        return event
    kept = {key: message.get(key) for key in ("queue_name", "actor_name", "message_id")}
    return {**event, "contexts": {**contexts, "dramatiq": {**contexts["dramatiq"], "data": kept}}}


def hide_secrets(event: Any, hint: dict[str, Any]) -> Any:
    """Sentry hook: remove credentials, and the secret part of links that work like one.

    Invitation, unsubscribe, email confirmation, password reset and signed
    download links let in whoever holds them, and a report about such a page
    carries the address. An outgoing request carries an API key or an OAuth
    token. Neither stays in one place: it is also in the variables of every
    frame it passed through, in the request body a library built from it, and in
    plain arguments that have no name. So each value a URL or a name gives away
    is removed from the rest of the report too.

    The SDK's own scrubber cannot do this. It matches variable names, not
    values, and its recursive mode writes into the live objects of the request
    being reported. By the time this hook runs the event is a plain copy.
    """
    event = _without_personal_data(event)

    linked: set[str] = set()
    request = event.get("request") or {}
    url, query = request.get("url"), request.get("query_string")
    if isinstance(url, str) and isinstance(query, str):
        # Kept apart, neither half shows which parameters are secret.
        url, _, query = redact_url_secrets(f"{url}?{query}", linked).partition("?")
        event = {**event, "request": {**request, "url": url, "query_string": query}}

    event = _map_strings(event, lambda text: redact_url_secrets(text, linked))

    named: set[str] = set()
    event = _hide_named(event, named)

    # A view sees a link's value decoded, twice if the link was inside another,
    # and a password reset link's as two arguments: the user before the first
    # dash, the key after it. A form body holds a credential percent-encoded.
    forms = {
        form for value in linked for form in (value, unquote(value), unquote(unquote(value)), value.partition("-")[2])
    } | {form for value in named for form in (value, quote(value, safe=""))}
    secrets = {form for form in forms if len(form) >= _MIN_SECRET_LENGTH}
    if secrets:
        pattern = re.compile("|".join(re.escape(secret) for secret in sorted(secrets, key=len, reverse=True)))
        event = _map_strings(event, lambda text: _hide_cut_short(pattern.sub("[redacted]", text), secrets))
    return event


def prepare_error_report(event: Any, hint: dict[str, Any]) -> Any:
    """Sentry ``before_send`` hook: throttle self-healing notices, then hide secrets."""
    kept = throttle_self_healing_notices(event, hint)
    return None if kept is None else hide_secrets(kept, hint)


def is_repeat_self_healing_notice(record: logging.LogRecord) -> bool:
    """``True`` for a self-healing notice already written inside this window.

    The same throttle as the Sentry hook, applied to stdout, because stdout is
    where the on-call signal actually comes from: the container logs ship to
    Graylog and Graylog alerts Slack on error-level volume. Throttling only the
    Sentry copy left that path seeing every line, so one Redis blip — one fault,
    self-healing, already recovered by the time anyone looked — arrived as
    hundreds of error-level lines and cleared the alert threshold on its own.

    Keeping the first line of each fault per window is what makes this safe to
    put on a handler: an outage that lasts is still reported, once every five
    minutes, for as long as it lasts.

    Opening a window is also where a fault is found to have *not* recovered, so
    that is where the sustained-fault signal is raised. Nothing else in the
    process knows: a log line says a fault happened, and only the gap between
    two of them says it is still happening.
    """
    # Both notices are logged at ERROR or above, so this skips formatting the
    # message for the INFO/WARNING records that make up the bulk of the stream.
    if record.levelno < logging.ERROR:
        return False

    key = _self_healing_notice_key(record)
    if key is None:
        return False

    report, still_failing = _open_window(f"log:{key}")
    if still_failing:
        _raise_sustained_fault(key)
    return not report


def _raise_sustained_fault(key: str) -> None:
    """Log the one line that means *this did not recover*.

    Why a separate line rather than counting the throttled notices: the throttle
    window is per process, and there is no shared state to make it otherwise -
    the fault being throttled is "Redis is unreachable", so a Redis-backed lock
    is exactly the thing that cannot be relied on here. Production runs two web
    containers with two gunicorn workers each plus two dramatiq workers, so a
    blip lasting under a second still produces one "first line" from every
    process that saw it. Counting lines therefore cannot tell six processes
    noticing one blip apart from one process seeing six windows of a real
    outage, unless the threshold hardcodes the replica count.

    Duration can tell them apart, and each process can measure it alone. Replayed
    over a week of production this is silent through all ten reconnect blips and
    raises seven lines during the one real Redis incident, which is the whole
    point: the alert on it needs no threshold at all.
    """
    _SUSTAINED_LOGGER.error(
        "Dependency still failing %d minutes after the first report: %s",
        _OUTAGE_REPORT_INTERVAL_SECONDS // 60,
        key,
    )
