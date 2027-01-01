"""Shared plumbing for MCP tool definitions.

``mcp_tool`` is the single way tools are declared. It ties together the three
things every tool needs and that are easy to forget individually:

* registration of the tool's required ``can()`` action (drives scope-filtered
  listing — see ``registry``),
* bearer-token authentication of the caller,
* injection of the resulting ``Principal`` as the tool's first argument.

The decorated function is written as ``async def tool(principal, ...)``; agents
never see ``principal`` because the wrapper rewrites the advertised signature.
"""

from __future__ import annotations

import functools
import inspect
from collections.abc import Awaitable, Callable
from typing import TYPE_CHECKING, Any, TypeVar, cast

from channels.db import database_sync_to_async
from mcp.server.fastmcp.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import ValidationError

from sbomify.apps.audit import mcp as audit_mcp
from sbomify.apps.audit.context import enter as enter_audit_context
from sbomify.apps.audit.context import leave as leave_audit_context
from sbomify.apps.core.authz import scope_permits
from sbomify.apps.core.parse_budget import holds_more_values_than
from sbomify.apps.sboms.schemas import validation_summary
from sbomify.backend_outage import is_server_fault

from .. import registry
from ..auth import (
    WORKSPACE_ATTR,
    MCPAuthError,
    Principal,
    current_request,
    mark_tool_audited,
    principal_for,
    throttle_write,
)
from ..limits import DETAIL_COLLECTION_LIMIT as DETAIL_COLLECTION_LIMIT
from ..limits import audit, enforce_response_size, untrusted

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from mcp.server.fastmcp.utilities.func_metadata import ArgModelBase

    from sbomify.apps.teams.models import Workspace

T = TypeVar("T")

MAX_PAGE_SIZE = 100
"""Hard ceiling on any tool's page size. Agents pay for every token of a
response, and an unbounded list is the fastest way to exhaust a context window."""

AUDIT_DETAIL_LIMIT = 500
"""How much of a refusal's message reaches the audit log.

Enough to tell one refusal from another, short enough that a delegated
validation error quoting an artifact cannot spill it into the log, and that
failing on purpose is not a way to write unbounded text there."""

MAX_PAGE = 1_000_000
"""Upper bound on the page number. An unbounded page becomes a raw SQL OFFSET,
and a large enough value overflows Postgres bigint into a DataError; past this
bound every page is empty anyway."""


def clamp_page(page: int, page_size: int, *, default_size: int = 25) -> tuple[int, int]:
    """Normalise agent-supplied pagination into something safe."""
    page = min(max(1, page), MAX_PAGE)
    if page_size < 1:
        page_size = default_size
    return page, min(page_size, MAX_PAGE_SIZE)


def narrow(queryset: Any, search: str | None, *fields: str) -> Any:
    """Filter ``queryset`` to rows matching ``search`` in any of ``fields``.

    Listing everything and letting the agent read past what it did not want is
    the expensive failure here: context is the scarce resource, not queries. A
    blank or whitespace-only search is treated as no search rather than as a
    filter matching everything, so an agent that passes "" gets the full list
    instead of a silently different meaning.
    """
    from django.db.models import Q

    term = (search or "").strip()
    if not term:
        return queryset
    condition = Q()
    for field in fields:
        condition |= Q(**{f"{field}__icontains": term})
    return queryset.filter(condition)


# Words a tool's title spells in capitals. The rest of a title is sentence case.
_ACRONYMS = {"cra": "CRA", "vex": "VEX", "eol": "EOL", "kpis": "KPIs"}


def _title(name: str) -> str:
    """A tool's display name, read off its name: ``get_cra_step`` is "Get CRA step".

    A client shows this in place of the name, and connector directories refuse
    a tool without one. Derived, so a new tool cannot ship without it.
    """
    title = " ".join(_ACRONYMS.get(word, word) for word in name.split("_"))
    return title[0].upper() + title[1:]


def _annotations(*, title: str, writes: bool, idempotent: bool | None) -> ToolAnnotations:
    """The behaviour hints a client reads before deciding whether to ask first.

    A client that knows a tool only reads can run it without interrupting the
    user, and one that knows a call is not repeatable will not silently retry a
    failed write. We already hold both facts and were publishing neither.

    ``destructiveHint`` is False on every tool because the registry refuses any
    destructive or outward-facing action at registration, so this is a claim
    about the surface rather than about one tool. ``openWorldHint`` is False for
    the same kind of reason: every tool reads or writes inside one workspace's
    own data and none of them reaches an open-ended external service.

    The spec treats these as hints a client must not trust from an untrusted
    server, which is why enforcement stays where it was: the scope gate, can(),
    and the write throttle.
    """
    return ToolAnnotations(
        title=title,
        readOnlyHint=not writes,
        destructiveHint=False,
        openWorldHint=False,
        # Meaningful only for a write. Left unset rather than guessed where a
        # repeat's behaviour is not obvious from the view it delegates to.
        idempotentHint=idempotent if writes else None,
    )


MAX_ARGUMENT_VALUES = 50_000
"""How many values the arguments of one call may hold, counting every list item and object member.

The largest call a tool is built for, a thousand triage rulings with twenty
aliases each, is 27,000. A request body is a megabyte, which is half a million
one character values, and each one that fails validation costs several hundred
bytes of error."""


def _refuse_unknown_arguments(mcp: FastMCP, name: str) -> None:
    """Make the tool refuse an argument it does not take, and say so in its schema.

    FastMCP's argument model ignores extra fields, so a call with ``query``
    where the tool takes ``search`` ran unfiltered and the agent never learned
    its mistake. FastMCP has no option for this, so the registered tool's model
    is swapped for a subclass that forbids extras; ``test_a_tool_refuses_an_
    argument_it_does_not_take`` fails if an mcp upgrade moves these internals.
    """
    tool = mcp._tool_manager.get_tool(name)
    if tool is None:
        raise RuntimeError(f"MCP tool {name!r} was not registered")
    base = tool.fn_metadata.arg_model
    strict = cast(
        "type[ArgModelBase]", type(base.__name__, (base,), {"model_config": {**base.model_config, "extra": "forbid"}})
    )
    validate = strict.model_validate

    def bounded(obj: Any, **kwargs: Any) -> Any:
        """Validate a call's arguments, at a bounded cost where they are refused.

        FastMCP reports a failure here with ``str()`` of the pydantic error,
        outside the tool wrapper and so outside its response cap: 8 KB of
        invalid list items was answered with 1.6 MB, and pydantic holds an
        error for every one of them while it works.
        """
        if holds_more_values_than(obj, MAX_ARGUMENT_VALUES):
            raise ToolError(f"These arguments hold more than {MAX_ARGUMENT_VALUES} values, the most one call takes.")
        try:
            return validate(obj, **kwargs)
        except ValidationError as exc:
            raise ToolError(f"Invalid arguments: {validation_summary(exc)}") from None

    strict.model_validate = bounded  # type: ignore[method-assign]
    tool.fn_metadata.arg_model = strict
    tool.parameters = strict.model_json_schema(by_alias=True)


def mcp_tool(
    mcp: FastMCP,
    name: str,
    action: str,
    *,
    also_requires: tuple[str, ...] = (),
    writes: bool = False,
    idempotent: bool | None = None,
) -> Callable[[Callable[..., Awaitable[Any]]], Callable[..., Awaitable[Any]]]:
    """Register ``fn`` as an MCP tool requiring ``action``.

    Every tool routed through here gets authentication, an audit event, and a
    response-size cap without having to remember them individually.

    ``writes=True`` marks a tool that mutates state. It adds the stricter
    per-token throttle the REST API applies to uploads, so a runaway or coerced
    agent cannot hammer the write path at read-tool rates.

    ``fn`` must be ``async``: in mcp 1.28 a sync tool function is invoked
    directly on the event loop with no thread offload, so any ORM access inside
    one would raise Django's ``SynchronousOnlyOperation``. Use ``run_db`` for
    database work.
    """

    def decorator(fn: Callable[..., Awaitable[Any]]) -> Callable[..., Awaitable[Any]]:
        if not inspect.iscoroutinefunction(fn):
            raise TypeError(f"MCP tool {name!r} must be an async function (see mcp_tool docstring)")

        # eval_str resolves the string annotations `from __future__ import
        # annotations` leaves behind. FastMCP would do this itself, but a set
        # __signature__ short-circuits its inspect.signature(..., eval_str=True)
        # call, so an unresolved ForwardRef here would reach pydantic and fail
        # at registration for any annotation not importable from FastMCP's own
        # module namespace.
        signature = inspect.signature(fn, eval_str=True)
        params = list(signature.parameters.values())
        if not params or params[0].name != "principal":
            raise TypeError(f"MCP tool {name!r} must take 'principal' as its first parameter")

        spec = registry.register(name, action, also_requires=also_requires, writes=writes)

        @functools.wraps(fn)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            request = current_request(mcp)
            if request is None:
                raise MCPAuthError("This tool must be called over HTTP with a bearer token.")
            principal = await principal_for(request, attempted_action=name)
            mark_tool_audited(request)

            # Everything the tool changes is attributed to the agent and the
            # person it acts for, and the call itself lands in the workspace
            # audit log whatever its outcome.
            audit_token = enter_audit_context(audit_mcp.context_for(principal))
            try:
                # Defence in depth: refuse anything the token's scopes don't grant,
                # before the tool body runs. The per-resource can() check inside each
                # tool remains the authoritative decision — but several tools delegate
                # to REST views that load the resource *first* and so return 404
                # before they ever reach their can() call. That ordering is right for
                # the REST API (it avoids confirming a resource exists to someone who
                # may not read it), but it means the action declared in the registry
                # would otherwise be advisory for those tools. This makes it binding:
                # a read-only token is refused at the door, whatever the wrapped view
                # would have done.
                #
                # Inside the try so these refusals are audited too: an
                # under-scoped token probing the whole tool surface is exactly
                # the pattern the audit trail exists to make visible.
                for required in spec.actions:
                    if not scope_permits(principal.scopes, required):
                        raise MCPAuthError(f"Not permitted ({required}): token scope does not grant {required!r}")

                if writes:
                    await throttle_write(principal, tool=name)

                result = await fn(principal, *args, **kwargs)
                # Inside the try so an over-cap response is audited as a refusal
                # rather than logged as a success it never was. A write is past
                # refusing by now, so it answers with a receipt instead.
                checked = enforce_response_size(result, tool=name, wrote=writes)
            except ToolError as exc:
                # Expected refusals (denied, not found, over a limit). Recorded
                # so a probing pattern is visible in the audit log, then
                # re-raised unchanged for the agent.
                #
                # Bounded, because these messages are not all ours. A refusal
                # from a delegated REST view can be a pydantic ValidationError,
                # whose quoted input_value audit() strips, and several local
                # messages interpolate a caller-supplied id. An unbounded detail
                # is free log amplification for anyone willing to fail on
                # purpose. The agent still gets the message in full; only the
                # log is cut.
                audit(name, principal, outcome="denied", detail=untrusted(str(exc), limit=AUDIT_DETAIL_LIMIT))
                await run_db(audit_mcp.record_tool_call, principal, name, outcome="denied", writes=writes)
                raise
            except Exception as exc:
                # Deliberately no detail: an unexpected exception's message can
                # carry query fragments or storage paths, which belong in the
                # traceback, not the audit stream.
                audit(name, principal, outcome="error")
                await run_db(audit_mcp.record_tool_call, principal, name, outcome="failure", writes=writes)
                if is_server_fault(exc):
                    # Nor in the answer, which would quote the message.
                    raise ToolError("sbomify could not reach its storage or database. Try again in a moment.") from exc
                raise
            else:
                audit(name, principal, outcome="success")
                await run_db(audit_mcp.record_tool_call, principal, name, outcome="success", writes=writes)
                return checked
            finally:
                leave_audit_context(audit_token)

        # FastMCP builds the input schema from the signature, and
        # functools.wraps sets __wrapped__, which inspect.signature follows.
        # Publish the signature without `principal` so it stays an internal
        # detail rather than a parameter the agent is asked to supply.
        wrapper.__signature__ = signature.replace(parameters=params[1:])  # type: ignore[attr-defined]

        # The title goes where each generation of client reads it: the tool's
        # own field, and the annotation older clients and directories look at.
        title = _title(name)
        mcp.add_tool(
            wrapper,
            name=name,
            title=title,
            description=inspect.getdoc(fn),
            annotations=_annotations(title=title, writes=writes, idempotent=idempotent),
        )
        _refuse_unknown_arguments(mcp, name)
        # Return the wrapper, not the bare fn: if a tool is ever called by
        # name from Python, it must not silently skip authentication, the
        # scope gate, the write throttle, the audit event and the size cap.
        return wrapper

    return decorator


async def run_db(fn: Callable[..., T], *args: Any, **kwargs: Any) -> T:
    """Run a synchronous ORM/service call from an async tool.

    Uses channels' ``database_sync_to_async`` rather than a bare
    ``sync_to_async``: it calls ``close_old_connections()`` around the call,
    which is what recycles a connection broken by a Postgres restart, failover,
    or server-side idle timeout.

    That matters here specifically because ``/mcp`` is dispatched before
    Django's ASGI handler (see ``sbomify/asgi.py``), so the
    ``request_started``/``request_finished`` signals that normally trigger
    ``close_old_connections`` never fire for MCP traffic. Without this the
    executor thread's connection would go stale and every later tool call in
    that worker would fail until the process restarted, while REST requests
    through the same process recovered on their next hit.
    """
    return await database_sync_to_async(fn)(*args, **kwargs)


def resolve_workspace(principal: Principal) -> Workspace:
    """The workspace this call operates in.

    Mirrors the REST API's resolution (``core.apis._get_user_team_id``) minus
    the session branch, which cannot apply: the MCP stub request carries an
    empty session by construction, so a token is the only signal available.

    A workspace-pinned credential wins outright. Legacy tokens predating
    workspace scoping (``team IS NULL``) fall back to the user's default
    workspace, which keeps them working while the operator rotates them, and a
    credential that carries no workspace at all takes the same path.

    Guest members are refused here, whatever the tool. ``guest`` holds no
    capability tier, so ``can()`` already refuses it; this is the choke point
    every tool passes through, and it fails closed if a future tier or an
    attribute-based path ever hands a guest an internal read. The REST API
    keeps the same belt-and-braces in ``_is_guest_member``.

    Resolved once per call. A tool that narrows by id goes through a ``_lookup_*``
    helper, each of which resolves again, so an unmemoised lookup costs a
    workspace's worth of ``Member`` queries two to six times over before the
    tool reads its first row. The stub request is built fresh per call and
    already carries the rest of the caller's identity, so it is where the
    answer belongs: nothing can change under it mid-call.
    """
    from sbomify.apps.core.models import User
    from sbomify.apps.teams.models import Member
    from sbomify.apps.teams.utils import get_user_default_team

    if (cached := principal.resolved_workspace) is not None:
        return cast("Workspace", cached)

    user = cast("User", principal.user)
    team: Workspace | None = principal.workspace

    if team is None:
        team_id = get_user_default_team(user)
        if team_id is not None:
            membership = Member.objects.filter(user=user, team_id=team_id).select_related("team").first()
            if membership is not None:
                team = membership.team

    if team is None:
        # Ordered so the fallback is deterministic: this resolves per tool call,
        # and an unordered .first() could hand consecutive calls in one agent
        # session different workspaces.
        membership = Member.objects.filter(user=user).select_related("team").order_by("pk").first()
        if membership is None:
            raise ToolError("This token is not associated with any workspace.")
        team = membership.team

    # Membership, not just "is not a guest". The old check read False both for
    # a member in good standing and for someone with no Member row at all, so a
    # token belonging to a user since removed from the workspace passed the
    # choke point this docstring calls belt-and-braces. Every tool's own can()
    # would still refuse it, but a tool that forgets one should not be the only
    # thing standing here.
    membership = Member.objects.filter(user=user, team=team).only("role").first()
    if membership is None:
        raise ToolError("This token's user is not a member of its workspace.")
    if membership.role == "guest":
        raise ToolError("Guest members can only access public pages; this token's workspace role is guest.")

    # Only a fully checked workspace is memoised, so a refusal is re-raised on
    # every subsequent call rather than cached away.
    setattr(principal.request, WORKSPACE_ATTR, team)
    return team


def workspace_key(team: Workspace) -> str:
    """The workspace's public key, for tools that call a ``{team_key}`` REST view.

    ``Team.key`` is nullable in the schema but populated on save, so an empty one
    means a malformed row rather than anything the caller did.
    """
    if not team.key:
        raise ToolError(f"Workspace {team.pk} has no key; this workspace is not usable over the API.")
    return team.key


def unwrap_view(result: tuple[int, Any], *, action: str) -> dict[str, Any]:
    """Turn a delegated ninja view's ``(status, payload)`` into a dict or a ``ToolError``.

    The view's own message is preserved: it is far more specific than anything
    this layer could synthesise (which schema failed, which duplicate was hit).
    Schema payloads are flattened to dicts so callers never re-check the type.
    """
    status, payload = result
    if hasattr(payload, "dict"):  # a ninja Schema
        payload = payload.dict()
    if status >= 400:
        detail = payload.get("detail") if isinstance(payload, dict) else str(payload)
        raise ToolError(f"{action} failed ({status}): {detail}")
    return payload if isinstance(payload, dict) else {"result": payload}


def not_found(kind: str, identifier: str) -> ToolError:
    """A uniform not-found error.

    Deliberately identical whether the resource is absent or merely invisible to
    this token: distinguishing them would let a caller probe for the existence
    of resources in workspaces it cannot read.
    """
    return ToolError(f"No {kind} found with id {identifier!r} in this workspace.")
