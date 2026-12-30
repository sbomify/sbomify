"""Single authorization decision point.

``can(actor, action, resource)`` is the one front door for authorization. It maps
a named ``action`` to a capability tier, then **delegates** to the enforcement
primitives — ``verify_item_access`` (role-based) and ``check_component_access``
(resource-attribute-based).

Authorization is consolidated here: call sites use ``can``, and a ruff
banned-api rule blocks new direct ``verify_item_access`` imports outside the
authz core, so role checks don't scatter again. ``can`` still delegates to
``verify_item_access`` / ``check_component_access`` — it unifies the two, it
doesn't replace them.

``can`` also enforces API-token **action scopes** (#215): when the actor is a
request authenticated by a scoped access token, the action must be in the
token's scopes (a set of action strings) or the decision is denied *before* the
role/ABAC check — scope can only narrow, never widen. An unscoped (``NULL``)
token is full-capability (legacy default).

Finer workspace roles (#468): admins were raised to near-owners — the only
capability they lack is deleting the workspace. Deletion of domain resources,
workspace settings, billing and member management all moved from owner-only to
``ADMINISTER``. The remaining owner-exclusive rule, *an admin may not remove an
owner*, is relational rather than a capability and therefore is NOT expressible
here; it lives in the member-removal guards in ``teams.views``.

Why a facade instead of a rewrite: every inline check passed a raw role list
(``["owner", "admin"]``) to ``verify_item_access``. Naming the role sets as
capabilities and giving each action one definition turns "what can an admin do"
from an emergent property of the call sites into a single table here.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

from django.http import HttpRequest

# Roles — mirror the keys of ``settings.WORKSPACE_SUPPORTED_ROLES``.
ROLE_OWNER = "owner"
ROLE_ADMIN = "admin"
ROLE_MEMBER = "member"
ROLE_OPERATOR = "operator"
ROLE_GUEST = "guest"
ROLE_BOT = "bot"

# Capability tiers: the named role sets every action is granted to. These tuples
# are the ONLY place roles are enumerated — call sites, view ``allowed_roles``
# and template capability flags all derive from them, so widening a tier widens
# every gate that uses it.
#
# Invariant: the human roles form a linear ladder,
# guest ⊂ operator ⊂ member ⊂ admin ⊂ owner. No role may hold a capability a
# more-privileged role lacks. ``bot`` sits outside the ladder — it is a synthetic
# OIDC publishing identity that can publish releases without being able to read
# most internal data. ``test_role_ladder_is_upward_closed``
# enforces the invariant; keeping it is what stops this degenerating into
# per-role permission soup where "what can an admin do" needs a codebase search.
OWNER_ONLY: tuple[str, ...] = (ROLE_OWNER,)
"""Reserved to the workspace owner. Deliberately tiny: deleting the workspace,
granting the owner role and changing audit log retention are the only
*capabilities* an admin lacks. The other
owner-exclusive rule — an admin may not remove an owner — is relational (it
depends on the target member's role, not just the actor's), so it cannot be
expressed as a tier and lives in the member-removal guards instead."""

ADMINISTER: tuple[str, ...] = (ROLE_OWNER, ROLE_ADMIN)
"""Workspace governance: settings, custom domain, trust-center config, branding,
billing, member management, integrations, and visibility changes. Admins are
near-owners; see ``OWNER_ONLY`` for the three things they can't do."""

MANAGE: tuple[str, ...] = (ROLE_OWNER, ROLE_ADMIN, ROLE_MEMBER)
"""Create/update products, components, releases, and artifact metadata — the
day-to-day work. Deliberately excludes *making things public*: changing a
product's or component's visibility is ``ADMINISTER``, because publishing to the
trust center is an outward-facing decision, not routine maintenance.

This is the line ``operator`` sits below: an operator reads the whole
inventory and rules on its vulnerabilities, but does not shape the inventory
itself. Adding a role here hands it product and component creation, so a
read-mostly role must never be added to this tier."""

DELETE: tuple[str, ...] = (ROLE_OWNER, ROLE_ADMIN)
"""Deletion of a domain resource (product / component / release / SBOM /
document). Kept as a tier distinct from ``MANAGE`` — deletion policy has moved
twice already, and a named tier makes moving it again a one-line change."""

TRIAGE: tuple[str, ...] = (ROLE_OWNER, ROLE_ADMIN, ROLE_MEMBER, ROLE_OPERATOR, ROLE_BOT)
"""Rule on a vulnerability finding: record an in-app triage decision (exploitable
/ not affected / risk accepted) and, for the roles that can also upload, store
the VEX that decision produces.

The one capability ``operator`` holds beyond reading. Carved out of ``PUBLISH``
because judging a finding and shipping an artifact are different jobs done by
different people — the same split every vulnerability-management tool draws
(Dependency-Track separates ``VULNERABILITY_ANALYSIS`` from ``BOM_UPLOAD``).

Holding this tier is NOT by itself enough to upload a VEX *file*: those endpoints
require ``artifact:publish`` as well, so an operator triages in the app and
through the triage API while artifact upload stays with members, admins and CI
bots."""

PUBLISH: tuple[str, ...] = (ROLE_OWNER, ROLE_ADMIN, ROLE_MEMBER, ROLE_BOT)
"""Upload artifacts and cut/tag releases — the CI publish workflow, granted to
OIDC/CI ``bot`` identities alongside owners and admins.

Guests were briefly in this tier (#468) so a low-trust member could contribute
artifacts. That grant is withdrawn: ``guest`` is an *external* trust-center role
and holds no capability at all. The former ``RELEASE_PUBLISH`` tier existed only
to keep guests out of release-cutting while leaving them artifact upload; with
guests holding nothing, it was identical to this tier and has been removed."""

# ``READ_INTERNAL``/``READ_INTERNAL_OR_BOT`` were ``READ_MEMBER``/``READ_MEMBER_OR_BOT``.
# Renamed because the tier means "internal roles only, guests excluded", which
# "READ_MEMBER" no longer conveys once guests are external — and would be
# actively misleading next to a role literally named ``member`` (#468).
READ_INTERNAL: tuple[str, ...] = (ROLE_OWNER, ROLE_ADMIN, ROLE_MEMBER, ROLE_OPERATOR)
"""Read internal (non-public) workspace data. Internal roles only — a guest is
an external trust-center visitor and must not be able to enumerate a workspace's
private inventory. Guests reach restricted content solely through the
attribute-based ``component:access`` path (visibility + NDA + approved request),
which this tier does not govern."""

NOBODY: tuple[str, ...] = ()
"""Held by no role: a capability that is defined but switched off. Switching
it on is moving its action to a tier."""

READ_INTERNAL_OR_BOT: tuple[str, ...] = READ_INTERNAL + (ROLE_BOT,)
"""``READ_INTERNAL`` plus the CI/OIDC ``bot``: reading releases is part of the
publish workflow (the action checks whether a release already exists before
creating it), so a bot must reach release reads that other internal reads still
deny it."""


# Human-facing explanation of each role, ordered most- to least-privileged.
# Deliberately kept beside the capability table above: the workspace members page
# is the only place a user ever learns what a role means, so a tier change and
# its explanation have to move together or the UI quietly starts lying.
# ``bot`` is omitted — it is a synthetic OIDC publishing identity, never assigned
# by a human and never shown in role pickers.
ROLE_DESCRIPTIONS: tuple[tuple[str, str, str], ...] = (
    (
        ROLE_OWNER,
        "Owner",
        "Full control of the workspace. Everything an admin can do, plus deleting "
        "the workspace, making someone an owner, changing how long the audit log "
        "is kept, and changing or removing admins and other owners.",
    ),
    (
        ROLE_ADMIN,
        "Admin",
        "Runs the workspace day to day: create, edit and delete products, "
        "components and releases; upload artifacts; manage workspace settings, "
        "the Trust Center, integrations, members and billing. Cannot make someone "
        "an owner, change or remove an owner or another admin, change how long the "
        "audit log is kept, or delete the workspace.",
    ),
    (
        ROLE_MEMBER,
        "Member",
        "Day-to-day work: create and edit products, components and releases, "
        "upload SBOMs and documents, and triage vulnerabilities. Cannot delete "
        "anything, change what is public, or reach workspace settings, billing "
        "or members.",
    ),
    (
        ROLE_OPERATOR,
        "Operator",
        "Reads the workspace and rules on its vulnerabilities: sees every product, "
        "component, release, SBOM and document, and triages findings as exploitable, "
        "not affected or risk accepted. Cannot create or edit anything else, upload "
        "artifacts, or reach workspace settings, billing or members.",
    ),
    (
        ROLE_GUEST,
        "Guest",
        "External access, granted through the Trust Center rather than invited "
        "directly. Sees your public pages, plus everything on the gated "
        "components they have been approved for and signed the NDA for: "
        "documents, SBOMs and vulnerability information alike. Cannot see "
        "anything else in the workspace.",
    ),
)


@dataclass(frozen=True)
class Decision:
    """Outcome of an authorization check. Truthy iff access is allowed."""

    allowed: bool
    reason: str = ""

    def __bool__(self) -> bool:
        return self.allowed


# action ("<resource>:<verb>") -> the role tuple it requires. These mirror the
# allowed_roles lists at today's call sites exactly.
_ROLE_ACTIONS: dict[str, tuple[str, ...]] = {
    # owner-only
    "workspace:delete": OWNER_ONLY,
    # Inviting someone as owner. Without it an admin could invite an address
    # they control and step past "an admin may not remove an owner".
    "member:grant_owner": OWNER_ONLY,
    # owner + admin governance
    "workspace:administer": ADMINISTER,
    "billing:manage": ADMINISTER,
    "member:manage": ADMINISTER,
    "component:administer": ADMINISTER,
    # Publishing to the trust center is an outward-facing decision, so it is
    # carved out of MANAGE the way DELETE is: a member maintains a component but
    # does not decide the world can see it.
    "product:set_visibility": ADMINISTER,
    # Advisories are outward-facing from the first draft: the pages already
    # hold every advisory write at ADMINISTER (core/views/security_advisories),
    # and the API is the same door. Publishing and withdrawing move an
    # advisory in and out of the trust center, the same act as setting a
    # product's visibility, so they share this tier rather than MANAGE.
    # Deleting is its own action so the AI agent preset can draft and edit
    # without being able to take a published advisory off the trust center.
    "advisory:manage": ADMINISTER,
    "advisory:publish": ADMINISTER,
    "advisory:delete": ADMINISTER,
    # CRA Article 14 reports go to ENISA and the national CSIRTs, so recording
    # one is the same outward act as publishing an advisory.
    "cra_report:manage": ADMINISTER,
    # The CRA Declaration-of-Conformity assessment wizard. Reading and editing an
    # assessment are both owner/admin today (the wizard is governance, not
    # day-to-day contribution), so both sit at ADMINISTER. Split read from manage
    # so a read-only token reads the assessment but cannot save steps, generate a
    # document, or sign a DoC — the scope gate in can() enforces that split, which
    # a bare role check (verify_item_access) cannot.
    "cra_assessment:read": ADMINISTER,
    "cra_assessment:manage": ADMINISTER,
    # Compliance control catalogs are workspace-level framework configuration:
    # activating, importing, editing status/mappings/evidence and running
    # automation sync. Owner/admin, like the rest of workspace governance, and a
    # named action so a scoped token (read-only / publish / agent) cannot write
    # them just because its holder happens to be an admin.
    "controls:manage": ADMINISTER,
    "component:set_visibility": ADMINISTER,
    # An OIDC trusted-publisher binding is a standing, non-expiring publish grant
    # to an external repo — unlike a PAT, which is scoped, expiring and tied to
    # one person. Carved out of component:manage for the same reason.
    "component:manage_publishers": ADMINISTER,
    # Trust-center access requests: seeing who asked, and approving, rejecting
    # or revoking. Approval makes the requester a guest of the workspace.
    "access_request:read": ADMINISTER,
    "access_request:decide": ADMINISTER,
    # The workspace audit log: who did what. Reading it shows every member's
    # activity, so it is governance. Its retention decides how long that record
    # survives, and the nightly purge applies a shortened window at once, so an
    # admin could otherwise erase the history of their own actions. Owner only.
    "audit_log:read": ADMINISTER,
    "audit_log:manage": OWNER_ONLY,
    # owner + admin management (the dominant capability)
    # Workspace configuration — contact profiles, suppliers. NOT "create a
    # thing in this workspace": that is product:create / component:create.
    "workspace:manage": ADMINISTER,
    "product:create": MANAGE,
    "product:manage": MANAGE,
    "component:create": MANAGE,
    "component:manage": MANAGE,
    "release:manage": MANAGE,
    "sbom:manage": MANAGE,
    "document:manage": MANAGE,
    # release publishing — the CI/OIDC bot's job (create a release, tag artifacts
    # to it), alongside owners and admins.
    "release:create": PUBLISH,
    "release:tag": PUBLISH,
    # deletion of domain resources — owner + admin
    "product:delete": DELETE,
    "component:delete": DELETE,
    "release:delete": DELETE,
    "sbom:delete": DELETE,
    "document:delete": DELETE,
    # artifact upload — owners, admins and OIDC/CI bot identities
    "artifact:publish": PUBLISH,
    # Ruling on a finding — the in-app triage decisions, and the VEX they are
    # written into. Rewrites the workspace's stored vulnerability posture (the
    # re-annotated scan summaries feed every dashboard), which is why it is a
    # capability at all rather than part of reading. ``TRIAGE``, not ``PUBLISH``:
    # this is the ``operator`` role's whole job. The VEX *file upload* endpoints
    # pair it with ``artifact:publish``, so they stay closed to operators.
    "artifact:publish_vex": TRIAGE,
    # The VEX approval queue. Submitting changes nothing until someone approves,
    # so it is open to everyone who may rule on a finding, CI bots and the AI
    # agents working from a fix prompt included. Deciding applies the
    # submission, which is a triage ruling, so it is open to every internal role
    # but never to a bot: an agent must not approve its own work.
    "vex_submission:create": TRIAGE,
    "vex_submission:read": TRIAGE,
    "vex_submission:decide": READ_INTERNAL,
    # Bug bounty reports. Reading one is internal, so an operator reads the
    # queue; everything else is MANAGE, which keeps operators read-only there.
    # ``triage`` is what the workspace's AI agent may do on its own: move a new
    # report along, ask for more information, suggest a severity, propose a
    # closure and close spam. Writing an internal note and writing to the
    # researcher are separate actions, so one can be granted without the other.
    # ``decide`` is what only a person does: accept, set the final severity,
    # resolve, confirm a closure. Callers check it with ``person_can``.
    "security_report:read": READ_INTERNAL,
    "security_report:triage": MANAGE,
    "security_report:note": MANAGE,
    "security_report:reply": MANAGE,
    "security_report:decide": MANAGE,
    # Switching the program on puts a form on the Trust Center and points
    # security.txt at it: outward-facing, like setting visibility.
    "security_report:configure": ADMINISTER,
    # Recording a bounty, for the bounty phase. Off until then, and never
    # granted to a token of any kind once it is on (``_PEOPLE_ONLY_ACTIONS``).
    "security_report:award": NOBODY,
    # internal reads — guests are external and hold none of these
    "workspace:read": READ_INTERNAL,
    "component:read_internal": READ_INTERNAL,
    "product:read": READ_INTERNAL,
    "advisory:read": READ_INTERNAL,
    "cra_report:read": READ_INTERNAL,
    "release:read": READ_INTERNAL_OR_BOT,
    "document:read": READ_INTERNAL,
    "sbom:read": READ_INTERNAL,
}

# Actions authorized by resource attributes (visibility / NDA / access request)
# rather than role. Delegated to ``check_component_access``; the resource must be
# a Component or expose ``.component``.
_ABAC_ACTIONS: frozenset[str] = frozenset({"component:access"})

# Actions a signed-in user takes for themselves in a workspace they need not
# belong to: filing an access request, then reading and signing its NDA. No role
# applies; only the token's scope and workspace binding can narrow them. The
# resource is the Team being asked.
_SELF_ACTIONS: frozenset[str] = frozenset({"access_request:submit"})

# Actions a token never grants, whatever its scopes: a person takes them in the
# app, signed in. ``can`` refuses them for any token, full and wildcard included.
_PEOPLE_ONLY_ACTIONS: frozenset[str] = frozenset({"security_report:award"})

# Every action ``can`` understands — the vocabulary a token scope draws from.
ALL_ACTIONS: frozenset[str] = frozenset(_ROLE_ACTIONS) | _ABAC_ACTIONS | _SELF_ACTIONS
# Resource prefixes (the part before ``:``) — the valid targets of a ``<res>:*`` bundle.
_RESOURCES: frozenset[str] = frozenset(a.split(":", 1)[0] for a in ALL_ACTIONS)

# Token scope grammar (a scope is a set of ``can`` action strings):
#   "*"                 -> every action (full token)
#   "<resource>:*"      -> every verb for that resource
#   "<resource>:<verb>" -> that exact action
SCOPE_WILDCARD = "*"


def is_valid_scope(scope: str) -> bool:
    """True iff ``scope`` is a grammatically valid token scope string."""
    if scope == SCOPE_WILDCARD or scope in ALL_ACTIONS:
        return True
    return scope.endswith(":*") and scope[:-2] in _RESOURCES


# Named scope presets surfaced in the token-creation UI. Each label maps to a
# concrete scope value (``None`` = full / unscoped). Kept here so the UI can't
# drift from the action vocabulary above.
SCOPE_PRESETS: dict[str, list[str] | None] = {
    "full": None,
    # The CI publish workflow the action performs end to end: upload an artifact,
    # then check / create / tag its release. Without the release actions a
    # publish-scoped CI token uploads fine but 403s the moment it cuts a release.
    "publish": ["artifact:publish", "release:read", "release:create", "release:tag"],
    # An AI agent working from a fix prompt: read the prompt, then submit its VEX
    # to the approval queue and check on it. It cannot apply a ruling itself, so
    # nothing it sends takes effect until a person approves it. It may also draft
    # and edit security advisories, but publishing, withdrawing and deleting stay
    # with a person, and once an advisory is published every change it sends is
    # held for approval (security_advisories/services/proposals.py), so nothing
    # it writes reaches the trust center on its own.
    "agent": [
        "workspace:read",
        "vex_submission:create",
        "vex_submission:read",
        "advisory:read",
        "advisory:manage",
        "security_report:read",
        "security_report:triage",
        "security_report:note",
        "security_report:reply",
    ],
    # Every read action (``<resource>:read`` / ``read_internal``) plus the ABAC
    # component:access read path, so a read-only token can still read
    # gated/public components (can() checks scope before ABAC). Keyed on the verb,
    # not a tier identity, so a read action moving to a bot-inclusive tier (e.g.
    # release:read) stays in the read-only preset.
    "read_only": sorted(
        [action for action in _ROLE_ACTIONS if action.split(":", 1)[1].startswith("read")] + list(_ABAC_ACTIONS)
    ),
}


# Every scope list the AI agent preset has ever stored. Tokens keep the list they
# were created with, so recognising an agent token means matching any of these,
# not just today's preset.
_AGENT_SCOPE_HISTORY: tuple[frozenset[str], ...] = (
    frozenset({"workspace:read", "vex_submission:create", "vex_submission:read"}),
    frozenset({"workspace:read", "vex_submission:create", "vex_submission:read", "advisory:read", "advisory:manage"}),
    frozenset(SCOPE_PRESETS["agent"] or []),
)


def is_agent_scope(scopes: list[str] | None) -> bool:
    """True iff ``scopes`` is a list the AI agent preset produced, now or before."""
    return scopes is not None and frozenset(scopes) in _AGENT_SCOPE_HISTORY


# Every scope list the publish preset has ever stored, for the same reason.
_PUBLISH_SCOPE_HISTORY: tuple[frozenset[str], ...] = (
    frozenset({"artifact:publish"}),
    frozenset(SCOPE_PRESETS["publish"] or []),
)


def scope_label(scopes: list[str] | None) -> str:
    """The token type a person picked when creating a token, read back off its stored scopes.

    Matches the preset labels in the token-creation form. A token whose scopes
    match no preset, past or present, is ``Custom``.
    """
    if scopes is None:
        return "Full access"
    scope_set = frozenset(scopes)
    if scope_set in _AGENT_SCOPE_HISTORY:
        return "AI agent"
    if scope_set in _PUBLISH_SCOPE_HISTORY:
        return "Publish only"
    # Keyed on the verb like the preset itself, so a read-only token made before
    # a read action was added still reads as read-only.
    if scope_set and all(s.split(":", 1)[-1].startswith("read") or s in _ABAC_ACTIONS for s in scope_set):
        return "Read-only"
    return "Custom"


def credential_channel(request: Any) -> str:
    """How an API request was sent, read off its credential: ``ci``, ``agent`` or ``api``.

    ``ci`` is an OIDC trusted-publishing token. ``agent`` is a token made with
    the AI agent preset: a choice a person made when creating it, which is as
    close to "this is an agent" as a token, always owned by a person, can say.
    Anything else, a signed-in session calling the API included, is ``api``.
    """
    from sbomify.apps.oidc.permissions import request_is_oidc_authed

    if request_is_oidc_authed(request):
        return "ci"
    token = getattr(request, "access_token_record", None)
    if token is not None and is_agent_scope(token.scopes):
        return "agent"
    return "api"


def scope_permits(scopes: list[str] | None, action: str) -> bool:
    """Does a token's ``scopes`` grant ``action``?

    ``None`` means an unscoped (legacy / full-capability) token — it permits
    everything, matching the ``expires_at IS NULL = never expires`` precedent.
    An empty list permits nothing. Scope can only *narrow* access; the role and
    resource-attribute checks still run afterwards.

    Public because the MCP server (``sbomify.apps.mcp.registry``) reuses it to
    filter its advertised tool list to what the caller's token could actually
    invoke. That is presentation only — enforcement remains ``can()`` below.
    """
    if scopes is None or SCOPE_WILDCARD in scopes:
        return True
    if action in scopes:
        return True
    resource = action.split(":", 1)[0]
    return f"{resource}:*" in scopes


class UnknownActionError(KeyError):
    """Raised when ``can`` is asked about an action that isn't registered."""


def _stub_request_for_user(user: Any) -> HttpRequest:
    """A request carrying just ``user`` and an EMPTY session.

    Mirrors ``check_component_access_for_user``: the empty session makes
    ``verify_item_access`` skip nothing it wouldn't already (the role is read
    from the live DB), and there is no token scope. Use for delegated checks
    that have no authenticated HTTP request to trust.
    """
    stub = HttpRequest()
    stub.user = user
    stub.session = {}  # type: ignore[assignment]
    return stub


def can(actor: Any, action: str, resource: Any) -> Decision:
    """Authorize ``actor`` to perform ``action`` on ``resource``.

    ``actor`` is an ``HttpRequest`` (preserving token-workspace scoping) or a
    ``User`` (a delegated, session-less check against live DB state). ``action``
    is a registered ``"<resource>:<verb>"`` string; an unregistered action
    raises ``UnknownActionError`` so typos fail loudly in development rather than
    silently allowing or denying.

    Delegates to the existing enforcement functions, so the decision matches the
    inline checks it replaces.
    """
    from sbomify.apps.core.services.access_control import check_component_access
    from sbomify.apps.core.utils import verify_item_access

    request = actor if isinstance(actor, HttpRequest) else _stub_request_for_user(actor)

    # Validate the action FIRST so a typo raises loudly even for a scoped token —
    # the scope gate below must not be able to mask an unregistered action as a
    # merely-denied Decision.
    if action not in ALL_ACTIONS:
        raise UnknownActionError(action)

    # Token action-scope gate: a scoped API token can only narrow access. Runs
    # before the role/ABAC dispatch so an out-of-scope action is denied even when
    # the user's role would allow it. Non-token actors (sessions, delegated
    # user-stub checks) carry no access_token_record, so this is a no-op for them.
    token = getattr(request, "access_token_record", None)
    if token is not None and action in _PEOPLE_ONLY_ACTIONS:
        return Decision(False, f"{action!r} is never granted to a token")
    if token is not None and not scope_permits(token.scopes, action):
        return Decision(False, f"token scope does not grant {action!r}")

    if action in _ABAC_ACTIONS:
        component = getattr(resource, "component", resource)
        result = check_component_access(request, component)
        return Decision(result.has_access, result.reason)

    if action in _SELF_ACTIONS:
        token_team = getattr(request, "token_team", None)
        if not request.user.is_authenticated:
            return Decision(False, "authentication required")
        if token_team is not None and token_team.pk != resource.pk:
            return Decision(False, "token is bound to another workspace")
        return Decision(True)

    roles = _ROLE_ACTIONS[action]  # present: validated against ALL_ACTIONS above
    allowed = verify_item_access(request, resource, list(roles))
    return Decision(allowed, "" if allowed else f"requires role in {roles}")


def person_can(request: Any, action: str, resource: Any) -> bool:
    """``can``, and the request does not come from an AI agent token.

    For decisions a review queue keeps for a person: approving what an agent
    sent. An agent token belongs to a person whose role passes, so the role
    check alone would let the agent approve its own work.
    """
    return bool(can(request, action, resource)) and credential_channel(request) != "agent"
