"""Characterization tests for the ``can()`` authorization front door.

These pin the role->capability behaviour and prove ``can`` is a faithful
delegation: its decision equals the existing ``verify_item_access`` /
``check_component_access`` for every role, resource and action — so migrating a
call site onto ``can`` cannot change behaviour.
"""

import pytest
from django.contrib.auth import get_user_model
from django.http import HttpRequest

from sbomify.apps.core import authz
from sbomify.apps.core.authz import Decision, UnknownActionError, can
from sbomify.apps.core.models import Component, Product
from sbomify.apps.core.utils import verify_item_access
from sbomify.apps.teams.models import Member, Workspace


def _user(username: str):
    return get_user_model().objects.create_user(username=username[:150], password="x")


def _member(team, user, role):
    """Create a Member, honouring the bot-role guard.

    ``role="bot"`` is reserved for OIDC synthetic identities; a pre_save signal
    rejects manual creation unless the sanctioned provisioning flag is set.
    """
    member = Member(team=team, user=user, role=role)
    if role == "bot":
        member._is_oidc_bot_provisioning = True
    member.save()
    return member


@pytest.fixture
def workspace(db):
    team = Workspace.objects.create(name="authz-team")
    component = Component.objects.create(name="authz-comp", team=team)
    return team, component


def _resource_for(res_key, team, component):
    """Resolve a matrix resource key to a model the action applies to."""
    if res_key == "team":
        return team
    if res_key == "product":
        return Product.objects.create(name="authz-prod", team=team)
    return component


# (action, resource, expected-allowed per role) — the role->capability matrix.
# This is the authoritative statement of who can do what; a tier change that
# isn't reflected here is a bug in one of the two.
_MATRIX = {
    # Admins are near-owners: workspace governance, member management, billing
    # and deletion of domain resources are all theirs.
    "workspace:administer": (
        "team",
        {"owner": True, "operator": False, "member": False, "admin": True, "guest": False, "bot": False},
    ),
    "billing:manage": (
        "team",
        {"owner": True, "operator": False, "member": False, "admin": True, "guest": False, "bot": False},
    ),
    "member:manage": (
        "team",
        {"owner": True, "operator": False, "member": False, "admin": True, "guest": False, "bot": False},
    ),
    "component:manage": (
        "component",
        {"owner": True, "operator": False, "member": True, "admin": True, "guest": False, "bot": False},
    ),
    "component:delete": (
        "component",
        {"owner": True, "operator": False, "member": False, "admin": True, "guest": False, "bot": False},
    ),
    "product:delete": (
        "product",
        {"owner": True, "operator": False, "member": False, "admin": True, "guest": False, "bot": False},
    ),
    "release:delete": (
        "product",
        {"owner": True, "operator": False, "member": False, "admin": True, "guest": False, "bot": False},
    ),
    "sbom:delete": (
        "component",
        {"owner": True, "operator": False, "member": False, "admin": True, "guest": False, "bot": False},
    ),
    "document:delete": (
        "component",
        {"owner": True, "operator": False, "member": False, "admin": True, "guest": False, "bot": False},
    ),
    # ...except the two OWNER_ONLY carve-outs. Deleting the workspace is the only
    # capability an admin lacks; "an admin may not remove an owner" is relational
    # and lives in the member-removal guards, not here.
    "access_request:read": (
        "team",
        {"owner": True, "operator": False, "member": False, "admin": True, "guest": False, "bot": False},
    ),
    "access_request:decide": (
        "team",
        {"owner": True, "operator": False, "member": False, "admin": True, "guest": False, "bot": False},
    ),
    # CRA Declaration-of-Conformity wizard and compliance control catalogs are
    # workspace governance: owner/admin only, both read and write.
    "cra_assessment:read": (
        "team",
        {"owner": True, "operator": False, "member": False, "admin": True, "guest": False, "bot": False},
    ),
    "cra_assessment:manage": (
        "team",
        {"owner": True, "operator": False, "member": False, "admin": True, "guest": False, "bot": False},
    ),
    "controls:manage": (
        "team",
        {"owner": True, "operator": False, "member": False, "admin": True, "guest": False, "bot": False},
    ),
    "workspace:delete": (
        "team",
        {"owner": True, "operator": False, "member": False, "admin": False, "guest": False, "bot": False},
    ),
    "member:grant_owner": (
        "team",
        {"owner": True, "operator": False, "member": False, "admin": False, "guest": False, "bot": False},
    ),
    # Guests hold NO capability — they are external trust-center visitors and
    # reach restricted content only through the ABAC component:access path.
    # Every guest column below being False is the point of this table.
    "artifact:publish": (
        "component",
        {"owner": True, "operator": False, "member": True, "admin": True, "guest": False, "bot": True},
    ),
    "workspace:read": (
        "team",
        {"owner": True, "operator": True, "member": True, "admin": True, "guest": False, "bot": False},
    ),
    "component:administer": (
        "component",
        {"owner": True, "operator": False, "member": False, "admin": True, "guest": False, "bot": False},
    ),
    # The carve-outs: a member maintains a component but does not decide the
    # world can see it, nor hand an external repo a standing publish grant.
    "product:set_visibility": (
        "product",
        {"owner": True, "operator": False, "member": False, "admin": True, "guest": False, "bot": False},
    ),
    "component:set_visibility": (
        "component",
        {"owner": True, "operator": False, "member": False, "admin": True, "guest": False, "bot": False},
    ),
    "component:manage_publishers": (
        "component",
        {"owner": True, "operator": False, "member": False, "admin": True, "guest": False, "bot": False},
    ),
    "product:read": (
        "product",
        {"owner": True, "operator": True, "member": True, "admin": True, "guest": False, "bot": False},
    ),
    # CI/OIDC publish workflow: a release-cutting bot reads (to check existence),
    # creates, and tags releases — but cannot rename or delete them.
    "release:read": (
        "product",
        {"owner": True, "operator": True, "member": True, "admin": True, "guest": False, "bot": True},
    ),
    "release:create": (
        "product",
        {"owner": True, "operator": False, "member": True, "admin": True, "guest": False, "bot": True},
    ),
    "release:tag": (
        "product",
        {"owner": True, "operator": False, "member": True, "admin": True, "guest": False, "bot": True},
    ),
    "release:manage": (
        "product",
        {"owner": True, "operator": False, "member": True, "admin": True, "guest": False, "bot": False},
    ),
    # The operator's one capability beyond reading, and the reason the role
    # exists: rule on a finding without being able to change the inventory.
    "artifact:publish_vex": (
        "component",
        {"owner": True, "operator": True, "member": True, "admin": True, "guest": False, "bot": True},
    ),
    # Bug bounty reports: an operator reads them and decides nothing, and no
    # role triages or decides without being able to change the inventory.
    "security_report:read": (
        "team",
        {"owner": True, "operator": True, "member": True, "admin": True, "guest": False, "bot": False},
    ),
    "security_report:triage": (
        "team",
        {"owner": True, "operator": False, "member": True, "admin": True, "guest": False, "bot": False},
    ),
    "security_report:note": (
        "team",
        {"owner": True, "operator": False, "member": True, "admin": True, "guest": False, "bot": False},
    ),
    "security_report:reply": (
        "team",
        {"owner": True, "operator": False, "member": True, "admin": True, "guest": False, "bot": False},
    ),
    "security_report:decide": (
        "team",
        {"owner": True, "operator": False, "member": True, "admin": True, "guest": False, "bot": False},
    ),
    # Switching the program on publishes a form and rewrites security.txt.
    "security_report:configure": (
        "team",
        {"owner": True, "operator": False, "member": False, "admin": True, "guest": False, "bot": False},
    ),
    # Defined for the bounty phase and held by nobody until it ships.
    "security_report:award": (
        "team",
        {"owner": False, "operator": False, "member": False, "admin": False, "guest": False, "bot": False},
    ),
}
_CASES = [
    (a, role, exp[role])
    for a, (_res, exp) in _MATRIX.items()
    for role in ("owner", "admin", "member", "operator", "guest", "bot")
]


@pytest.mark.django_db
@pytest.mark.parametrize("action,role,expected", _CASES)
def test_role_capability_matrix(workspace, action, role, expected):
    team, component = workspace
    resource = _resource_for(_MATRIX[action][0], team, component)
    user = _user(f"{role}-{action.replace(':', '-')}")
    _member(team, user, role)

    decision = can(user, action, resource)
    assert isinstance(decision, Decision)
    assert decision.allowed is expected
    assert bool(decision) is expected
    # ...and (not decision) mirrors the legacy `if not verify_item_access(...)`.
    assert (not decision) is (not expected)


# The human role ladder, least- to most-privileged. ``bot`` is deliberately
# absent: it is a synthetic OIDC publishing identity that sits outside the
# ladder (it can publish releases but cannot read most internal data), so
# including it would make the invariant below meaningless.
_ROLE_LADDER = (
    authz.ROLE_GUEST,
    authz.ROLE_OPERATOR,
    authz.ROLE_MEMBER,
    authz.ROLE_ADMIN,
    authz.ROLE_OWNER,
)


@pytest.mark.parametrize("action", sorted(authz._ROLE_ACTIONS))
def test_role_ladder_is_upward_closed(action):
    """No role may hold a capability that a more-privileged role lacks.

    Every battle-tested permission model (GitLab, Sentry, GitHub) is a ladder
    where each role is a superset of the one below. Keeping that invariant is
    what stops the model degenerating into per-role permission soup, where
    answering "can an admin do X" requires reading every call site. A carve-out
    that breaks inheritance fails here rather than in production.
    """
    granted = authz._ROLE_ACTIONS[action]
    holders = [role in granted for role in _ROLE_LADDER]
    # Once a role on the ladder is granted the action, every role above it must
    # be too — i.e. the boolean sequence is non-decreasing.
    assert holders == sorted(holders), (
        f"{action!r} breaks role inheritance: granted to {sorted(set(granted) & set(_ROLE_LADDER))} "
        f"but not to every more-privileged role (ladder: {' < '.join(_ROLE_LADDER)})"
    )


def test_role_descriptions_cover_every_human_role():
    """The members page explains roles from ROLE_DESCRIPTIONS; a role missing
    there is invisible to users even though it is assignable."""
    described = {role for role, _label, _desc in authz.ROLE_DESCRIPTIONS}
    human_roles = {
        authz.ROLE_OWNER,
        authz.ROLE_ADMIN,
        authz.ROLE_MEMBER,
        authz.ROLE_OPERATOR,
        authz.ROLE_GUEST,
    }
    assert described == human_roles
    assert authz.ROLE_BOT not in described  # synthetic identity, never shown
    for _role, label, description in authz.ROLE_DESCRIPTIONS:
        assert label and description.strip().endswith(".")


@pytest.mark.django_db
@pytest.mark.parametrize("action", list(_MATRIX))
def test_non_member_is_always_denied(workspace, action):
    team, component = workspace
    resource = _resource_for(_MATRIX[action][0], team, component)
    assert can(_user(f"outsider-{action.replace(':', '-')}"), action, resource).allowed is False


@pytest.mark.django_db
def test_can_decision_equals_verify_item_access(workspace):
    """The faithfulness guarantee: can() == verify_item_access for every role."""
    team, component = workspace
    for role in ("owner", "admin", "member", "operator", "guest", "bot"):
        user = _user(f"equiv-{role}")
        _member(team, user, role)
        req = HttpRequest()
        req.user = user
        req.session = {}
        assert can(user, "component:manage", component).allowed == verify_item_access(
            req, component, list(authz.MANAGE)
        )
        assert can(user, "artifact:publish", component).allowed == verify_item_access(
            req, component, list(authz.PUBLISH)
        )


# The operator role, stated as its own contract rather than read off the matrix.
# An operator is a read-only user who rules on vulnerability findings:
# these two tests are the whole definition, and they fail loudly if a later tier
# change hands the role a write it should not have.
_OPERATOR_GRANTED = ("workspace:read", "product:read", "component:read_internal", "artifact:publish_vex")
_OPERATOR_DENIED = (
    "product:create",
    "product:manage",
    "component:create",
    "component:manage",
    "release:create",
    "artifact:publish",
    "product:delete",
    "component:delete",
    "workspace:administer",
    "member:manage",
)


@pytest.mark.django_db
@pytest.mark.parametrize("action", _OPERATOR_GRANTED)
def test_operator_reads_the_workspace_and_triages(workspace, action):
    team, component = workspace
    user = _user(f"op-yes-{action.replace(':', '-')}")
    _member(team, user, authz.ROLE_OPERATOR)
    resource = team if action.startswith("workspace:") else component
    if action == "product:read":
        resource = Product.objects.create(name="op-prod", team=team)
    assert can(user, action, resource).allowed is True


@pytest.mark.django_db
@pytest.mark.parametrize("action", _OPERATOR_DENIED)
def test_operator_cannot_change_the_inventory(workspace, action):
    """The point of the role: no products, no components, no uploads."""
    team, component = workspace
    user = _user(f"op-no-{action.replace(':', '-')}")
    _member(team, user, authz.ROLE_OPERATOR)
    resource = team if action.startswith(("workspace:", "member:")) else component
    if action.startswith(("product:", "release:")):
        resource = Product.objects.create(name=f"op-prod-{action[-6:]}", team=team)
    assert can(user, action, resource).allowed is False


@pytest.mark.django_db
def test_operator_cannot_upload_a_vex_file(workspace):
    """``artifact:publish_vex`` alone is not upload permission.

    The VEX upload endpoints require ``artifact:publish`` *as well*, which is
    what keeps triage (a judgement) separate from publishing (an artifact). If
    this ever passes for both actions, an operator has become a publisher.
    """
    team, component = workspace
    user = _user("op-vex-upload")
    _member(team, user, authz.ROLE_OPERATOR)
    assert can(user, "artifact:publish_vex", component).allowed is True
    assert can(user, "artifact:publish", component).allowed is False


@pytest.mark.django_db
def test_request_actor_preserves_token_workspace_scope(workspace):
    """A request actor keeps verify_item_access's token scoping: a token scoped
    to another workspace denies even an owner."""
    team, component = workspace
    owner = _user("scoped-owner")
    _member(team, owner, "owner")
    other_team = Workspace.objects.create(name="other-ws")

    req = HttpRequest()
    req.user = owner
    req.session = {}
    req.token_team = other_team  # scoped elsewhere
    assert can(req, "component:manage", component).allowed is False

    req.token_team = team  # in scope
    assert can(req, "component:manage", component).allowed is True


@pytest.mark.django_db
def test_abac_action_delegates_to_component_access(workspace):
    team, component = workspace
    outsider = _user("abac-outsider")

    component.visibility = Component.Visibility.PUBLIC
    component.save()
    assert can(outsider, "component:access", component).allowed is True

    component.visibility = Component.Visibility.PRIVATE
    component.save()
    assert can(outsider, "component:access", component).allowed is False

    member = _user("abac-member")
    _member(team, member, "owner")
    assert can(member, "component:access", component).allowed is True


def test_unknown_action_raises():
    with pytest.raises(UnknownActionError):
        can(HttpRequest(), "component:teleport", object())


def test_decision_is_fail_closed_in_boolean_context():
    """Security invariant: a denied Decision MUST be falsy.

    Call sites guard with ``if not can(...)``; that only denies if ``Decision``
    is falsy when ``allowed`` is False. Without ``__bool__`` the object would be
    truthy, ``not can(...)`` would always be False, and every gate would fail
    OPEN. This pins the fail-closed behaviour directly.
    """
    assert bool(Decision(allowed=False)) is False
    assert bool(Decision(allowed=True)) is True
    # `if not can(...)` -> enters the deny branch only for a denied decision.
    assert (not Decision(allowed=False)) is True
    assert (not Decision(allowed=True)) is False


def test_all_can_actions_used_in_code_are_registered():
    """Every action string passed to can() across the (non-test) codebase must
    be registered in the catalog — otherwise can() raises UnknownActionError at
    runtime. Guards against typos / renames that the type checker can't catch.
    """
    import ast
    import pathlib

    apps_root = pathlib.Path(__file__).resolve().parents[2]  # sbomify/apps
    registered = set(authz.ALL_ACTIONS)

    # Parse the AST and pull the literal 2nd argument of real can(...) calls.
    # This avoids the regex pitfalls of matching quotes/docstrings: it sees only
    # actual calls, and both "single" and 'double' quoted literals. Dynamic
    # actions (variables / f-strings) are skipped — they can't be checked
    # statically, but every action also appears as a literal at some call site.
    # Skip dirs that can't contain can() call sites (tests) or are large and
    # generated (migrations, schema modules) — keeps the scan fast. ``parts``
    # is platform-independent, unlike a "/tests/" substring check.
    skip_dirs = {"tests", "migrations", "sbom_format_schemas"}
    used: set[str] = set()
    for path in apps_root.rglob("*.py"):
        if path.name == "authz.py" or skip_dirs.intersection(path.parts):
            continue
        for node in ast.walk(ast.parse(path.read_text(), filename=str(path))):
            if not isinstance(node, ast.Call) or len(node.args) < 2:
                continue
            func = node.func
            name = func.id if isinstance(func, ast.Name) else getattr(func, "attr", None)
            arg = node.args[1]
            if name == "can" and isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                used.add(arg.value)

    unregistered = used - registered
    assert not unregistered, f"can() actions used in code but missing from the catalog: {sorted(unregistered)}"
    # Sanity: the scan actually found the migrated actions.
    assert {"product:manage", "component:manage", "artifact:publish"} <= used


class TestScopePermits:
    """Token action-scope grammar: a scope is a set of can() action strings.

    NULL/None scopes = full (legacy/back-compat); "*" = full; "<resource>:*" =
    every verb for that resource; "<resource>:<verb>" = that exact action.
    """

    def test_none_scope_permits_everything(self):
        assert authz.scope_permits(None, "component:manage") is True
        assert authz.scope_permits(None, "workspace:delete") is True

    def test_wildcard_permits_everything(self):
        assert authz.scope_permits(["*"], "component:manage") is True
        assert authz.scope_permits(["*"], "billing:manage") is True

    def test_exact_action_scope(self):
        assert authz.scope_permits(["sbom:read"], "sbom:read") is True
        assert authz.scope_permits(["sbom:read"], "sbom:manage") is False
        assert authz.scope_permits(["sbom:read"], "component:manage") is False

    def test_resource_bundle_scope(self):
        assert authz.scope_permits(["component:*"], "component:manage") is True
        assert authz.scope_permits(["component:*"], "component:read_internal") is True
        assert authz.scope_permits(["component:*"], "sbom:manage") is False

    def test_empty_scope_permits_nothing(self):
        assert authz.scope_permits([], "sbom:read") is False

    def test_publish_only_token(self):
        scopes = ["artifact:publish"]
        assert authz.scope_permits(scopes, "artifact:publish") is True
        assert authz.scope_permits(scopes, "component:manage") is False

    def test_is_valid_scope(self):
        assert authz.is_valid_scope("*") is True
        assert authz.is_valid_scope("component:*") is True
        assert authz.is_valid_scope("sbom:read") is True
        assert authz.is_valid_scope("artifact:publish") is True
        # invalid
        assert authz.is_valid_scope("bogus:verb") is False
        assert authz.is_valid_scope("nonresource:*") is False
        assert authz.is_valid_scope("sbom") is False
        assert authz.is_valid_scope("") is False

    def test_all_actions_matches_registered_actions(self):
        assert "component:manage" in authz.ALL_ACTIONS
        assert "artifact:publish" in authz.ALL_ACTIONS
        assert "component:access" in authz.ALL_ACTIONS  # ABAC action included


@pytest.mark.django_db
class TestTokenScopeEnforcement:
    """can() enforces an authed token's action scopes BEFORE role/ABAC checks.

    A scope can only narrow: an owner whose token is scoped to ['sbom:read'] is
    still denied 'component:manage'. An unscoped (None) token behaves as today.
    """

    def _request(self, user, scopes):
        from sbomify.apps.access_tokens.models import AccessToken

        req = HttpRequest()
        req.user = user
        req.session = {}
        req.access_token_record = AccessToken(scopes=scopes)  # unsaved; only .scopes read
        return req

    def test_scoped_token_denies_out_of_scope_action(self, workspace):
        team, component = workspace
        owner = _user("scope-owner-1")
        _member(team, owner, "owner")
        req = self._request(owner, ["sbom:read"])
        # in scope
        assert can(req, "sbom:read", component).allowed is True
        # out of scope — owner role would allow, but the token doesn't grant it
        denied = can(req, "component:manage", component)
        assert denied.allowed is False
        assert "scope" in denied.reason.lower()

    def test_unscoped_token_behaves_as_role(self, workspace):
        team, component = workspace
        owner = _user("scope-owner-2")
        _member(team, owner, "owner")
        req = self._request(owner, None)  # legacy / full
        assert can(req, "component:manage", component).allowed is True

    def test_wildcard_token_behaves_as_role(self, workspace):
        team, component = workspace
        owner = _user("scope-owner-3")
        _member(team, owner, "owner")
        req = self._request(owner, ["*"])
        assert can(req, "component:manage", component).allowed is True

    def test_scope_cannot_widen_beyond_role(self, workspace):
        """A guest with an 'all actions' token still can't manage (role gates)."""
        team, component = workspace
        guest = _user("scope-guest")
        _member(team, guest, "guest")
        req = self._request(guest, ["*"])
        assert can(req, "component:manage", component).allowed is False  # role denies

    def test_publish_scoped_bot_token(self, workspace):
        team, component = workspace
        bot = _user("scope-bot")
        _member(team, bot, "bot")
        req = self._request(bot, ["artifact:publish"])
        assert can(req, "artifact:publish", component).allowed is True
        assert can(req, "component:manage", component).allowed is False


@pytest.mark.django_db
def test_scoped_token_unknown_action_still_raises(workspace):
    """A scoped token must NOT mask a typo'd action as a denied Decision — an
    unregistered action raises UnknownActionError regardless of token scope."""
    from sbomify.apps.access_tokens.models import AccessToken

    team, component = workspace
    owner = _user("scope-unknown-action")
    _member(team, owner, "owner")
    req = HttpRequest()
    req.user = owner
    req.session = {}
    req.access_token_record = AccessToken(scopes=["sbom:read"])
    with pytest.raises(UnknownActionError):
        can(req, "component:teleport", component)


def test_read_only_preset_includes_abac_access():
    """The read-only scope must cover the ABAC component:access read path, not
    just the role-based read actions, or read-only tokens couldn't read gated
    components (can() checks scope before ABAC)."""
    assert "component:access" in authz.SCOPE_PRESETS["read_only"]


def test_no_view_gates_on_the_cached_session_role():
    """Authorization and UI gating must read the Member row, not the session cache.

    ``session["current_workspace"]["role"]`` has a 300s TTL, so a demoted user keeps
    being offered controls they can no longer use and a promoted one keeps
    missing controls they can. Every gate built on it in this codebase has been a
    bug, and the class kept reappearing one file at a time across four review
    rounds — hence a test rather than another comment.

    ``teams.utils`` is exempt: it *writes* that cache, so reading the old value
    to carry it forward is the one legitimate use.
    """
    import pathlib
    import re

    apps_root = pathlib.Path(__file__).resolve().parents[2]
    # Python subscript/.get() access, and the dotted access templates use. The
    # first version of this test scanned only *.py with only the Python pattern,
    # and a template gate — ``current_team.role == 'owner'`` in
    # teams/team_settings.html.j2 — sat behind both holes until an audit found
    # it. A guardrail that covers one of the two dialects is not a guardrail.
    # Both names: the session key was renamed to current_workspace, and a
    # pattern that only knew the old one stopped seeing the key it guards.
    pattern = re.compile(r"""current_(?:team|workspace)(?:\.get\(["']role["']\)|\[["']role["']\]|\.role\b)""")
    exempt = {"teams/utils.py"}

    # Prose *about* the rule is not a violation of it. Docstrings here quote the
    # forbidden expression in backticks to explain why it is forbidden, so strip
    # inline-code spans before matching rather than exempting whole files.
    code_span = re.compile(r"``[^`]*``|`[^`]*`")

    offenders = []
    for suffix in ("*.py", "*.j2"):
        for path in apps_root.rglob(suffix):
            rel = path.relative_to(apps_root).as_posix()
            if "tests" in path.parts or rel in exempt:
                continue
            for number, line in enumerate(path.read_text().splitlines(), 1):
                if pattern.search(code_span.sub("", line)):
                    offenders.append(f"{rel}:{number}")

    assert not offenders, (
        "These read the cached session role. In Python use "
        "teams.queries.get_member_role_by_key; in templates use the capability flags from "
        "core.context_processors.team_context (is_owner / can_administer / can_manage / "
        f"can_delete) so the UI agrees with what the handler enforces: {offenders}"
    )


@pytest.mark.django_db
class TestTheOperatorCanReachWhatItMayDo:
    """A capability nothing in the UI can get to is not a capability.

    ``operator`` reads internal state and holds one write,
    ``artifact:publish_vex``. Both of the screens that write is for gated
    their *view* on a MANAGE-tier action, so an operator fell through to the
    public component page and got a 403 from the scan report -- and its
    triage right was unreachable from anywhere.
    """

    def test_viewing_the_security_picture_is_a_read(self) -> None:
        from sbomify.apps.core import authz

        # The action viewer_rights asks, and the one SBOM reads ask.
        assert authz.ROLE_OPERATOR in authz._ROLE_ACTIONS["component:read_internal"]
        assert authz.ROLE_OPERATOR in authz._ROLE_ACTIONS["sbom:read"]

    def test_the_view_gates_use_those_read_actions(self) -> None:
        """Pinned against the source, because this is the mistake that was made."""
        import inspect

        from sbomify.apps.core.services import component_security

        rights = inspect.getsource(component_security.viewer_rights)
        assert '"component:read_internal"' in rights
        assert '"component:manage"' not in rights

    def test_recording_a_decision_is_still_a_separate_write(self) -> None:
        """Widening the read must not widen the write."""
        from sbomify.apps.core import authz

        assert authz.ROLE_OPERATOR in authz._ROLE_ACTIONS["artifact:publish_vex"]
        assert authz.ROLE_OPERATOR not in authz._ROLE_ACTIONS["component:manage"]
        assert authz.ROLE_OPERATOR not in authz._ROLE_ACTIONS["sbom:manage"]
        assert authz.ROLE_OPERATOR not in authz._ROLE_ACTIONS["artifact:publish"]


@pytest.mark.parametrize(
    ("scopes", "label"),
    [
        (None, "Full access"),
        (authz.SCOPE_PRESETS["publish"], "Publish only"),
        (["artifact:publish"], "Publish only"),
        (authz.SCOPE_PRESETS["agent"], "AI agent"),
        (["workspace:read", "vex_submission:create", "vex_submission:read"], "AI agent"),
        (
            ["workspace:read", "vex_submission:create", "vex_submission:read", "advisory:read", "advisory:manage"],
            "AI agent",
        ),
        (authz.SCOPE_PRESETS["read_only"], "Read-only"),
        (["sbom:read"], "Read-only"),
        (["component:read_internal", "component:access"], "Read-only"),
        (["workspace:read", "component:create"], "Custom"),
        ([], "Custom"),
    ],
)
def test_scope_label_names_the_preset_a_token_was_made_with(scopes, label):
    assert authz.scope_label(scopes) == label


@pytest.mark.django_db
class TestPersonCan:
    """A review decision needs the role and a person behind it, never an AI agent token.

    An agent token belongs to a person whose role passes, so the role check
    alone would let the agent approve its own work.
    """

    def _request(self, user, scopes=None, *, token: bool = True) -> HttpRequest:
        from sbomify.apps.access_tokens.models import AccessToken
        from sbomify.apps.access_tokens.utils import create_personal_access_token

        req = HttpRequest()
        req.user = user
        req.session = {}
        if token:
            req.access_token_record = AccessToken.objects.create(
                user=user, encoded_token=create_personal_access_token(user), description="t", scopes=scopes
            )
        return req

    def test_a_session_whose_role_passes_may_decide(self, workspace):
        team, _ = workspace
        owner = _user("person-can-session")
        _member(team, owner, "owner")
        assert authz.person_can(self._request(owner, token=False), "advisory:manage", team) is True

    def test_an_agent_token_may_not_decide_even_where_its_scope_and_role_pass(self, workspace):
        team, _ = workspace
        owner = _user("person-can-agent")
        _member(team, owner, "owner")
        req = self._request(owner, authz.SCOPE_PRESETS["agent"])
        assert can(req, "advisory:manage", team).allowed is True
        assert authz.person_can(req, "advisory:manage", team) is False

    def test_a_full_token_whose_role_passes_may_decide(self, workspace):
        team, _ = workspace
        owner = _user("person-can-full")
        _member(team, owner, "owner")
        assert authz.person_can(self._request(owner, None), "advisory:manage", team) is True

    def test_a_role_that_fails_may_not_decide(self, workspace):
        team, _ = workspace
        operator = _user("person-can-operator")
        _member(team, operator, "operator")
        assert authz.person_can(self._request(operator, token=False), "advisory:publish", team) is False


class TestSecurityReportAward:
    """A bounty is approved by a person in the app, never through a token of any kind."""

    def _request(self, user, scopes=None, *, token: bool = True) -> HttpRequest:
        return TestPersonCan()._request(user, scopes, token=token)

    @pytest.mark.django_db
    def test_no_token_may_award_even_once_the_permission_is_switched_on(self, workspace, monkeypatch):
        team, _ = workspace
        owner = _user("award-owner")
        _member(team, owner, "owner")
        monkeypatch.setitem(authz._ROLE_ACTIONS, "security_report:award", authz.OWNER_ONLY)

        assert can(self._request(owner, token=False), "security_report:award", team).allowed is True
        assert can(self._request(owner, None), "security_report:award", team).allowed is False
        assert can(self._request(owner, ["*"]), "security_report:award", team).allowed is False
        assert can(self._request(owner, ["security_report:*"]), "security_report:award", team).allowed is False

    def test_no_preset_carries_a_people_only_decision(self):
        for scopes in authz.SCOPE_PRESETS.values():
            assert "security_report:award" not in (scopes or [])
            assert "security_report:decide" not in (scopes or [])


def test_the_agent_preset_triages_reports_without_deciding_them():
    agent = set(authz.SCOPE_PRESETS["agent"] or [])
    assert {
        "security_report:read",
        "security_report:triage",
        "security_report:note",
        "security_report:reply",
    } <= agent
