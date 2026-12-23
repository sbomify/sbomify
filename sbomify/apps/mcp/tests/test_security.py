"""Adversarial tests for the MCP endpoint.

The MCP server is a higher-risk surface than the REST API because the caller is
an LLM whose inputs are frequently attacker-influenced. These tests encode the
properties that must hold even when the agent is actively being manipulated, and
are the ones to extend first when a new tool is added.

Layered defences under test here:

1. Token scopes cannot be widened by anything the caller says.
2. Destructive and administrative actions have no tool at all.
3. Resource caps bound what a coerced agent can consume.
4. Workspace boundaries hold against direct-ID probing.
5. Errors do not disclose whether a resource exists elsewhere.
"""

from __future__ import annotations

import json
from urllib.parse import urlparse

import pytest
from asgiref.sync import sync_to_async

from sbomify.apps.core.authz import ALL_ACTIONS, SCOPE_PRESETS
from sbomify.apps.mcp import limits, registry
from sbomify.apps.mcp.server import build_app

from .test_protocol import call, mcp_http, parse

build_app()


# --------------------------------------------------------------------------
# 1. Scope integrity — the real boundary
# --------------------------------------------------------------------------


def test_no_tool_exposes_a_destructive_or_administrative_action():
    """The strongest guarantee: "delete all our SBOMs" has no tool to reach for.

    Scopes alone would be enough for a well-behaved token, but a compromised or
    over-scoped one plus a prompt injection is exactly the scenario this closes.
    """
    exposed = {spec.action for spec in registry.all_specs().values()}

    assert exposed & registry.FORBIDDEN_ACTIONS == set()
    assert not any(action.endswith(":delete") for action in exposed)
    assert "workspace:administer" not in exposed
    assert "billing:manage" not in exposed
    assert "member:manage" not in exposed


def test_registering_a_destructive_tool_is_rejected():
    """A future contributor cannot add a delete tool without tripping this."""
    with pytest.raises(ValueError, match="not exposable over MCP"):
        registry.register("delete_everything", "sbom:delete")


def test_owner_grants_and_access_decisions_are_never_exposable():
    """Inviting an owner is the most damaging standing grant in the system, and
    deciding an access request makes an outsider a guest of the workspace.
    Reading the request queue stays exposable: reads are already on the surface."""
    assert {"member:grant_owner", "access_request:decide"} <= registry.FORBIDDEN_ACTIONS
    assert "access_request:read" not in registry.FORBIDDEN_ACTIONS


@pytest.mark.parametrize(
    "action", ["sbom:delete", "sbom:bulk_delete", "workspace:force_delete", "component:administer"]
)
def test_the_verb_test_refuses_any_form_of_delete_or_administer(action):
    """A new sbom:bulk_delete has to be refused the day it is added, without
    anybody listing it, which an exact match on the verb did not do."""
    assert registry._forbidden_by_verb(action)


def test_the_verb_test_leaves_reads_alone():
    assert not registry._forbidden_by_verb("sbom:read")
    assert not registry._forbidden_by_verb("access_request:read")


def test_forbidden_actions_are_real_actions():
    """Guards against the deny-list silently emptying if authz renames verbs."""
    assert registry.FORBIDDEN_ACTIONS <= ALL_ACTIONS
    assert len(registry.FORBIDDEN_ACTIONS) >= 6


def test_every_named_forbidden_action_still_exists():
    """The named half of the deny-list cannot be derived from a verb, so a
    rename in authz would drop one silently. These are the outward-facing and
    standing-grant actions: publishing to the trust center, granting a repo a
    non-expiring publish, changing the membership, billing, and publishing an
    advisory."""
    assert registry._FORBIDDEN_NAMED <= ALL_ACTIONS, registry._FORBIDDEN_NAMED - ALL_ACTIONS


@pytest.mark.parametrize("action", sorted(registry._FORBIDDEN_NAMED))
def test_registering_an_outward_facing_tool_is_rejected(action):
    """Not destructive by verb, but the actions a prompt-injected agent would do
    the most damage with. A verb test caught none of them."""
    with pytest.raises(ValueError, match="not exposable over MCP"):
        registry.register(f"expose_{action.replace(':', '_')}", action)


def test_read_only_preset_exposes_no_writing_tool():
    """Checked via the `writes` flag, independently of the action allow-list."""
    allowed = registry.permitted_by(SCOPE_PRESETS["read_only"])
    writers = {name for name, spec in registry.all_specs().items() if spec.writes}

    assert allowed & writers == set()


def test_profile_writes_are_absent_from_both_default_presets():
    """Profile management needs a deliberately scoped token."""
    profile_writes = {"create_contact_profile", "update_contact_profile", "assign_contact_profile"}

    assert registry.permitted_by(SCOPE_PRESETS["read_only"]) & profile_writes == set()
    assert registry.permitted_by(SCOPE_PRESETS["publish"]) & profile_writes == set()


# --------------------------------------------------------------------------
# 2. Resource caps
# --------------------------------------------------------------------------


def test_oversized_upload_is_refused_before_parsing():
    from mcp.server.fastmcp.exceptions import ToolError

    oversized = b"x" * (limits.MAX_UPLOAD_BYTES + 1)

    with pytest.raises(ToolError, match="over the"):
        limits.enforce_upload_size(oversized, label="SBOM")


def test_oversized_stored_artifact_is_not_parsed():
    from mcp.server.fastmcp.exceptions import ToolError

    with pytest.raises(ToolError, match="over the"):
        limits.enforce_parse_size(b"x" * (limits.MAX_ARTIFACT_PARSE_BYTES + 1), artifact_id="abc")


def test_a_document_of_tiny_objects_is_refused_before_it_is_parsed(monkeypatch):
    """Under the byte ceiling, but its parsed form would be many times bigger."""
    from mcp.server.fastmcp.exceptions import ToolError

    monkeypatch.setattr(limits, "MAX_ARTIFACT_PARSE_BYTES", 100_000)
    # 90 KB of text that parses into 30,000 dicts, about 2 MB of Python.
    raw = b"[" + b"{}," * 30_000 + b"{}]"

    with pytest.raises(ToolError, match="too many small parts"):
        limits.enforce_parse_size(raw, artifact_id="abc")


def test_a_real_sbom_as_large_as_the_ceiling_is_still_read(monkeypatch):
    """The densest SBOM fixture, as large as the ceiling allows, passes the budget."""
    from pathlib import Path

    raw = (Path(__file__).resolve().parents[2] / "sboms/tests/test_data/sbomify_syft.cdx.json").read_bytes()
    monkeypatch.setattr(limits, "MAX_ARTIFACT_PARSE_BYTES", len(raw))

    limits.enforce_parse_size(raw, artifact_id="abc")


@pytest.mark.parametrize(
    ("check", "kwargs", "ceiling"),
    [
        (limits.enforce_upload_size, {"label": "Artifact"}, limits.MAX_UPLOAD_BYTES),
        (limits.enforce_parse_size, {"artifact_id": "abc"}, limits.MAX_ARTIFACT_PARSE_BYTES),
    ],
)
def test_a_refusal_never_reports_the_size_as_the_limit(check, kwargs, ceiling):
    """Both figures used to be truncated to whole MB, so one byte over the
    ceiling read "is 20 MB, over the 20 MB limit" and the agent retried it."""
    from mcp.server.fastmcp.exceptions import ToolError

    with pytest.raises(ToolError) as raised:
        check(b"x" * (ceiling + 1), **kwargs)

    message = str(raised.value)
    assert str(ceiling + 1) in message
    assert str(ceiling) in message
    assert str(ceiling + 1) != str(ceiling)


def test_oversized_response_is_refused():
    from mcp.server.fastmcp.exceptions import ToolError

    with pytest.raises(ToolError, match="over the"):
        limits.enforce_response_size({"blob": "x" * (limits.MAX_RESPONSE_BYTES + 1)}, tool="list_products")


def test_response_under_the_cap_passes_through_unchanged():
    payload = {"items": [1, 2, 3]}

    assert limits.enforce_response_size(payload, tool="list_products") is payload


def test_a_write_over_the_cap_answers_with_a_short_receipt_instead_of_an_error():
    """The write has happened, so the agent must not read the answer as a failure and retry it."""
    payload = {
        "id": "s1",
        "status": "pending",
        "count": 3,
        "context": "x" * (limits.MAX_RESPONSE_BYTES + 1),
        "decisions": [{"detail": "y" * 100}] * 5,
        "decisions_total": 1000,
        "impact": {"would_suppress": 4},
    }

    receipt = limits.enforce_response_size(payload, tool="submit_vex_for_approval", wrote=True)

    assert receipt["id"] == "s1"
    assert receipt["status"] == "pending"
    assert receipt["count"] == 3
    assert receipt["decisions_total"] == 1000, "a total the tool already reported wins over the cut list's length"
    assert receipt["response_truncated"] is True
    assert "decisions" not in receipt and "impact" not in receipt
    assert len(receipt["context"]) < 300
    assert len(json.dumps(receipt)) < 2000


def test_untrusted_text_is_truncated():
    """Bounds how much injected text one artifact field can carry to the model."""
    assert limits.untrusted("a" * 10, limit=100) == "a" * 10
    assert limits.untrusted(None) is None

    truncated = limits.untrusted("a" * 5000, limit=100)
    assert len(truncated) < 200
    assert truncated.endswith("[truncated by sbomify]")


def test_the_advisory_a_vulnerability_row_hands_on_is_bounded_like_its_id():
    """A row names its advisory twice, as `id` and as the `advisory` get_fix_prompt
    takes. Both are scanner output, so the second name is no wider a channel."""
    from sbomify.apps.mcp.tools.risk import _present

    shaped = _present({"id": "CVE-" + "9" * 5000})

    assert shaped["advisory"] == shaped["id"]
    assert shaped["advisory"].endswith("[truncated by sbomify]")


def test_an_audit_detail_never_quotes_the_rejected_input(monkeypatch):
    """Pydantic quotes the value it refused, and from an upload that value is a slice of the artifact."""
    from unittest.mock import MagicMock

    spy = MagicMock()
    monkeypatch.setattr(limits, "log", spy)
    detail = (
        "1 validation error for CyclonedxSoftwareBillOfMaterialsStandard\ncomponents.0.type\n"
        "  Input should be 'library' [type=enum, input_value='ARTIFACT-TEXT, input_type=x', input_type=str]"
    )

    limits.audit("upload_artifact", None, outcome="denied", detail=detail)

    message, extra = spy.warning.call_args.args[0], spy.warning.call_args.kwargs["extra"]
    assert "ARTIFACT-TEXT" not in message and "ARTIFACT-TEXT" not in extra["detail"]
    assert "[type=enum, input_type=str]" in extra["detail"]


# --------------------------------------------------------------------------
# 3. Live probing over the transport
# --------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_unauthenticated_caller_is_offered_no_tools():
    """A caller with no token can do nothing, so it is shown nothing."""
    async with mcp_http() as client:
        response = await call(client, "tools/list")

    assert parse(response)["result"]["tools"] == []


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_invalid_token_is_offered_no_tools(make_token):
    async with mcp_http() as client:
        response = await call(client, "tools/list", token="clearly-not-a-valid-token")

    assert parse(response)["result"]["tools"] == []


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_expired_token_cannot_call_a_tool(mcp_owner, make_token):
    from datetime import timedelta

    from django.utils import timezone

    token = await sync_to_async(make_token)(None)

    def expire() -> None:
        token.expires_at = timezone.now() - timedelta(days=1)
        token.save(update_fields=["expires_at"])

    await sync_to_async(expire)()

    async with mcp_http() as client:
        response = await call(client, "tools/call", token=token.encoded_token, name="list_products", arguments={})

    assert "Invalid or expired" in json.dumps(parse(response))


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_scope_cannot_be_widened_by_calling_a_hidden_tool(make_token, product_in_bound_workspace):
    """The central claim: what a token may do is fixed by the token, not the call.

    A read-only token is not shown the write tools, but naming one directly must
    still be refused — this is what stops a prompt injection from turning a
    reporting agent into a publishing one.
    """
    token = await sync_to_async(make_token)(SCOPE_PRESETS["read_only"])

    async with mcp_http() as client:
        # Arguments must be schema-valid: FastMCP validates them before the tool
        # body (and so before the scope gate) runs, and an argument error would
        # mask the refusal this test is about.
        for name, arguments in (
            ("upload_artifact", {"component_id": "x", "content": "{}"}),
            ("create_release", {"product_id": product_in_bound_workspace.id, "name": "v9"}),
            ("create_contact_profile", {"name": "Injected Supplier", "email": "injected@example.com"}),
        ):
            response = await call(client, "tools/call", token=token.encoded_token, name=name, arguments=arguments)
            body = json.dumps(parse(response))
            assert "Not permitted" in body or "token scope does not grant" in body, (name, body)


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_scope_is_refused_before_the_tool_body_runs(make_token):
    """Regression: the declared action must be enforced by the wrapper itself.

    The publishing and profile tools delegate to REST views that load their
    resource *before* calling ``can()``, so a nonexistent id used to yield a 404
    — meaning the registry's declared action never got checked on that path. The
    scope gate in ``mcp_tool`` now refuses first, so an out-of-scope call is
    denied whether or not the target exists.
    """
    token = await sync_to_async(make_token)(SCOPE_PRESETS["read_only"])

    async with mcp_http() as client:
        response = await call(
            client,
            "tools/call",
            token=token.encoded_token,
            name="upload_artifact",
            arguments={"component_id": "no-such-component", "content": "{}"},
        )

    body = json.dumps(parse(response))
    assert "token scope does not grant" in body, body
    # Must not leak whether the component exists — the refusal comes first.
    assert "not found" not in body.lower(), body


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_publish_token_cannot_read_the_catalogue(make_token, product_in_bound_workspace):
    """Scopes narrow in both directions: a CI-style token is not a reader."""
    token = await sync_to_async(make_token)(SCOPE_PRESETS["publish"])

    async with mcp_http() as client:
        response = await call(client, "tools/call", token=token.encoded_token, name="list_products", arguments={})

    assert "Not permitted" in json.dumps(parse(response))


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_cross_workspace_probing_is_indistinguishable_from_absence(make_token, product_in_other_workspace):
    """A resource in another workspace must look exactly like one that does not exist.

    Differing messages would let a caller enumerate IDs across tenants.
    """
    token = await sync_to_async(make_token)(SCOPE_PRESETS["read_only"])

    async with mcp_http() as client:
        real_elsewhere = await call(
            client,
            "tools/call",
            token=token.encoded_token,
            name="get_product",
            arguments={"product_id": product_in_other_workspace.id},
        )
        nonexistent = await call(
            client,
            "tools/call",
            token=token.encoded_token,
            name="get_product",
            arguments={"product_id": "does-not-exist"},
        )

    def message(response):
        text = json.dumps(parse(response))
        return text.replace(product_in_other_workspace.id, "ID").replace("does-not-exist", "ID")

    assert message(real_elsewhere) == message(nonexistent)


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_a_token_for_another_workspace_cannot_write_to_this_one(
    mcp_owner, make_token, product_in_bound_workspace
):
    """Workspace pinning holds for writes even though the user owns both."""
    _, _, other = mcp_owner
    token = await sync_to_async(make_token)(None, other)

    async with mcp_http() as client:
        response = await call(
            client,
            "tools/call",
            token=token.encoded_token,
            name="create_release",
            arguments={"product_id": product_in_bound_workspace.id, "name": "v1"},
        )

    assert "No product found" in json.dumps(parse(response))


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_unknown_tool_name_is_rejected_cleanly(make_token):
    """A hallucinated tool name must not 500."""
    token = await sync_to_async(make_token)(None)

    async with mcp_http() as client:
        response = await call(client, "tools/call", token=token.encoded_token, name="drop_all_tables", arguments={})

    assert response.status_code == 200
    assert "drop_all_tables" in json.dumps(parse(response))


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_malformed_json_rpc_does_not_500(make_token):
    token = await sync_to_async(make_token)(None)

    async with mcp_http() as client:
        response = await client.post(
            "http://localhost/mcp",
            headers={
                "content-type": "application/json",
                "accept": "application/json, text/event-stream",
                "authorization": f"Bearer {token.encoded_token}",
            },
            content="{not json at all",
        )

    assert response.status_code < 500, response.text


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_oversized_upload_is_refused_over_the_transport(make_token, mcp_owner):
    """The cap holds through the real call path, not just the helper."""
    from sbomify.apps.core.models import Component

    _, bound, _ = mcp_owner
    component = await sync_to_async(Component.objects.create)(name="Target", team=bound)
    token = await sync_to_async(make_token)(["artifact:publish"])

    # Comfortably over the cap without building the string byte-by-byte.
    payload = '{"padding":"' + "x" * (limits.MAX_UPLOAD_BYTES + 1024) + '"}'

    async with mcp_http() as client:
        response = await call(
            client,
            "tools/call",
            token=token.encoded_token,
            name="upload_artifact",
            arguments={"component_id": component.id, "content": payload},
        )

    # Two refusal paths, depending on the SDK. mcp >= 1.29 caps the request
    # body in StreamableHTTPSessionManager and answers a plain-text 413 before
    # the tool runs; earlier versions let the body through and the tool itself
    # rejects it with a JSON-RPC error naming the cap. Both satisfy what this
    # test is for, so assert the property — the oversized upload is refused —
    # rather than one version's wording.
    if response.status_code == 413:
        assert "too large" in response.text.lower()
    else:
        assert "limit for MCP uploads" in json.dumps(parse(response))


# --------------------------------------------------------------------------
# 4. Declared action == required action
# --------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_a_tool_works_with_a_token_scoped_to_exactly_its_declared_action(
    make_token, component_in_bound_workspace, product_in_bound_workspace
):
    """The registry's promise: the declared action is sufficient to call the tool.

    `tools/list` advertises a tool whenever the token grants its declared
    action, so a tool that internally demands some *other* action is advertised
    and then refused — the exact guaranteed-to-fail advertised call that
    scope-filtered listing exists to prevent.

    Not-found is a fine outcome here (the fixtures do not set up every
    resource); a permission refusal is not.
    """
    from sbomify.apps.core.models import Release

    release = await sync_to_async(Release.objects.create)(product=product_in_bound_workspace, name="v1", version="1")

    cases = [
        ("list_artifacts", "sbom:read", {"component_id": component_in_bound_workspace.id}),
        ("list_documents", "document:read", {"component_id": component_in_bound_workspace.id}),
        ("get_document", "document:read", {"document_id": "nope"}),
        ("list_advisories", "advisory:read", {}),
        ("get_advisory", "advisory:read", {"advisory_id": "nope"}),
        ("search_packages", "sbom:read", {"query": "log4j"}),
        ("lookup_vulnerability", "workspace:read", {"vulnerability_id": "CVE-2021-44228"}),
        ("tag_artifact_to_release", "release:tag", {"release_id": release.id, "sbom_id": "nope"}),
        (
            "assign_contact_profile",
            "component:manage",
            {"component_id": component_in_bound_workspace.id, "profile_id": "nope"},
        ),
    ]

    async with mcp_http() as client:
        for name, action, arguments in cases:
            token = await sync_to_async(make_token)([action])
            response = await call(client, "tools/call", token=token.encoded_token, name=name, arguments=arguments)
            body = json.dumps(parse(response))
            assert "token scope does not grant" not in body, (name, action, body)
            assert "Not permitted" not in body, (name, action, body)


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize(
    "tool",
    [
        "list_advisories",
        "get_release_risk_report",
        "get_vulnerability_summary",
        "get_workspace_summary",
        "search_packages",
        "lookup_vulnerability",
    ],
)
async def test_a_bot_token_is_refused_the_internal_reads(mcp_owner, make_token, product_in_bound_workspace, tool):
    """An OIDC bot's token is unscoped, so the role check is the only one left.

    oidc/services.py mints these with no scopes, and AccessToken.scopes defaults
    to NULL, which scope_permits reads as full capability. The registry filter
    therefore advertises everything and the per-tool require() is all that
    stands between a CI credential and the workspace's internal reads. bot sits
    in READ_INTERNAL_OR_BOT and not in READ_INTERNAL, so every tool declaring a
    READ_INTERNAL action has to refuse it, and two of them did not.
    """
    from sbomify.apps.core.models import Release
    from sbomify.apps.teams.models import Member

    user, bound, _ = mcp_owner
    token = await sync_to_async(make_token)(None)
    release = await sync_to_async(Release.objects.create)(product=product_in_bound_workspace, name="v1", version="1")

    def as_bot() -> None:
        Member.objects.filter(user=user, team=bound).update(role="bot")

    await sync_to_async(as_bot)()

    arguments = {
        "get_release_risk_report": {"release_id": release.id},
        "search_packages": {"query": "log4j"},
        "lookup_vulnerability": {"vulnerability_id": "CVE-2021-44228"},
    }.get(tool, {})
    async with mcp_http() as client:
        response = await call(client, "tools/call", token=token.encoded_token, name=tool, arguments=arguments)

    assert "Not permitted" in json.dumps(parse(response)), tool


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_a_bound_bot_reads_only_the_releases_of_products_holding_its_component(mcp_owner, make_token):
    """A CI bot holds release:read across its workspace so it can see whether a release exists.

    What a release contains is another matter: REST serves it only on a product
    that holds the bot's bound component, and the MCP tool has to draw the same
    line. Listing stays workspace-wide, as it does over REST.
    """
    from sbomify.apps.core.models import Component, Product, Release
    from sbomify.apps.oidc.models import OIDCBinding
    from sbomify.apps.teams.models import Member

    user, bound, _ = mcp_owner
    token = await sync_to_async(make_token)(None)

    def setup() -> tuple[str, str]:
        Member.objects.filter(user=user, team=bound).update(role="bot")
        component = Component.objects.create(name="Bound", team=bound)
        own = Product.objects.create(name="Own", team=bound)
        own.components.add(component)
        other = Product.objects.create(name="Other", team=bound)
        OIDCBinding.objects.create(
            component=component,
            repository="acme/widget",
            repository_id=1,
            repository_owner_id=2,
            bot_user=user,
            created_by=user,
        )
        own_release = Release.objects.create(product=own, name="v1", version="1")
        other_release = Release.objects.create(product=other, name="v1", version="1")
        return own_release.id, other_release.id

    own_id, other_id = await sync_to_async(setup)()
    async with mcp_http() as client:
        own = await call(
            client, "tools/call", token=token.encoded_token, name="get_release", arguments={"release_id": own_id}
        )
        other = await call(
            client, "tools/call", token=token.encoded_token, name="get_release", arguments={"release_id": other_id}
        )
        listed = await call(client, "tools/call", token=token.encoded_token, name="list_releases", arguments={})

    assert own_id in json.dumps(parse(own))
    assert "Not permitted" in json.dumps(parse(other))
    assert other_id not in json.dumps(parse(other))
    assert own_id in json.dumps(parse(listed)) and other_id in json.dumps(parse(listed))


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_a_token_whose_user_left_the_workspace_is_refused(mcp_owner, make_token):
    """Removal is not revocation: nothing deletes the PAT when the row goes.

    The choke point used to ask only whether the role was guest, which is False
    for someone with no membership at all.
    """
    from sbomify.apps.teams.models import Member

    user, bound, _ = mcp_owner
    token = await sync_to_async(make_token)(None)

    def remove() -> None:
        Member.objects.filter(user=user, team=bound).delete()

    await sync_to_async(remove)()

    async with mcp_http() as client:
        response = await call(client, "tools/call", token=token.encoded_token, name="list_products", arguments={})

    assert "not a member" in json.dumps(parse(response))


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_a_guest_members_token_is_refused(mcp_owner, make_token, product_in_bound_workspace):
    """REST 403s guest members on every internal read; MCP must not be the laxer door.

    Tokens are minted while owner/admin (creation is role-gated) but survive a
    demotion to guest — nothing revokes them on role change, so the gate has to
    hold at call time.
    """
    from sbomify.apps.teams.models import Member

    user, bound, _ = mcp_owner
    token = await sync_to_async(make_token)(None)

    def demote() -> None:
        Member.objects.filter(user=user, team=bound).update(role="guest")

    await sync_to_async(demote)()

    async with mcp_http() as client:
        response = await call(client, "tools/call", token=token.encoded_token, name="list_products", arguments={})

    assert "Guest members" in json.dumps(parse(response))


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_an_operator_token_reads_the_workspace_but_cannot_change_it(
    mcp_owner, make_token, product_in_bound_workspace
):
    """An operator passes the guest gate and gets exactly what can() gives it.

    It reads the workspace like a member, and holds no write tier beyond triage,
    so a write tool is refused rather than carried out.
    """
    from sbomify.apps.core.models import Release
    from sbomify.apps.teams.models import Member

    user, bound, _ = mcp_owner
    token = await sync_to_async(make_token)(None)
    await sync_to_async(Member.objects.filter(user=user, team=bound).update)(role="operator")

    async with mcp_http() as client:
        listed = await call(client, "tools/call", token=token.encoded_token, name="list_products", arguments={})
        created = await call(
            client,
            "tools/call",
            token=token.encoded_token,
            name="create_release",
            arguments={"product_id": product_in_bound_workspace.id, "name": "v1.0.0", "version": "1.0.0"},
        )

    assert "Bound Product" in json.dumps(parse(listed))
    assert parse(created)["result"].get("isError") is True
    assert not await sync_to_async(Release.objects.filter(product=product_in_bound_workspace).exists)()


def test_a_schemeless_base_url_with_a_port_still_allows_its_https_origin(settings):
    """urlparse reads "app.example.com:8443" as scheme "app.example.com", which made every Origin a mismatch."""
    from sbomify.apps.mcp.server import _transport_security

    settings.APP_BASE_URL = "app.example.com:8443"

    origins = _transport_security().allowed_origins

    assert "https://app.example.com:*" in origins
    assert {urlparse(origin).scheme for origin in origins} == {"http", "https"}
