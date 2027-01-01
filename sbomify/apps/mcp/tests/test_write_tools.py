"""Happy-path tests for the tools that mutate state.

These exist because their absence let a completely broken tool ship: the first
version of ``assign_contact_profile`` raised ``AttributeError`` on *every* call
(it handed a stub ``HttpRequest`` with no body to a view that logs
``request.body`` in an eagerly-evaluated f-string), and the suite was green
because every test that named the tool only asserted registry and scope facts
about it. Nothing actually invoked it.

So: every write tool is called here for real, against real rows, and its effect
is checked in the database. Scope and workspace *refusals* are covered in
``test_security``; this file is about the calls that are supposed to work.
"""

from __future__ import annotations

import json

import pytest
from asgiref.sync import sync_to_async

from sbomify.apps.core.authz import SCOPE_PRESETS

from .test_protocol import call, mcp_http, parse, structured

MINIMAL_CYCLONEDX = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "version": 1,
    "metadata": {"component": {"type": "application", "name": "widget", "version": "1.2.3"}},
    "components": [],
}


async def call_tool(client, token, tool_name, arguments):
    """Invoke one tool.

    ``arguments`` is passed as a dict rather than ``**kwargs`` because several
    tools take an argument literally called ``name``, which would collide with
    the JSON-RPC ``name`` field.
    """
    return await call(client, "tools/call", token=token.encoded_token, name=tool_name, arguments=arguments)


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_assign_contact_profile_actually_assigns(
    make_token, component_in_bound_workspace, contact_profile_in_bound_workspace
):
    """Regression: this tool raised AttributeError on every call.

    ``patch_component_metadata`` logs ``request.body`` in an f-string that is
    evaluated regardless of log level, and a bare ``HttpRequest()`` has no
    ``_body``/``_read_started``. ``auth._stub_request`` now seeds an empty body.
    """
    from sbomify.apps.core.models import Component

    token = await sync_to_async(make_token)(["component:manage", "component:read_internal", "workspace:read"])

    async with mcp_http() as client:
        response = await call_tool(
            client,
            token,
            "assign_contact_profile",
            {
                "component_id": component_in_bound_workspace.id,
                "profile_id": contact_profile_in_bound_workspace.id,
            },
        )

    result = structured(response)
    assert result["assigned"] is True

    refreshed = await sync_to_async(Component.objects.get)(pk=component_in_bound_workspace.id)
    assert refreshed.contact_profile_id == contact_profile_in_bound_workspace.id


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_create_and_list_contact_profile(make_token):
    token = await sync_to_async(make_token)(["workspace:manage", "workspace:read"])

    async with mcp_http() as client:
        created = await call_tool(
            client,
            token,
            "create_contact_profile",
            {
                "name": "ACME Corp",
                "email": "security@acme.example",
                "website_url": "https://acme.example",
            },
        )
        listed = await call_tool(client, token, "list_contact_profiles", {})

    profile = structured(created)
    assert profile["name"] == "ACME Corp"

    names = [p["name"] for p in structured(listed)["items"]]
    assert "ACME Corp" in names


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_update_contact_profile_renames(make_token, contact_profile_in_bound_workspace):
    from sbomify.apps.teams.models import ContactProfile

    token = await sync_to_async(make_token)(["workspace:manage", "workspace:read"])

    async with mcp_http() as client:
        response = await call_tool(
            client,
            token,
            "update_contact_profile",
            {
                "profile_id": contact_profile_in_bound_workspace.id,
                "name": "Renamed Supplier",
            },
        )

    assert structured(response)["name"] == "Renamed Supplier"

    refreshed = await sync_to_async(ContactProfile.objects.get)(pk=contact_profile_in_bound_workspace.id)
    assert refreshed.name == "Renamed Supplier"


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_publish_preset_can_create_a_release(make_token, product_in_bound_workspace):
    """Regression: create_release required product:read, which `publish` lacks.

    The preset exists for exactly this workflow, so a publish-scoped token being
    shown the tool and then refused was the guaranteed-to-fail advertised call
    that scope-filtered listing is supposed to eliminate.
    """
    from sbomify.apps.core.models import Release

    token = await sync_to_async(make_token)(SCOPE_PRESETS["publish"])

    async with mcp_http() as client:
        response = await call_tool(
            client,
            token,
            "create_release",
            {
                "product_id": product_in_bound_workspace.id,
                "name": "v1.0.0",
                "version": "1.0.0",
            },
        )

    result = structured(response)
    assert result.get("name") == "v1.0.0"

    exists = await sync_to_async(Release.objects.filter(product=product_in_bound_workspace, name="v1.0.0").exists)()
    assert exists


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_upload_artifact_stores_the_artifact(make_token, component_in_bound_workspace, monkeypatch):
    """Uploads reach the real REST view; S3 is stubbed so no bucket is needed."""
    from sbomify.apps.core import object_store
    from sbomify.apps.sboms.models import SBOM

    monkeypatch.setattr(object_store.StorageClient, "upload_sbom", lambda self, data: "stub-key.json")

    token = await sync_to_async(make_token)(["artifact:publish"])

    async with mcp_http() as client:
        response = await call_tool(
            client,
            token,
            "upload_artifact",
            {
                "component_id": component_in_bound_workspace.id,
                "content": json.dumps(MINIMAL_CYCLONEDX),
            },
        )

    assert "id" in structured(response)

    stored = await sync_to_async(list)(SBOM.objects.filter(component=component_in_bound_workspace))
    assert len(stored) == 1
    assert stored[0].format == "cyclonedx"


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_an_upload_that_storage_fails_is_told_so_without_the_address(
    make_token, component_in_bound_workspace, monkeypatch
):
    from botocore.exceptions import EndpointConnectionError

    from sbomify.apps.core import object_store

    def unreachable(self, data):
        raise EndpointConnectionError(endpoint_url="http://storage.internal")

    monkeypatch.setattr(object_store.StorageClient, "upload_sbom", unreachable)
    token = await sync_to_async(make_token)(["artifact:publish"])
    arguments = {"component_id": component_in_bound_workspace.id, "content": json.dumps(MINIMAL_CYCLONEDX)}

    async with mcp_http() as client:
        refused = parse(await call_tool(client, token, "upload_artifact", arguments))["result"]

    assert refused["isError"] is True
    assert "could not reach its storage" in refused["content"][0]["text"]
    assert "storage.internal" not in refused["content"][0]["text"]


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
@pytest.mark.parametrize("tool", ["upload_artifact", "upload_vex"])
async def test_a_large_upload_takes_its_turn_with_those_over_rest(
    make_token, component_in_bound_workspace, monkeypatch, settings, tool
):
    from sbomify.apps.core.parse_budget import WorkingMemory
    from sbomify.apps.core.upload_work import BUSY, UploadWork
    from sbomify.apps.sboms.models import SBOM

    work = UploadWork(100_000)
    turn, asked = work.turn, []
    monkeypatch.setattr(work, "turn", lambda caller, size, wait=0.0: asked.append((caller, size)) or turn(caller, size, 0))
    monkeypatch.setattr("sbomify.apps.mcp.tools.publish.upload_work", work)
    settings.FILE_UPLOAD_MAX_MEMORY_SIZE = 10
    token = await sync_to_async(make_token)(["artifact:publish", "artifact:publish_vex"])
    content = json.dumps(MINIMAL_CYCLONEDX)
    arguments = {"component_id": component_in_bound_workspace.id, "content": content}

    with work.turn("someone", 100_000):
        async with mcp_http() as client:
            refused = parse(await call_tool(client, token, tool, arguments))["result"]

    assert refused["isError"] is True
    assert BUSY in refused["content"][0]["text"]
    assert asked == [("someone", 100_000), (str(token.user_id), WorkingMemory(content.encode()).total)]
    assert not await SBOM.objects.filter(component=component_in_bound_workspace).aexists()


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_upload_artifact_rejects_a_component_in_another_workspace(
    make_token, component_in_other_workspace, monkeypatch
):
    """Writes must be confined to the token's workspace, as reads already are."""
    from sbomify.apps.core import object_store
    from sbomify.apps.sboms.models import SBOM

    monkeypatch.setattr(object_store.StorageClient, "upload_sbom", lambda self, data: "stub-key.json")

    token = await sync_to_async(make_token)(["artifact:publish"])

    async with mcp_http() as client:
        response = await call_tool(
            client,
            token,
            "upload_artifact",
            {
                "component_id": component_in_other_workspace.id,
                "content": json.dumps(MINIMAL_CYCLONEDX),
            },
        )

    assert "No component found" in json.dumps(parse(response))

    count = await sync_to_async(SBOM.objects.filter(component=component_in_other_workspace).count)()
    assert count == 0


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_upload_artifact_rejects_malformed_json(make_token, component_in_bound_workspace):
    token = await sync_to_async(make_token)(["artifact:publish"])

    async with mcp_http() as client:
        response = await call_tool(
            client,
            token,
            "upload_artifact",
            {
                "component_id": component_in_bound_workspace.id,
                "content": "{definitely not json",
            },
        )

    # The upload view parses the body and answers it; the tool no longer parses a second copy.
    assert "Artifact upload failed (400): Invalid JSON" in json.dumps(parse(response))


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_upload_artifact_rejects_an_unknown_format(make_token, component_in_bound_workspace):
    token = await sync_to_async(make_token)(["artifact:publish"])

    async with mcp_http() as client:
        response = await call_tool(
            client,
            token,
            "upload_artifact",
            {
                "component_id": component_in_bound_workspace.id,
                "content": json.dumps(MINIMAL_CYCLONEDX),
                "artifact_format": "swid",
            },
        )

    assert "Unsupported artifact_format" in json.dumps(parse(response))


MINIMAL_SPDX = {
    "spdxVersion": "SPDX-2.3",
    "dataLicense": "CC0-1.0",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": "widget",
    "documentNamespace": "https://example.com/widget-1.2.3",
    "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: test"]},
    "packages": [
        {
            "name": "widget",
            "SPDXID": "SPDXRef-Package-widget",
            "versionInfo": "1.2.3",
            "downloadLocation": "NOASSERTION",
        }
    ],
}

MINIMAL_VEX = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "version": 1,
    "vulnerabilities": [
        {
            "id": "CVE-2025-0001",
            "analysis": {"state": "not_affected", "justification": "code_not_reachable"},
            "affects": [{"ref": "pkg:pypi/widget@1.2.3"}],
        }
    ],
}


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_upload_artifact_spdx_goes_through_the_real_view(make_token, component_in_bound_workspace, monkeypatch):
    """The SPDX branch delegates to a different view than CycloneDX; call it."""
    from sbomify.apps.core import object_store
    from sbomify.apps.sboms.models import SBOM

    monkeypatch.setattr(object_store.StorageClient, "upload_sbom", lambda self, data: "stub-key.json")

    token = await sync_to_async(make_token)(["artifact:publish"])

    async with mcp_http() as client:
        response = await call_tool(
            client,
            token,
            "upload_artifact",
            {
                "component_id": component_in_bound_workspace.id,
                "content": json.dumps(MINIMAL_SPDX),
                "artifact_format": "spdx",
            },
        )

    assert "id" in structured(response)
    stored = await sync_to_async(list)(SBOM.objects.filter(component=component_in_bound_workspace))
    assert len(stored) == 1
    assert stored[0].format == "spdx"


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_upload_vex_stores_a_vex_artifact(make_token, component_in_bound_workspace, monkeypatch):
    from sbomify.apps.core import object_store
    from sbomify.apps.sboms.models import SBOM

    monkeypatch.setattr(object_store.StorageClient, "upload_sbom", lambda self, data: "stub-key.json")

    token = await sync_to_async(make_token)(["artifact:publish", "artifact:publish_vex"])

    async with mcp_http() as client:
        response = await call_tool(
            client,
            token,
            "upload_vex",
            {
                "component_id": component_in_bound_workspace.id,
                "content": json.dumps(MINIMAL_VEX),
            },
        )

    assert "id" in structured(response)
    stored = await sync_to_async(list)(SBOM.objects.filter(component=component_in_bound_workspace))
    assert len(stored) == 1
    assert stored[0].bom_type == SBOM.BomType.VEX.value


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_upload_vex_is_refused_before_the_view_for_a_publish_vex_only_token(
    make_token, component_in_bound_workspace
):
    """Regression: the tool was advertised on publish_vex alone, but the view
    checks artifact:publish first — the call was certain to 403."""
    token = await sync_to_async(make_token)(["artifact:publish_vex"])

    async with mcp_http() as client:
        response = await call_tool(
            client,
            token,
            "upload_vex",
            {
                "component_id": component_in_bound_workspace.id,
                "content": json.dumps(MINIMAL_VEX),
            },
        )

    assert "token scope does not grant" in json.dumps(parse(response))


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_tag_artifact_attaches_an_sbom_to_a_release(make_token, product_in_bound_workspace):
    from sbomify.apps.core.models import Component, Release, ReleaseArtifact
    from sbomify.apps.sboms.models import SBOM

    def build_rows():
        component = Component.objects.create(name="tag-target", team=product_in_bound_workspace.team)
        component.products.add(product_in_bound_workspace)
        sbom = SBOM.objects.create(
            name="tag-target",
            version="1.0.0",
            format="cyclonedx",
            format_version="1.6",
            sbom_filename="tag-target.json",
            component=component,
        )
        release = Release.objects.create(product=product_in_bound_workspace, name="v9")
        return sbom, release

    sbom, release = await sync_to_async(build_rows)()
    token = await sync_to_async(make_token)(["release:tag"])

    async with mcp_http() as client:
        response = await call_tool(
            client,
            token,
            "tag_artifact_to_release",
            {"release_id": release.id, "sbom_id": sbom.id},
        )

    structured(response)
    exists = await sync_to_async(ReleaseArtifact.objects.filter(release=release, sbom=sbom).exists)()
    assert exists


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_tag_artifact_names_an_unknown_sbom_id(make_token, product_in_bound_workspace):
    """Regression: the view answers an unknown id with a generic 400 that reads
    like a server fault; the tool must give the uniform not-found instead."""
    from sbomify.apps.core.models import Release

    release = await sync_to_async(Release.objects.create)(product=product_in_bound_workspace, name="v10")
    token = await sync_to_async(make_token)(["release:tag"])

    async with mcp_http() as client:
        response = await call_tool(
            client,
            token,
            "tag_artifact_to_release",
            {"release_id": release.id, "sbom_id": "doesnotexist"},
        )

    assert "No SBOM found" in json.dumps(parse(response))


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_component_private_profiles_are_hidden_and_unassignable(
    make_token, component_in_bound_workspace, mcp_owner
):
    """A private profile is per-component bookkeeping the assignment view
    refuses; listing it would advertise a guaranteed 404."""
    from sbomify.apps.teams.models import ContactProfile

    _, bound, _ = mcp_owner
    private = await sync_to_async(ContactProfile.objects.create)(
        name="[Private] tag-target", team=bound, is_component_private=True
    )
    token = await sync_to_async(make_token)(
        ["workspace:read", "workspace:manage", "component:manage", "component:read_internal"]
    )

    async with mcp_http() as client:
        listed = await call_tool(client, token, "list_contact_profiles", {})
        assigned = await call_tool(
            client,
            token,
            "assign_contact_profile",
            {"component_id": component_in_bound_workspace.id, "profile_id": private.id},
        )

    names = [p["name"] for p in structured(listed).get("items", [])]
    assert "[Private] tag-target" not in names
    assert "No contact profile found" in json.dumps(parse(assigned))


CBOM_SHAPED = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "version": 1,
    "metadata": {"component": {"type": "application", "name": "widget", "version": "1.2.3"}},
    "components": [
        {
            "type": "cryptographic-asset",
            "name": "AES-256-GCM",
            "cryptoProperties": {"assetType": "algorithm"},
        }
    ],
}


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_upload_artifact_stores_the_kind_it_is_told(make_token, component_in_bound_workspace, monkeypatch):
    """An HBOM stored as an SBOM is scored as a software inventory and never
    reaches the hardware pipeline, so the caller has to be able to say."""
    from sbomify.apps.core import object_store
    from sbomify.apps.sboms.models import SBOM

    monkeypatch.setattr(object_store.StorageClient, "upload_sbom", lambda self, data: "stub-key.json")
    token = await sync_to_async(make_token)(["artifact:publish"])

    async with mcp_http() as client:
        response = await call_tool(
            client,
            token,
            "upload_artifact",
            {
                "component_id": component_in_bound_workspace.id,
                "content": json.dumps(MINIMAL_CYCLONEDX),
                "bom_type": "hbom",
            },
        )

    assert "id" in structured(response)
    stored = await sync_to_async(list)(SBOM.objects.filter(component=component_in_bound_workspace))
    assert [row.bom_type for row in stored] == ["hbom"]


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_an_explicit_sbom_is_not_re_tagged_as_a_cbom(make_token, component_in_bound_workspace, monkeypatch):
    """The view auto-detects a CBOM only when the caller named no type.

    It tells the two apart by looking for bom_type in the query string, which a
    direct call does not set on its own. Without that, saying "sbom" and saying
    nothing would be the same thing and this document would come back a CBOM.
    """
    from sbomify.apps.core import object_store
    from sbomify.apps.sboms.models import SBOM

    monkeypatch.setattr(object_store.StorageClient, "upload_sbom", lambda self, data: "stub-key.json")
    token = await sync_to_async(make_token)(["artifact:publish"])

    async with mcp_http() as client:
        await call_tool(
            client,
            token,
            "upload_artifact",
            {
                "component_id": component_in_bound_workspace.id,
                "content": json.dumps(CBOM_SHAPED),
                "bom_type": "sbom",
            },
        )

    stored = await sync_to_async(list)(SBOM.objects.filter(component=component_in_bound_workspace))
    assert [row.bom_type for row in stored] == ["sbom"]


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_upload_artifact_sends_vex_to_its_own_tool(make_token, component_in_bound_workspace):
    """The view wants artifact:publish_vex for a VEX and this tool is advertised
    on artifact:publish, so accepting one here would guarantee a 403."""
    token = await sync_to_async(make_token)(["artifact:publish"])

    async with mcp_http() as client:
        response = await call_tool(
            client,
            token,
            "upload_artifact",
            {
                "component_id": component_in_bound_workspace.id,
                "content": json.dumps(MINIMAL_CYCLONEDX),
                "bom_type": "vex",
            },
        )

    assert "Use upload_vex" in json.dumps(parse(response))


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_upload_artifact_names_an_unknown_bom_type(make_token, component_in_bound_workspace):
    token = await sync_to_async(make_token)(["artifact:publish"])

    async with mcp_http() as client:
        response = await call_tool(
            client,
            token,
            "upload_artifact",
            {
                "component_id": component_in_bound_workspace.id,
                "content": json.dumps(MINIMAL_CYCLONEDX),
                "bom_type": "nonsense",
            },
        )

    body = json.dumps(parse(response))
    assert "Unknown bom_type" in body
    assert "hbom" in body, "the message should list what is valid"
