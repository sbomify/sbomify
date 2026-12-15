"""Package search and vulnerability lookup for an agent.

"Do we ship log4j 2.14?" is the question an agent is most likely to be asked
about a workspace, and before these tools it could only answer by paging every
artifact's packages. Package names are artifact content, so they reach the
agent bounded like every other field read out of an upload.
"""

from __future__ import annotations

import json

import pytest
from asgiref.sync import sync_to_async

from sbomify.apps.core.authz import SCOPE_PRESETS
from sbomify.apps.sboms.models import SBOM, ArtifactPackage

from .test_protocol import call, mcp_http, parse, structured


def _indexed(component, *packages: tuple[str, str]) -> SBOM:
    sbom = SBOM.objects.create(
        name=component.name, version="1.0", format="cyclonedx", sbom_filename="a.json", component=component
    )
    ArtifactPackage.objects.bulk_create(
        ArtifactPackage(
            sbom=sbom,
            workspace_id=component.team_id,
            name=name,
            version=version,
            purl=f"pkg:maven/org.apache.logging.log4j/{name}@{version}",
            ecosystem="maven",
            namespace="org.apache.logging.log4j",
            match_name=name.lower(),
        )
        for name, version in packages
    )
    SBOM.objects.filter(pk=sbom.pk).update(packages_indexed=True)
    return sbom


async def _call(token, name: str, **arguments):
    async with mcp_http() as client:
        return await call(client, "tools/call", token=token.encoded_token, name=name, arguments=arguments)


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_search_packages_answers_where_a_version_ships(make_token, component_in_bound_workspace):
    await sync_to_async(_indexed)(component_in_bound_workspace, ("log4j-core", "2.14.1"), ("log4j-core", "2.17.1"))
    token = await sync_to_async(make_token)(SCOPE_PRESETS["read_only"])

    result = structured(await _call(token, "search_packages", query="log4j-core 2.14"))

    [item] = result["items"]
    assert (item["name"], item["ecosystem"]) == ("log4j-core", "maven")
    assert [version["version"] for version in item["versions"]] == ["2.14.1"]
    assert item["versions"][0]["components"][0]["name"] == "Bound Component"
    assert result["not_searched"] == 0


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_a_package_name_reaches_the_agent_bounded(make_token, component_in_bound_workspace):
    await sync_to_async(_indexed)(component_in_bound_workspace, ("log4j-" + "x" * 500, "1.0"))
    token = await sync_to_async(make_token)(["sbom:read"])

    result = structured(await _call(token, "search_packages", query="log4j"))

    name = result["items"][0]["name"]
    assert name.endswith("[truncated by sbomify]")
    assert len(name) < 400


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_a_query_too_short_is_refused_with_a_reason(make_token):
    token = await sync_to_async(make_token)(["sbom:read"])

    body = json.dumps(parse(await _call(token, "search_packages", query="a")))

    assert "at least two characters" in body


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_lookup_vulnerability_says_when_nothing_reports_it(make_token):
    token = await sync_to_async(make_token)(["workspace:read"])

    result = structured(await _call(token, "lookup_vulnerability", vulnerability_id="CVE-2026-124827"))

    assert result == {"id": "CVE-2026-124827", "reported": False, "components": [], "releases": [], "decisions": []}


@pytest.mark.asyncio
@pytest.mark.django_db(transaction=True)
async def test_lookup_vulnerability_refuses_a_name(make_token):
    token = await sync_to_async(make_token)(["workspace:read"])

    body = json.dumps(parse(await _call(token, "lookup_vulnerability", vulnerability_id="log4j")))

    assert "whole vulnerability id" in body
