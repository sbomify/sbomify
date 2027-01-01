"""Artifact publishing tools: upload SBOMs and VEX, cut and tag releases.

These tools **call the existing REST view functions directly** rather than
reimplementing their logic. Django Ninja's route decorators return the
undecorated function, so ``apis.sbom_upload_cyclonedx(request, component_id)``
is an ordinary call that returns ``(status, payload)``.

That matters more here than anywhere else in this app. The upload path carries
CycloneDX/SPDX schema validation across several spec versions, CBOM
auto-detection, PURL qualifier extraction, the duplicate-artifact guard, S3
upload with orphan cleanup, workspace broadcast, and VEX re-application. A
parallel implementation would drift from it within a release and quietly accept
artifacts the REST API rejects.

The stub ``HttpRequest`` from ``auth`` carries the token record, so the
``can()`` checks inside those views enforce exactly the scopes they always have
— including the OIDC bot's component binding.

ADR-004 holds throughout: artifacts are stored byte-for-byte as supplied.
"""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from typing import TYPE_CHECKING, Any

from mcp.server.fastmcp.exceptions import ToolError

from sbomify.apps.core.parse_budget import WorkingMemory
from sbomify.apps.core.upload_work import BUSY, is_small, patience, upload_work

from ..auth import Principal
from ..limits import enforce_upload_size
from ._base import mcp_tool, not_found, run_db, unwrap_view
from .catalog import _lookup_component, _lookup_product, _lookup_release

if TYPE_CHECKING:
    from django.http import HttpRequest
    from mcp.server.fastmcp import FastMCP


def _with_body(principal: Principal, raw: bytes) -> HttpRequest:
    """The principal's stub request, primed with ``raw`` as its body.

    ``HttpRequest.body`` returns ``self._body`` when set, so assigning it avoids
    needing a real input stream.
    """
    request = principal.request
    request._body = raw
    request.method = "POST"
    return request


def _upload_bytes(content: str, *, label: str) -> bytes:
    """Size-check ``content`` and return the bytes to store.

    Re-encoding is deliberately avoided: the stored artifact must be
    byte-identical to what the caller supplied (ADR-004), and the SHA-256 the
    upload path computes has to match what the caller can verify independently.

    Not parsed here. The upload view parses the body and answers malformed JSON
    itself, and a second parse here held two decoded copies of a document up to
    the upload limit in one worker.
    """
    raw = content.encode("utf-8")
    enforce_upload_size(raw, label=label)
    return raw


@contextmanager
def _upload_turn(principal: Principal, raw: bytes) -> Iterator[None]:
    """Work on ``raw`` when its turn comes, the same turns uploads over REST take (``LargeUploadMiddleware``)."""
    needed = WorkingMemory(raw).total
    if is_small(needed):
        yield
        return
    with upload_work.turn(str(principal.request.user.pk), needed, patience(principal.request)) as started:
        if not started:
            raise ToolError(BUSY)
        yield


def register_tools(mcp: FastMCP) -> None:
    @mcp_tool(mcp, "upload_artifact", "artifact:publish", writes=True, idempotent=False)
    async def upload_artifact(
        principal: Principal,
        component_id: str,
        content: str,
        artifact_format: str = "cyclonedx",
        bom_type: str | None = None,
    ) -> dict[str, Any]:
        """Upload a BOM artifact to a component.

        `content` is the full document as a JSON string, stored exactly as
        given. `artifact_format` is "cyclonedx" or "spdx"; the spec version is
        detected from the document.

        `bom_type` says which kind it is, and applies to CycloneDX only: SPDX
        uploads are always plain SBOMs. Left out, the document is stored as an
        SBOM unless it is recognisably a CBOM, which is detected. Name it for
        anything else, hbom and aibom especially: stored as an SBOM they are
        scanned and scored against NTIA and BSI as though their component list
        were a software inventory, and the hardware pipeline never sees them.
        Use `upload_vex` for VEX rather than this tool.

        Returns the new artifact's id. Re-uploading one with the same version
        and format fails as a duplicate, which is expected rather than a
        transient error to retry.
        """

        def call() -> dict[str, Any]:
            from sbomify.apps.sboms import apis
            from sbomify.apps.sboms.models import SBOM

            normalised = artifact_format.strip().lower()
            if normalised not in ("cyclonedx", "spdx"):
                raise ToolError(f"Unsupported artifact_format {artifact_format!r}; expected 'cyclonedx' or 'spdx'.")

            wanted = bom_type.strip().lower() if bom_type else None
            if wanted == SBOM.BomType.VEX.value:
                # The view demands artifact:publish_vex for a VEX, and this tool
                # is advertised on artifact:publish alone. Accepting it here
                # would advertise a call that is certain to 403.
                raise ToolError("Use upload_vex for VEX documents; this tool cannot publish one.")
            if wanted is not None and wanted not in set(SBOM.BomType.values):
                raise ToolError(
                    f"Unknown bom_type {bom_type!r}; expected one of {', '.join(sorted(SBOM.BomType.values))}."
                )
            if normalised == "spdx" and wanted is not None and wanted != SBOM.BomType.SBOM.value:
                # The SPDX view rejects every other kind. Saying so here names
                # the fix — re-export as CycloneDX — where relaying its 400
                # would read as a transient failure worth retrying.
                raise ToolError(
                    f"SPDX uploads are always plain SBOMs; bom_type {bom_type!r} needs a CycloneDX document."
                )

            # Confine the write to the caller's workspace before delegating. The
            # REST view looks the component up globally and leans on can(); for a
            # legacy token with team IS NULL that applies no workspace
            # restriction, so an id from a sibling workspace would be writable
            # even though every read tool reports it as not found.
            _lookup_component(principal, component_id)
            raw = _upload_bytes(content, label="Artifact")
            request = _with_body(principal, raw)
            if wanted is not None:
                # The view distinguishes "caller said sbom" from "caller said
                # nothing" by looking for bom_type in the query string, and
                # only auto-detects a CBOM in the second case. Passing the
                # argument alone would leave an explicit "sbom" indistinguishable
                # from the default and silently re-tag a crypto-heavy SBOM.
                query = request.GET.copy()
                query["bom_type"] = wanted
                # setattr because the stub's GET is typed immutable, the same
                # reason auth.py assigns token_team this way.
                setattr(request, "GET", query)
            view = apis.sbom_upload_cyclonedx if normalised == "cyclonedx" else apis.sbom_upload_spdx
            with _upload_turn(principal, raw):
                return unwrap_view(
                    view(request, component_id, bom_type=wanted) if wanted is not None else view(request, component_id),
                    action="Artifact upload",
                )

        return await run_db(call)

    # also_requires artifact:publish: the view checks it before publish_vex
    # (and the CycloneDX-JSON branch delegates into the SBOM upload view, which
    # checks it too), so a publish_vex-only token would be advertised a tool
    # that is certain to 403.
    @mcp_tool(
        mcp,
        "upload_vex",
        "artifact:publish_vex",
        also_requires=("artifact:publish",),
        writes=True,
        idempotent=False,
    )
    async def upload_vex(principal: Principal, component_id: str, content: str) -> dict[str, Any]:
        """Upload a CycloneDX VEX document to a component.

        A VEX re-annotates which vulnerabilities actually affect the component,
        so uploading one changes the workspace's reported vulnerability posture.
        Unlike SBOMs, VEX documents are not subject to the duplicate guard. They
        are expected to be re-issued against the same release.
        """

        def call() -> dict[str, Any]:
            from sbomify.apps.sboms import apis

            _lookup_component(principal, component_id)
            raw = _upload_bytes(content, label="VEX document")
            request = _with_body(principal, raw)
            with _upload_turn(principal, raw):
                return unwrap_view(apis.vex_artifact_upload(request, component_id), action="VEX upload")

        return await run_db(call)

    @mcp_tool(mcp, "create_release", "release:create", writes=True, idempotent=False)
    async def create_release(
        principal: Principal,
        product_id: str,
        name: str,
        version: str | None = None,
        description: str = "",
        is_prerelease: bool = False,
    ) -> dict[str, Any]:
        """Cut a new release for a product.

        Creates the release only; attach artifacts to it with
        `tag_artifact_to_release`.
        """

        def call() -> dict[str, Any]:
            from sbomify.apps.core import apis
            from sbomify.apps.core.schemas import ReleaseCreateSchema

            # Deliberately a workspace-scoped lookup, not _get_product: the
            # `publish` preset grants release:create but NOT product:read, so
            # requiring the read action here would make this tool advertised-
            # but-always-denied for exactly the token it exists to serve. The
            # view's own can(request, "release:create", product) authorizes.
            _lookup_product(principal, product_id)
            payload = ReleaseCreateSchema(
                name=name,
                version=version,
                description=description,
                is_prerelease=is_prerelease,
                product_id=product_id,
            )
            return unwrap_view(apis.create_release(principal.request, payload), action="Release creation")

        return await run_db(call)

    @mcp_tool(mcp, "tag_artifact_to_release", "release:tag", writes=True, idempotent=False)
    async def tag_artifact_to_release(
        principal: Principal,
        release_id: str,
        sbom_id: str | None = None,
        document_id: str | None = None,
    ) -> dict[str, Any]:
        """Attach an existing SBOM or document to a release.

        Pass exactly one of `sbom_id` or `document_id`. Artifacts cannot be added
        to the automatic "latest" release.
        """

        def call() -> dict[str, Any]:
            from sbomify.apps.core import apis
            from sbomify.apps.core.schemas import ReleaseArtifactCreateSchema
            from sbomify.apps.documents.models import Document
            from sbomify.apps.sboms.models import SBOM

            if bool(sbom_id) == bool(document_id):
                raise ToolError("Pass exactly one of sbom_id or document_id.")

            # Workspace-scoped lookup only. This tool is declared release:tag,
            # which is what add_artifacts_to_release checks; requiring
            # release:read on top would refuse a token scoped to just release:tag.
            release_obj = _lookup_release(principal, release_id)

            # Resolve the artifact id here too: the view answers an unknown one
            # with a generic 400 ("Error processing SBOM") that reads like a
            # server fault and invites retries. Same uniform not-found as every
            # other tool, whether the id is misspelled or from another workspace.
            team_id = release_obj.product.team_id
            if sbom_id and not SBOM.objects.filter(pk=sbom_id, component__team_id=team_id).exists():
                raise not_found("SBOM", sbom_id)
            if document_id and not Document.objects.filter(pk=document_id, component__team_id=team_id).exists():
                raise not_found("document", document_id)

            payload = ReleaseArtifactCreateSchema(sbom_id=sbom_id, document_id=document_id)
            return unwrap_view(
                apis.add_artifacts_to_release(principal.request, release_id, payload),
                action="Artifact tagging",
            )

        return await run_db(call)
