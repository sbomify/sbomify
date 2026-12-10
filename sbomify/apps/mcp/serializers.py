"""Compact response shaping for MCP tools.

Hand-shaping output is the main reason these tools exist rather than an
auto-generated wrapper over the REST API. The REST schemas are built for a web
UI that renders whatever it is given; an agent pays context tokens for every
field it is handed and reasons worse when buried in irrelevant ones.

Rules applied here:

* Omit nulls and empty collections rather than emitting ``"field": null``.
* Emit dates as plain ISO-8601 strings.
* Never inline artifact bodies — return identifiers the agent can fetch.
* Every list is wrapped by ``paginated()`` so the agent always knows whether it
  is seeing everything.
"""

from __future__ import annotations

from datetime import date, datetime
from typing import TYPE_CHECKING, Any

from .limits import DETAIL_COLLECTION_LIMIT, untrusted

if TYPE_CHECKING:
    from django.db.models import QuerySet

    from sbomify.apps.core.models import Release, ReleaseArtifact
    from sbomify.apps.documents.models import Document
    from sbomify.apps.sboms.models import SBOM, Component, Product


def _stamp(value: datetime | date | None) -> str | None:
    return value.isoformat() if value is not None else None


def compact(data: dict[str, Any]) -> dict[str, Any]:
    """Drop keys whose value is ``None`` or an empty list/dict/string."""
    return {key: value for key, value in data.items() if value not in (None, "", [], {})}


def paginated(items: list[Any], *, page: int, page_size: int, total: int) -> dict[str, Any]:
    """Wrap a page of results with the counts an agent needs to decide next steps."""
    return {
        "items": items,
        "page": page,
        "page_size": page_size,
        "total": total,
        "has_more": page * page_size < total,
    }


def capped(items: list[Any], *, total: int, limit: int, more_with: str | None = None) -> dict[str, Any]:
    """A bounded slice of a collection the caller cannot page through.

    A detail tool folds several collections into one answer, so it takes no
    page arguments. Returning them whole meant a large enough product or
    release tripped ``enforce_response_size``, whose message tells the agent to
    "narrow the query" with an argument the tool does not have: a dead end
    rather than something to retry differently.

    So the collection is cut instead, and says that it was, naming the tool
    that can page through the rest. Silence would be worse than the error it
    replaces: a truncated list that looks complete is a wrong answer, where a
    refusal was only an unhelpful one.
    """
    data: dict[str, Any] = {"items": items, "total": total}
    if total > limit:
        data["truncated"] = True
        if more_with:
            data["more_with"] = more_with
    return data


def cut(data: dict[str, Any], field: str, *, limit: int = DETAIL_COLLECTION_LIMIT) -> dict[str, Any]:
    """Cut ``data[field]`` to ``limit`` items in place, and record beside it what was cut.

    ``capped`` reshapes a collection into ``{items, total}``. That suits the
    collections these tools assemble themselves, but not a list another layer
    already shaped, such as a REST payload or an artifact's licence list, whose
    type an agent may know. Those keep their type and gain ``<field>_total`` and
    ``<field>_truncated`` when, and only when, something was left out.
    """
    items = data.get(field)
    if isinstance(items, list) and len(items) > limit:
        data[field] = items[:limit]
        data[f"{field}_total"] = len(items)
        data[f"{field}_truncated"] = True
    return data


def page_queryset(queryset: QuerySet[Any], page: int, page_size: int) -> tuple[list[Any], int]:
    """Slice ``queryset`` for ``page``, returning the rows and the total count."""
    total = queryset.count()
    start = (page - 1) * page_size
    return list(queryset[start : start + page_size]), total


def product(obj: Product, *, detail: bool = False) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": obj.id,
        "name": obj.name,
        "is_public": obj.is_public,
        "created_at": _stamp(obj.created_at),
    }
    if detail:
        data |= {
            # Typed by a workspace member rather than lifted from an artifact,
            # but it still reaches the agent as free text and the cap is what
            # keeps one field from filling a context window.
            "description": untrusted(obj.description, limit=8000),
            "release_date": _stamp(obj.release_date),
            "end_of_support": _stamp(obj.end_of_support),
            "end_of_life": _stamp(obj.end_of_life),
        }
    return compact(data)


def component(obj: Component, *, detail: bool = False) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": obj.id,
        "name": obj.name,
        "type": obj.component_type,
        "visibility": obj.visibility,
        "created_at": _stamp(obj.created_at),
    }
    if detail:
        data |= {
            "is_global": obj.is_global,
            "supplier_name": obj.supplier_name,
            "lifecycle_phase": obj.lifecycle_phase,
            "release_date": _stamp(obj.release_date),
            "end_of_support": _stamp(obj.end_of_support),
            "end_of_life": _stamp(obj.end_of_life),
        }
    return compact(data)


def release(obj: Release, *, detail: bool = False) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": obj.id,
        "name": obj.name,
        "version": obj.version,
        "product_id": obj.product_id,
        "is_latest": obj.is_latest,
        "is_prerelease": obj.is_prerelease,
        "created_at": _stamp(obj.created_at),
    }
    if detail:
        data |= {
            "description": untrusted(obj.description, limit=8000),
            "released_at": _stamp(obj.released_at),
        }
    return compact(data)


def sbom(obj: SBOM, *, detail: bool = False) -> dict[str, Any]:
    """SBOM *metadata* only.

    The document itself can hold tens of thousands of packages; it is never
    inlined. Agents reach package data through ``get_artifact_packages``, which
    filters and paginates.
    """
    data: dict[str, Any] = {
        "id": obj.id,
        # name and version are lifted verbatim out of the uploaded document
        # (metadata.component.* / the SPDX document name), so they are as
        # supplier-controlled as a package name and bounded the same way.
        "name": untrusted(obj.name, limit=256),
        "version": untrusted(obj.version, limit=128),
        "format": obj.format,
        "format_version": obj.format_version,
        "bom_type": obj.bom_type,
        "component_id": obj.component_id,
        "created_at": _stamp(obj.created_at),
    }
    if detail:
        data |= {
            "filename": obj.sbom_filename,
            "source": obj.source,
            "sha256": obj.sha256_hash,
            "has_crypto_assets": obj.has_crypto_assets,
            "is_signed": bool(obj.signature_url or obj.signature_blob_key),
        }
    return compact(data)


def document(obj: Document, *, detail: bool = False) -> dict[str, Any]:
    data: dict[str, Any] = {
        "id": obj.id,
        # Supplied by the uploader alongside the file, not typed into the app —
        # bounded like every other artifact-adjacent string.
        "name": untrusted(obj.name, limit=256),
        "version": untrusted(obj.version, limit=128),
        "type": obj.document_type,
        "component_id": obj.component_id,
        "created_at": _stamp(obj.created_at),
    }
    if detail:
        data |= {
            "description": untrusted(obj.description, limit=2000),
            "filename": untrusted(obj.document_filename, limit=256),
            "content_type": obj.content_type,
            "file_size": obj.file_size,
            "sha256": obj.sha256_hash,
        }
    return compact(data)


def advisory(projection: dict[str, Any], *, detail_limit: int | None = None) -> dict[str, Any]:
    """One advisory, from the service projection the web pages already use.

    The projection is shaped for a template: it carries icons, badge variants,
    pre-formatted dates and sort ranks an agent has no use for. Only the facts
    are kept.

    Two of its keys need renaming on the way out. The projection calls the
    remediation state ``status`` and the publication state
    ``publication_status``, which reads backwards to anyone who has not seen
    the comment explaining it: an agent told ``status: affected`` would
    reasonably report the advisory as unpublished. Both axes are named in full
    here.

    The REST layer's own shape inverts those two names (``_api_shape`` puts
    publication under ``status``, following the model), so handing this one of
    those would swap the axes without any error. Only the projection is
    accepted, and anything else is refused rather than quietly mis-labelled.

    ``detail_limit`` asks for the full advisory, with its vulnerabilities and
    references cut to that many rows each, through ``capped``.
    """
    if "publication_status" not in projection:
        raise ValueError(
            "advisory() takes the service projection, not the REST shape: the two disagree about what 'status' means."
        )
    products = projection.get("products") or []
    data: dict[str, Any] = {
        "id": projection.get("id"),
        "title": untrusted(str(projection.get("title") or ""), limit=256),
        "summary": untrusted(str(projection.get("summary") or ""), limit=2000),
        "advisory_type": projection.get("type") or projection.get("advisory_type"),
        "severity": projection.get("severity"),
        "cvss_score": projection.get("cvss_score"),
        "cvss_vector": projection.get("cvss_vector"),
        "remediation_status": projection.get("status"),
        "publication_status": projection.get("publication_status"),
        "is_open": projection.get("is_open"),
        "visibility": projection.get("visibility"),
        "vulnerability_count": projection.get("vulnerability_count"),
        "vulnerability_id": projection.get("vulnerability_id"),
        "products": capped(
            [
                compact({"id": item.get("id"), "name": untrusted(str(item.get("name") or ""), limit=256)})
                for item in products[:DETAIL_COLLECTION_LIMIT]
            ],
            total=len(products),
            limit=DETAIL_COLLECTION_LIMIT,
        )
        if products
        else None,
        "created_at": _stamp(projection.get("created_at")),
        "updated_at": _stamp(projection.get("updated_at")),
        "published_at": _stamp(projection.get("published_at")),
        "withdrawn_at": _stamp(projection.get("withdrawn_at")),
        "withdrawal_reason": untrusted(str(projection.get("withdrawal_reason") or ""), limit=1000),
    }
    if detail_limit is not None:
        vulnerabilities = projection.get("vulnerabilities") or []
        references = projection.get("references") or []
        statuses = projection.get("statuses") or []
        data |= {
            "description": untrusted(str(projection.get("description") or ""), limit=8000),
            # Vulnerability rows are seeded from scanner and feed output, so
            # their text is as supplier-controlled as a package name.
            "vulnerabilities": capped(
                [
                    compact(
                        {
                            "cve_id": item.get("cve_id"),
                            "severity": item.get("severity"),
                            "cvss_score": item.get("cvss_score"),
                            "description": untrusted(str(item.get("description") or ""), limit=2000),
                        }
                    )
                    for item in vulnerabilities[:detail_limit]
                ],
                total=len(vulnerabilities),
                limit=detail_limit,
            )
            if vulnerabilities
            else None,
            "references": capped(
                [
                    compact(
                        {
                            "url": untrusted(str(item.get("url") or ""), limit=1024),
                            "title": untrusted(str(item.get("title") or ""), limit=256),
                        }
                    )
                    for item in references[:detail_limit]
                ],
                total=len(references),
                limit=detail_limit,
            )
            if references
            else None,
            # What each product, or each line of one, is told. No applies_to
            # means the row covers the whole product.
            "statuses": capped(
                [
                    compact(
                        {
                            "id": item.get("id"),
                            "product": untrusted(str(item.get("product") or ""), limit=256),
                            "product_id": item.get("product_id"),
                            "applies_to": untrusted(str(item.get("applies_to") or ""), limit=100),
                            "vulnerability": untrusted(str(item.get("vulnerability") or ""), limit=256),
                            "status": item.get("status"),
                            "justification": item.get("justification"),
                            "introduced_version": untrusted(str(item.get("introduced_version") or ""), limit=100),
                            "fixed_version": untrusted(str(item.get("fixed_version") or ""), limit=100),
                            "recommended_version": untrusted(str(item.get("recommended_version") or ""), limit=100),
                            "action_statement": untrusted(str(item.get("action_statement") or ""), limit=2000),
                        }
                    )
                    for item in statuses[:detail_limit]
                ],
                total=len(statuses),
                limit=detail_limit,
            )
            if statuses
            else None,
        }
    return compact(data)


def release_artifact(obj: ReleaseArtifact) -> dict[str, Any]:
    # No "artifact_id": obj.id is the release-artifact junction row's own pk,
    # which no tool accepts as input — emitting it under that name invites an
    # agent to feed it to get_artifact_packages and hit a misleading not-found.
    # sbom_id / document_id are the real artifact identifiers.
    return compact(
        {
            "type": obj.artifact_type,
            # artifact_name reads through to the SBOM's or document's own name,
            # both lifted verbatim from the upload — the same field ``sbom()``
            # bounds, bounded the same way.
            "name": untrusted(obj.artifact_name, limit=256),
            "sbom_id": obj.sbom_id,
            "document_id": obj.document_id,
            "auto_pinned": obj.auto_pinned,
        }
    )
