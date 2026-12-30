"""Search the package index: which components, products and releases ship a package.

A query is a package name typed by its start, a name and a version, a
``namespace/name`` or ``group:name`` form, or a purl. Names match by prefix,
which is what the ``(workspace, match_name)`` index serves; a version matches
itself or anything continuing it after a dot, so ``2.14`` finds ``2.14.1`` and
never ``2.140``.

Every read filters to the workspace's searchable SBOMs again, whatever the rows
say. The index is kept to that set by a background sync, and a row the sync has
not pruned yet, or one copied to a workspace the component has since left, must
not answer. ``not_searched`` counts the searchable artifacts the index has not
read, so "no results" over a partly read workspace says so.
"""

from __future__ import annotations

import re
import urllib.parse
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from django.contrib.postgres.aggregates import ArrayAgg
from django.core.cache import cache
from django.db.models import Count, Min, Q, QuerySet

from sbomify.apps.core.purl import PURLParseError, parse_purl
from sbomify.apps.core.services.results import ServiceResult
from sbomify.apps.sboms import package_index
from sbomify.apps.sboms.models import SBOM, ArtifactPackage
from sbomify.apps.sboms.package_index import fold_pypi_name, package_identity, searchable_sboms

#: Per version, how many components and releases an answer lists; beyond it, only the totals.
LISTED_PER_VERSION = 100
MAX_PAGE_SIZE = 100
#: How long a workspace waits before a search enqueues its unread artifacts again.
CATCH_UP_SECONDS = 600
#: Components one search enqueues at most.
CATCH_UP_LIMIT = 500

_DIGITS = re.compile(r"([0-9]+)")
#: Far past any real result set, and short of the integer an OFFSET can hold.
MAX_PAGE = 10_000


@dataclass(frozen=True)
class PackageQuery:
    #: Lower case. For a purl, its name; for a namespace form, the part after it.
    name: str
    version: str | None = None
    ecosystem: str | None = None
    namespace: str | None = None
    #: A namespace form as typed, lower case, for packages with no purl whose
    #: declared name is the whole of it (``group:artifact`` in some SPDX 2).
    whole: str | None = None
    #: A purl names one package: its name matches exactly, not by prefix.
    exact: bool = False


def _split_version(text: str) -> tuple[str, str | None]:
    """``("log4j", "2.14")`` from ``log4j 2.14`` or ``log4j@2.14``; a leading ``@`` is an npm scope."""
    head, space, tail = text.rpartition(" ")
    if space and head.strip() and tail[:1].isdigit():
        return head.strip(), tail
    at = text.rfind("@")
    if at > 0 and text[at + 1 : at + 2].isdigit():
        return text[:at], text[at + 1 :]
    return text, None


def parse_package_query(text: str) -> PackageQuery | None:
    """What ``text`` asks for, or ``None`` when it is too short or an unreadable purl."""
    text = text.strip()
    if len(text) < 2:
        return None
    if text.lower().startswith("pkg:"):
        text = "pkg:" + text[4:]  # the scheme is case-insensitive; the parser wants it lower case
        try:
            version = parse_purl(text)["version"]
        except PURLParseError:
            return None
        ecosystem, namespace, name = package_identity(text, "")
        return PackageQuery(name=name, version=version or None, ecosystem=ecosystem, namespace=namespace, exact=True)
    name, version = _split_version(text)
    lowered = name.lower()
    if "/" in lowered:
        namespace, _, short = lowered.rpartition("/")
    elif ":" in lowered:
        namespace, _, short = lowered.partition(":")
    else:
        return PackageQuery(name=lowered, version=version)
    if not namespace or not short:
        return PackageQuery(name=lowered, version=version)
    return PackageQuery(name=short, version=version, namespace=namespace, whole=lowered)


def _version_key(version: str) -> tuple[tuple[int, Any], ...]:
    """Numbers compared as numbers, so ``2.9`` sorts before ``2.14``."""
    # fullmatch, not str.isdigit(): that accepts superscripts and other digits int() refuses.
    return tuple((0, int(part)) if _DIGITS.fullmatch(part) else (1, part) for part in _DIGITS.split(version) if part)


def _matching(workspace_id: int, query: PackageQuery) -> QuerySet[ArtifactPackage]:
    rows = ArtifactPackage.objects.filter(
        workspace_id=workspace_id,
        sbom_id__in=searchable_sboms(workspace_id=workspace_id).order_by().values("id"),
    )
    if query.exact:
        rows = rows.filter(ecosystem=query.ecosystem, namespace=query.namespace, match_name=query.name)
    elif query.namespace is not None:
        rows = rows.filter(
            Q(namespace=query.namespace, match_name__startswith=query.name)
            | Q(ecosystem="", match_name__startswith=query.whole)
        )
    else:
        names = Q(match_name__startswith=query.name)
        if (folded := fold_pypi_name(query.name)) != query.name:
            names |= Q(ecosystem="pypi", match_name__startswith=folded)
        rows = rows.filter(names)
    if query.version:
        rows = rows.filter(Q(version=query.version) | Q(version__startswith=f"{query.version}."))
    return rows


def _not_searched(workspace_id: int) -> int:
    """Searchable artifacts the index has not read: still pending, or unreadable."""
    return searchable_sboms(workspace_id=workspace_id).exclude(packages_indexed=True).count()


def _catch_up(workspace_id: int) -> None:
    """Enqueue the components whose searchable artifacts were never read, once per window.

    Nothing runs a backfill on deploy, and an upload whose enqueue failed leaves
    its artifact unread. The first search in a workspace starts both catching up.
    """
    if not cache.add(f"package-index-catch-up:{workspace_id}", 1, CATCH_UP_SECONDS):
        return
    pending = (
        searchable_sboms(workspace_id=workspace_id)
        .filter(packages_indexed__isnull=True)
        .order_by()
        .values_list("component_id", flat=True)
        .distinct()[:CATCH_UP_LIMIT]
    )
    for component_id in pending:
        package_index.enqueue_component_sync(component_id)


def _capped(entries: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], int]:
    return entries[:LISTED_PER_VERSION], len(entries)


def _items(
    workspace_id: int, rows: QuerySet[ArtifactPackage], identities: Sequence[Mapping[str, Any]]
) -> list[dict[str, Any]]:
    """The page's packages with every version found, and where each version ships.

    Releases and products are read from this workspace only. A release elsewhere
    can still pin one of these SBOMs, after its component moved here, and its
    names are that workspace's business.
    """
    from sbomify.apps.core.models import ReleaseArtifact
    from sbomify.apps.sboms.models import ProductComponent

    wanted = Q()
    for identity in identities:
        wanted |= Q(**identity)
    hits = list(
        rows.filter(wanted).values("ecosystem", "namespace", "match_name", "name", "version", "licenses", "sbom_id")
    )

    sboms = {
        row["id"]: row
        for row in SBOM.objects.filter(id__in={hit["sbom_id"] for hit in hits}).values(
            "id", "version", "created_at", "component_id", "component__name"
        )
    }
    component_ids = {row["component_id"] for row in sboms.values()}
    current = set(
        SBOM.objects.filter(component_id__in=component_ids, bom_type=SBOM.BomType.SBOM)
        .order_by("component_id", "format", "-created_at", "-id")
        .distinct("component_id", "format")
        .values_list("id", flat=True)
    )
    products_of: dict[str, dict[str, str]] = {}
    for link in ProductComponent.objects.filter(component_id__in=component_ids, product__team_id=workspace_id).values(
        "component_id", "product_id", "product__name"
    ):
        products_of.setdefault(link["component_id"], {})[link["product_id"]] = link["product__name"]
    releases_of: dict[str | None, list[dict[str, Any]]] = {}
    for artifact in ReleaseArtifact.objects.filter(
        sbom_id__in=list(sboms), release__is_latest=False, release__product__team_id=workspace_id
    ).select_related("release__product"):
        release = artifact.release
        releases_of.setdefault(artifact.sbom_id, []).append(
            {
                "id": release.id,
                "version": release.version or release.name,
                "product_id": release.product_id,
                "product_name": release.product.name,
                "state": str(release.lifecycle_state),
            }
        )

    packages: dict[tuple[str, str, str], dict[str, Any]] = {}
    for hit in hits:
        key = (hit["ecosystem"], hit["namespace"], hit["match_name"])
        package = packages.setdefault(
            key, {"name": hit["name"], "ecosystem": key[0], "namespace": key[1], "versions": {}}
        )
        version = package["versions"].setdefault(
            hit["version"], {"licenses": set(), "components": {}, "releases": {}, "products": {}}
        )
        version["licenses"].update(hit["licenses"])
        sbom = sboms[hit["sbom_id"]]
        latest = sbom["id"] in current
        listed = version["components"].get(sbom["component_id"])
        # One entry per component: its current artifact if the package is in
        # one, otherwise the newest release-pinned artifact that has it.
        if listed is None or (not listed["latest"] and (latest or sbom["created_at"] > listed["created_at"])):
            version["components"][sbom["component_id"]] = {
                "id": sbom["component_id"],
                "name": sbom["component__name"],
                "artifact_id": sbom["id"],
                "artifact_version": sbom["version"],
                "latest": latest,
                "created_at": sbom["created_at"],
            }
        if latest:
            version["products"].update(products_of.get(sbom["component_id"], {}))
        for pinned in releases_of.get(sbom["id"], []):
            version["releases"][pinned["id"]] = pinned
            version["products"][pinned["product_id"]] = pinned["product_name"]

    items = []
    for identity in identities:
        summary = packages.get((identity["ecosystem"], identity["namespace"], identity["match_name"]))
        if summary is None:
            continue
        versions = []
        for number in sorted(summary["versions"], key=_version_key):
            found = summary["versions"][number]
            components, components_total = _capped(
                sorted(
                    ({k: v for k, v in entry.items() if k != "created_at"} for entry in found["components"].values()),
                    key=lambda entry: entry["name"].casefold(),
                )
            )
            releases, releases_total = _capped(
                sorted(
                    found["releases"].values(),
                    key=lambda entry: (entry["product_name"].casefold(), _version_key(entry["version"])),
                )
            )
            versions.append(
                {
                    "version": number,
                    "licenses": sorted(found["licenses"]),
                    "components": components,
                    "components_total": components_total,
                    "releases": releases,
                    "releases_total": releases_total,
                    "products": [
                        {"id": product_id, "name": name}
                        for product_id, name in sorted(found["products"].items(), key=lambda item: item[1].casefold())
                    ],
                }
            )
        items.append({**summary, "versions": versions})
    return items


def search_packages(
    workspace_id: int, text: str, *, page: int = 1, page_size: int = 25
) -> ServiceResult[dict[str, Any]]:
    """The packages matching ``text`` in the workspace, a page of packages at a time."""
    query = parse_package_query(text)
    if query is None:
        return ServiceResult.failure("Search for a package with at least two characters.", status_code=400)
    page = min(max(1, page), MAX_PAGE)
    page_size = min(max(1, page_size), MAX_PAGE_SIZE)
    _catch_up(workspace_id)

    rows = _matching(workspace_id, query)
    identities = (
        rows.values("ecosystem", "namespace", "match_name").distinct().order_by("match_name", "ecosystem", "namespace")
    )
    total = identities.count()
    start = (page - 1) * page_size
    chosen = list(identities[start : start + page_size])
    return ServiceResult.success(
        {
            "query": {
                "name": query.whole or query.name,
                "version": query.version,
                "ecosystem": query.ecosystem,
                "namespace": query.namespace,
            },
            "items": _items(workspace_id, rows, chosen) if chosen else [],
            "page": page,
            "page_size": page_size,
            "total": total,
            "not_searched": _not_searched(workspace_id),
        }
    )


def _purl_base(ecosystem: str, namespace: str, name: str) -> str | None:
    if not ecosystem:
        return None
    path = f"{urllib.parse.quote(namespace, safe='/')}/{name}" if namespace else name
    return f"pkg:{ecosystem}/{path}"


def package_suggestions(query: str, team_id: Any, limit: int) -> list[dict[str, Any]]:
    """One summary per matching package for the search bar: versions found and how many components."""
    parsed = parse_package_query(query)
    if parsed is None:
        return []
    summaries = (
        _matching(int(team_id), parsed)
        .values("ecosystem", "namespace", "match_name")
        .annotate(
            name=Min("name"),
            versions=ArrayAgg("version", distinct=True),
            components=Count("sbom__component_id", distinct=True),
        )
        .order_by("match_name", "ecosystem", "namespace")[:limit]
    )
    return [
        {
            "name": row["name"],
            "ecosystem": row["ecosystem"],
            "namespace": row["namespace"],
            "versions": sorted(row["versions"], key=_version_key),
            "components": row["components"],
            "purl_base": _purl_base(row["ecosystem"], row["namespace"], row["match_name"]),
        }
        for row in summaries
    ]
