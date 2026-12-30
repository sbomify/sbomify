"""The packages an artifact declares, read the same way for every format.

The package index writes what this yields, and the MCP package listing shows
it. Everything in it is supplier text: callers that hand it to an agent bound
it themselves, and nothing here trusts a field's type.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

#: How far down a CycloneDX components tree to walk. Deep enough for the
#: nesting real generators emit, shallow enough that a hostile document cannot
#: make the walk the expensive part.
MAX_COMPONENT_DEPTH = 12

_SPDX3_LICENSE_RELATIONSHIPS = ("hasDeclaredLicense", "hasConcludedLicense")
_SPDX3_COMPOUND_LICENSES = ("LicenseSet", "OrLaterOperator", "WithAdditionOperator")


@dataclass(frozen=True)
class DeclaredPackage:
    name: str
    version: str
    purl: str
    licenses: tuple[str, ...]
    #: The CycloneDX component type (library, file, container…); empty for SPDX.
    kind: str


def _text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def cyclonedx_license_label(entry: dict[str, Any]) -> str | None:
    """The display label for one CycloneDX ``licenses[]`` entry.

    The nested ``license`` key is optional and, in real-world documents, is
    sometimes present but null or a bare string. A chained
    ``entry.get("license", {}).get("id")`` raises AttributeError on those,
    because the default only applies when the key is *absent*.
    """
    nested = entry.get("license")
    if isinstance(nested, dict):
        label = nested.get("id") or nested.get("name")
        if isinstance(label, str):
            return label
    elif isinstance(nested, str):
        return nested

    expression = entry.get("expression")
    return expression if isinstance(expression, str) else None


def cyclonedx_components(entries: Any, *, depth: int = 0) -> Iterator[dict[str, Any]]:
    """Every component in a CycloneDX tree, nested ones included.

    CycloneDX lets a component carry its own ``components``, and syft emits
    exactly that for a container image: the layers hold the packages. Reading
    only the top level answers "is log4j in here?" with a confident no for a
    document that contains it.
    """
    if depth > MAX_COMPONENT_DEPTH or not isinstance(entries, list):
        return
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        yield entry
        yield from cyclonedx_components(entry.get("components"), depth=depth + 1)


def _spdx3_simple_license(relationships: list[dict[str, Any]], licensing: dict[str, dict[str, Any]]) -> str | None:
    """The first licence a package's relationships name, declared before concluded.

    Only simple licensing elements are read: an expression, a listed or custom
    licence, an spdx.org licence reference. A compound set (AND, OR, or-later,
    with-addition) is skipped. Composing one walks the document recursively from
    a target the supplier chose, and an index written on every upload should not
    do that for a field it only displays.
    """
    from sbomify.apps.plugins.builtins._spdx3_helpers import resolve_spdx3_license_expression

    for kind in _SPDX3_LICENSE_RELATIONSHIPS:
        for relationship in relationships:
            if relationship.get("relationshipType") != kind:
                continue
            targets = relationship.get("to")
            for target in targets if isinstance(targets, list) else [targets]:
                element = (
                    target if isinstance(target, dict) else licensing.get(target) if isinstance(target, str) else None
                )
                kind_name = _text((element or {}).get("type") or (element or {}).get("@type"))
                if kind_name.rsplit("/", 1)[-1].rsplit(":", 1)[-1].endswith(_SPDX3_COMPOUND_LICENSES):
                    continue
                if label := resolve_spdx3_license_expression(target, licensing):
                    return label
    return None


def _spdx3_packages(graph: list[Any]) -> Iterator[DeclaredPackage]:
    """``software_Package`` elements, with licences from their relationships.

    SPDX 3 states a package's licence as a relationship from the package to a
    licensing element. The relationships are grouped by ``from`` once, so each
    package reads its own few instead of every relationship in the document,
    which on a Yocto image is tens of thousands per package.
    """
    from sbomify.apps.plugins.builtins._spdx3_helpers import extract_spdx3_licenses, spdx3_package_purl

    licensing = extract_spdx3_licenses({"@graph": graph})
    relationships: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for element in graph:
        if (
            isinstance(element, dict)
            and element.get("relationshipType") in _SPDX3_LICENSE_RELATIONSHIPS
            and isinstance(element.get("from"), str)
        ):
            relationships[element["from"]].append(element)

    # By package id, so packages sharing one id resolve their relationships once
    # rather than once each: a document is free to repeat an id.
    resolved: dict[str, str | None] = {}
    for element in graph:
        if not isinstance(element, dict) or element.get("type") != "software_Package":
            continue
        spdx_id = element.get("spdxId") or element.get("@id")
        license_label = None
        if isinstance(spdx_id, str):
            if spdx_id not in resolved:
                resolved[spdx_id] = _spdx3_simple_license(relationships.get(spdx_id, []), licensing)
            license_label = resolved[spdx_id]
        yield DeclaredPackage(
            name=_text(element.get("name")),
            version=_text(element.get("software_packageVersion")),
            purl=_text(spdx3_package_purl(element)),
            licenses=(license_label,) if license_label else (),
            kind="",
        )


def _spdx2_packages(packages: Any) -> Iterator[DeclaredPackage]:
    if not isinstance(packages, list):
        return
    for entry in packages:
        if not isinstance(entry, dict):
            continue
        # licenseDeclared first, but NOASSERTION carries no information, so
        # fall through to licenseConcluded, matching SPDXPackage.license.
        declared = entry.get("licenseDeclared")
        if not isinstance(declared, str) or not declared or declared == "NOASSERTION":
            declared = entry.get("licenseConcluded")
        purl = next(
            (
                ref.get("referenceLocator")
                for ref in _list(entry.get("externalRefs"))
                if isinstance(ref, dict) and ref.get("referenceType") == "purl"
            ),
            None,
        )
        yield DeclaredPackage(
            name=_text(entry.get("name")),
            version=_text(entry.get("versionInfo")),
            purl=_text(purl),
            licenses=(declared,) if isinstance(declared, str) and declared and declared != "NOASSERTION" else (),
            kind="",
        )


def iter_declared_packages(payload: dict[str, Any], sbom_format: str) -> Iterator[DeclaredPackage]:
    """Every package ``payload`` declares, CycloneDX, SPDX 2 or SPDX 3.

    A generator because a large artifact holds tens of thousands, and a caller
    paging or writing in batches should not hold a second copy of the document.
    A malformed entry is skipped, never fatal: a stored artifact must degrade per
    entry rather than fail whole.
    """
    from sbomify.apps.plugins.builtins._spdx3_helpers import is_spdx3

    if sbom_format.lower() == "cyclonedx":
        for entry in cyclonedx_components(payload.get("components")):
            yield DeclaredPackage(
                name=_text(entry.get("name")),
                version=_text(entry.get("version")),
                purl=_text(entry.get("purl")),
                licenses=tuple(
                    label
                    for lic in _list(entry.get("licenses"))
                    if isinstance(lic, dict) and (label := cyclonedx_license_label(lic))
                ),
                kind=_text(entry.get("type")),
            )
    elif is_spdx3(payload):
        graph = payload.get("@graph")
        if not isinstance(graph, list):
            # The legacy spdxVersion/elements form, accepted at upload and stored as it came.
            graph = payload.get("elements")
        yield from _spdx3_packages(graph if isinstance(graph, list) else [])
    else:
        yield from _spdx2_packages(payload.get("packages"))
