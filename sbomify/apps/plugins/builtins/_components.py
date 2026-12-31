"""What a document lists as components, read the same way by every compliance check."""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import replace
from typing import Any

from sbomify.apps.plugins.builtins._spdx_shared import spdx2_root_spdxid
from sbomify.apps.plugins.sdk.results import Finding


def dict_entries(value: Any) -> list[dict[str, Any]]:
    """The dicts of a list, and nothing for any other shape an uploaded document can hold."""
    return [entry for entry in value if isinstance(entry, dict)] if isinstance(value, list) else []


def is_file_entry(entry: dict[str, Any]) -> bool:
    """A file a generator lists beside the components it found, such as a lockfile.

    CycloneDX types it "file". SPDX 2 generators put "-File-" in its SPDXID.
    """
    return str(entry.get("type", "")).lower() == "file" or "-File-" in str(entry.get("SPDXID") or "")


def lists_only_files(entries: Sequence[dict[str, Any]]) -> bool:
    """Whether the document has nothing but files, which makes them its components."""
    return all(is_file_entry(entry) for entry in entries)


def files_beside_components(data: dict[str, Any], entries: Sequence[dict[str, Any]]) -> set[int]:
    """Indexes of the files listed beside the components, which are not asked for a component's fields.

    What the document is about is never one of them, whatever its type: the
    CycloneDX primary, which ``cyclonedx_components`` puts first, or the
    package an SPDX 2 document describes.
    """
    if lists_only_files(entries):
        return set()
    metadata = data.get("metadata")
    has_primary = isinstance(metadata, dict) and isinstance(metadata.get("component"), dict)
    root = spdx2_root_spdxid(data)
    return {
        i
        for i, entry in enumerate(entries)
        if is_file_entry(entry) and not (i == 0 and has_primary) and (root is None or entry.get("SPDXID") != root)
    }


def fail_when_nothing_is_listed(
    findings: list[Finding], listed: Sequence[Any], elements: Sequence[str], what: str = "component"
) -> list[Finding]:
    """Fail the per-component elements of a document that lists no component.

    ``what`` is what the check looked for: a file-only SPDX document lists no package.

    A test over every component passes when there is none, so without this
    an empty document meets each of them.
    """
    if listed:
        return findings
    return [
        replace(
            finding,
            status="fail",
            severity="medium",
            description=f"{finding.description}. The document lists no {what}",
            remediation="List the product and every component in it, each with this field.",
        )
        if finding.status == "pass" and (finding.metadata or {}).get("element") in elements
        else finding
        for finding in findings
    ]


#: Names listed in one finding. The text is stored and shown with every run.
MAX_NAMES = 100


def missing_for(names: Sequence[Any]) -> str | None:
    """The detail of a finding for the components that lack a field, or None when none does."""
    if not names:
        return None
    more = f" and {len(names) - MAX_NAMES} more" if len(names) > MAX_NAMES else ""
    return f"Missing for: {', '.join(map(str, names[:MAX_NAMES]))}{more}"


def cyclonedx_components(data: dict[str, Any]) -> list[dict[str, Any]]:
    """Every component a CycloneDX document describes, each of them once.

    The primary component comes first, then the listed ones, each followed by
    the components nested in it. Many tools write the primary into components
    as well, and a component can be repeated under the same bom-ref: what the
    document says of it in those places is joined.

    metadata.supplier and metadata.manufacture are "the organization that
    supplied" and "that manufactured the component that the BOM describes",
    so they speak for the primary where it names neither itself.
    """
    return [component for component, _ in walk_cyclonedx_components(data, lambda entry, concealed: False)]


def walk_cyclonedx_components(
    data: dict[str, Any], conceals_parts: Callable[[dict[str, Any], bool], bool]
) -> list[tuple[dict[str, Any], bool]]:
    """``cyclonedx_components``, each with whether the component around it conceals it.

    ``conceals_parts`` answers that for what is nested in an entry, given the
    answer for the entry itself. A component that is listed openly as well is
    not concealed.
    """
    metadata = data.get("metadata")
    if not isinstance(metadata, dict):
        metadata = {}
    primary = metadata.get("component")
    if not isinstance(primary, dict):
        primary = None

    # An explicit stack, since an upload decides how deep it nests.
    stated: dict[Any, list[dict[str, Any]]] = {}
    listed_openly: set[Any] = set()
    pending = [(entry, False) for entry in (*_reversed_list(data.get("components")), primary)]
    while pending:
        entry, concealed = pending.pop()
        if not isinstance(entry, dict):
            continue
        if parts := _reversed_list(entry.get("components")):
            conceals = conceals_parts(entry, concealed)
            pending.extend((part, conceals) for part in parts)
        key: Any = _identity(entry) or len(stated)
        if primary is not None and (entry is primary or _is_same(entry, primary)):
            key = "primary"
        stated.setdefault(key, []).append(entry)
        if not concealed:
            listed_openly.add(key)

    if primary is not None:
        stated["primary"].append(
            {"supplier": metadata.get("supplier"), "manufacturer": metadata.get("manufacture")},
        )
    return [
        (_joined(entries) if len(entries) > 1 else entries[0], key not in listed_openly)
        for key, entries in stated.items()
    ]


def _reversed_list(value: Any) -> list[Any]:
    return value[::-1] if isinstance(value, list) else []


def _identity(entry: dict[str, Any]) -> tuple[Any, ...] | None:
    """What makes two entries the same component, or None when this one is only itself."""
    identity = tuple(entry.get(key) for key in ("bom-ref", "name", "version", "purl"))
    if entry.get("bom-ref") and all(value is None or isinstance(value, str) for value in identity):
        return identity
    return None


def _is_same(entry: dict[str, Any], primary: dict[str, Any]) -> bool:
    """Whether a listed component is the primary again.

    The name has to match and nothing may contradict it. Beyond that a shared
    bom-ref or purl decides. The same type and version do so only where one of
    the two has no bom-ref, since two bom-refs are two components.
    """
    if not entry.get("name") or entry.get("name") != primary.get("name"):
        return False
    if any(entry.get(key) and primary.get(key) and entry[key] != primary[key] for key in ("group", "version", "purl")):
        return False
    if any(entry.get(key) and entry.get(key) == primary.get(key) for key in ("bom-ref", "purl")):
        return True
    if entry.get("bom-ref") and primary.get("bom-ref"):
        return False
    return bool(entry.get("version")) and all(
        entry.get(key) == primary.get(key) for key in ("group", "version", "type")
    )


def _joined(entries: list[dict[str, Any]]) -> dict[str, Any]:
    """One component from all that is stated of it: lists end to end, else the first value given."""
    joined: dict[str, Any] = {}
    for entry in entries:
        for key, value in entry.items():
            if isinstance(value, list) and isinstance(joined.get(key), list):
                joined[key].extend(value)
            elif not joined.get(key):
                joined[key] = list(value) if isinstance(value, list) else value
    return joined
