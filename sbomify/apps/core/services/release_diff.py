"""What changed between two releases of a product.

Derived on read from the stored artifacts, never persisted: component
adds/removes/bumps from the pinned SBOMs' package lists, and the
vulnerability delta from the findings snapshot each release's
Vulnerabilities list reads, so the delta matches what the release pages show.

A finding one side has and the other lacks is split by its cause. It was
introduced or resolved when its package version changed, or when a VEX
decision closed it on one side. When both releases ship that package version
and no decision explains the difference, only the scans differ: the finding
was newly reported, or is no longer reported, and the release changed nothing.
"""

from __future__ import annotations

from collections import defaultdict
from typing import TYPE_CHECKING, Any

from django.urls import reverse

from sbomify.apps.core.services import csv_exports
from sbomify.apps.core.services.results import ServiceResult
from sbomify.apps.sboms.models import SBOM

if TYPE_CHECKING:
    from sbomify.apps.core.models import Product, Release
    from sbomify.apps.teams.models import Workspace


def _release_sboms(release: Release) -> list[SBOM]:
    return [
        artifact.sbom
        for artifact in release.artifacts.select_related("sbom__component").all()
        if artifact.sbom is not None and artifact.sbom.bom_type == SBOM.BomType.SBOM.value
    ]


def sibling_releases_for(release_id: str) -> list[Release]:
    """The other releases of the product ``release_id`` belongs to, newest first.

    The baseline selector's option list, kept here so views hold no release
    queries of their own. Read through the release rather than the selected
    workspace: the caller has authorized that release, and with it its product.
    """
    from django.db.models import Subquery

    from sbomify.apps.core.models import Release

    product_id = Release.objects.filter(id=release_id).values("product_id")[:1]
    return list(Release.objects.filter(product_id=Subquery(product_id)).exclude(id=release_id).order_by("-created_at"))


class _Reader:
    """Reads each artifact's packages once, for two releases that mostly pin the same ones.

    ``None`` for an unreadable artifact. What both releases pin is kept, as
    ``(name, identity, version)``, from its first use to its second. Artifacts
    share most packages, so each is held once however many list it.
    """

    def __init__(self, old: list[SBOM], new: list[SBOM]) -> None:
        self._again = {sbom.id for sbom in old} & {sbom.id for sbom in new}
        self._kept: dict[str, list[tuple[str, str, str]] | None] = {}
        self._known: dict[tuple[str, str, str], tuple[str, str, str]] = {}

    def packages(self, sbom: SBOM) -> list[tuple[str, str, str]] | None:
        if sbom.id in self._kept:
            return self._kept.pop(sbom.id)
        rows = csv_exports.load_packages(sbom)
        packages = None
        if rows is not None:
            found = ((row["name"], row["identity"], row["version"] or "") for row in rows)
            packages = [self._known.setdefault(package, package) for package in found]
        if sbom.id in self._again:
            self._kept[sbom.id] = packages
        return packages


class _Packages:
    """The packages a release ships, keyed by identity, not by bare name.

    ``versions`` maps a package's identity to the versions the release ships,
    ``names`` to the name it is shown under. ``shipped`` holds every
    ``(name, version)`` a scanner might report a finding under, so a finding can
    be told apart from a package version the release changed.

    An unreadable pinned SBOM must be reported, not skipped: its absence
    silently deletes every one of its packages from the delta, and a diff
    presenting "no changes" over a hole is worse than an error.
    """

    def __init__(self, sboms: list[SBOM], reader: _Reader) -> None:
        self.versions: dict[str, set[str]] = defaultdict(set)
        self.names: dict[str, str] = {}
        self.shipped: set[tuple[str, str]] = set()
        unreadable: list[str] = []
        for sbom in sboms:
            packages = reader.packages(sbom)
            if packages is None:
                unreadable.append(f"{sbom.component.name} ({sbom.name} {sbom.version or ''})".strip())
                continue
            for name, identity, version in packages:
                if not name:
                    continue
                self.versions[identity].add(version)
                # The scoped spelling wins over a bare one, whichever SBOM came first.
                if identity not in self.names or ("/" in name and "/" not in self.names[identity]):
                    self.names[identity] = name
                # A scanner may name the package with its scope, without it, or as its purl does.
                spellings = {name, name.rsplit("/", 1)[-1], identity.split("/", 1)[-1]}
                self.shipped |= {(spelling.lower(), version.lower()) for spelling in spellings}
        self.unreadable = sorted(unreadable)


class _Scanned:
    """What a release's scans say: its open findings, and the holes a delta must not read as clean."""

    def __init__(self, team: Workspace, release: Release, sboms: list[SBOM]) -> None:
        from sbomify.apps.core.services.security_snapshot import build_component_security_picture

        overrides: dict[str, list[str]] = defaultdict(list)
        names: dict[str, str] = {}
        for sbom in sboms:
            overrides[sbom.component_id].append(sbom.id)
            names[sbom.component_id] = sbom.component.name
        # The snapshot the release's Vulnerabilities list reads: each pinned SBOM at
        # the scan that covers this release, with this release's VEX decisions
        # applied. Two releases can pin one SBOM and still hold different decisions.
        # Suppressed findings are not open, so a finding dispositioned between two
        # releases reads as resolved, which is what the posture did. They are read
        # all the same, to tell a decision apart from a scan that changed.
        picture = build_component_security_picture(
            list(overrides),
            names,
            team.patch_sla_days or {},
            sbom_overrides=dict(overrides),
            release_id=release.id,
            include_suppressed=True,
        )

        # One entry per vulnerability per package. A vulnerability is matched on any of
        # its ids, since one scanner can report a GHSA alone and another add its CVE.
        self.findings: list[dict[str, Any]] = []
        self.keys: set[tuple[str, str]] = set()
        self.suppressed: set[tuple[str, str]] = set()
        for row in picture["findings"]:
            finding_id = row.get("id") or ""
            if not finding_id:
                continue
            package = (row.get("package") or "").lower()
            ids = {alias.lower() for alias in (finding_id, *(row.get("aliases") or [])) if alias}
            if row.get("suppressed"):
                self.suppressed |= {(package, alias) for alias in ids}
                continue
            seen = any((package, alias) in self.keys for alias in ids)
            self.keys |= {(package, alias) for alias in ids}
            if seen:
                continue
            self.findings.append(
                {
                    "id": finding_id,
                    "ids": ids,
                    "severity": row.get("severity") or "",
                    "package": row.get("package") or "",
                    "version": row.get("version") or "",
                }
            )
        self.unlisted = {sbom_id for sbom_ids in picture["summary_only_sboms"].values() for sbom_id in sbom_ids}
        self.unscanned = {names[component_id] for component_id in picture["unassessed"] if component_id in names}
        self.failed = {names[component_id] for component_id in picture["failed"] if component_id in names}

    def absent_from(
        self, other: _Scanned, other_packages: _Packages
    ) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
        """This side's findings that ``other`` does not report under any of their ids, for the same package.

        Split in two: the ones the releases' packages or decisions explain, and
        the ones on a package version ``other`` ships too, which only its scan
        did not report.
        """
        changed: list[dict[str, Any]] = []
        rescanned: list[dict[str, Any]] = []
        for finding in sorted(self.findings, key=lambda finding: (finding["id"], finding["package"])):
            package = finding["package"].lower()
            if any((package, alias) in other.keys for alias in finding["ids"]):
                continue
            decided = any((package, alias) in other.suppressed for alias in finding["ids"])
            shipped = (package, finding["version"].lower()) in other_packages.shipped
            entry = {key: value for key, value in finding.items() if key != "ids"}
            (rescanned if shipped and not decided else changed).append(entry)
        return changed, rescanned


def _release_summary(release: Release) -> dict[str, Any]:
    return {
        "id": release.id,
        "name": release.name,
        "version": release.version,
        "product_id": release.product_id,
    }


def diff_releases(team: Workspace, from_release: Release, to_release: Release) -> ServiceResult[dict[str, Any]]:
    """The delta from ``from_release`` to ``to_release`` of one product."""
    from sbomify.apps.vulnerability_scanning.findings import request_reindex

    if from_release.product.team_id != team.id or to_release.product.team_id != team.id:
        return ServiceResult.failure("Release not found", status_code=404)
    if from_release.product_id != to_release.product_id:
        return ServiceResult.failure(
            "Releases belong to different products; a diff compares two releases of one product.",
            status_code=400,
        )

    old_sboms = _release_sboms(from_release)
    new_sboms = _release_sboms(to_release)
    reader = _Reader(old_sboms, new_sboms)
    old_packages = _Packages(old_sboms, reader)
    new_packages = _Packages(new_sboms, reader)
    old_versions, new_versions = old_packages.versions, new_packages.versions

    def by_name(identities: set[str], packages: _Packages) -> list[str]:
        return sorted(identities, key=lambda identity: (packages.names[identity].lower(), identity))

    added = [
        {"name": new_packages.names[identity], "version": "; ".join(sorted(new_versions[identity]))}
        for identity in by_name(set(new_versions) - set(old_versions), new_packages)
    ]
    removed = [
        {"name": old_packages.names[identity], "version": "; ".join(sorted(old_versions[identity]))}
        for identity in by_name(set(old_versions) - set(new_versions), old_packages)
    ]
    changed = [
        {
            "name": new_packages.names[identity],
            "from_version": "; ".join(sorted(old_versions[identity])),
            "to_version": "; ".join(sorted(new_versions[identity])),
        }
        for identity in by_name(set(old_versions) & set(new_versions), new_packages)
        if old_versions[identity] != new_versions[identity]
    ]

    old_scans = _Scanned(team, from_release, old_sboms)
    new_scans = _Scanned(team, to_release, new_sboms)
    # A scan whose findings were never indexed reports totals only. Read as
    # empty, its findings would show as resolved or never introduced.
    unlisted = old_scans.unlisted | new_scans.unlisted
    pending = request_reindex(unlisted) if unlisted else set()
    introduced, newly_reported = new_scans.absent_from(old_scans, old_packages)
    resolved, no_longer_reported = old_scans.absent_from(new_scans, new_packages)

    return ServiceResult.success(
        {
            "from_release": _release_summary(from_release),
            "to_release": _release_summary(to_release),
            "components": {"added": added, "removed": removed, "changed": changed},
            "vulnerabilities": {
                "introduced": introduced,
                "resolved": resolved,
                # On a package version both releases ship: only the scans differ.
                "newly_reported": newly_reported,
                "no_longer_reported": no_longer_reported,
            },
            "unreadable_artifacts": sorted(set(old_packages.unreadable) | set(new_packages.unreadable)),
            "pending_artifacts": sorted(pending),
            # No scan covers these yet, or their last one failed: their findings are
            # unknown, not absent, so the page warns instead of reading them as clean.
            "unscanned_components": sorted(old_scans.unscanned | new_scans.unscanned),
            "failed_scan_components": sorted(old_scans.failed | new_scans.failed),
            "counts": {
                "added": len(added),
                "removed": len(removed),
                "changed": len(changed),
                "introduced": len(introduced),
                "resolved": len(resolved),
                "newly_reported": len(newly_reported),
                "no_longer_reported": len(no_longer_reported),
            },
        }
    )


def product_for_diff(product_id: str) -> Product | None:
    """The product a diff page names, with its workspace, whichever workspace is selected."""
    from sbomify.apps.core.models import Product

    return Product.objects.select_related("team").filter(id=product_id).first()


def build_diff_page_context(
    team: Workspace, product_id: str, release_id: str, other_release_id: str
) -> ServiceResult[dict[str, Any]]:
    """Everything the diff page renders: the two releases, the delta, and the
    product's sibling releases for the baseline selector."""
    from sbomify.apps.core.models import Release

    releases = list(
        Release.objects.filter(product_id=product_id, product__team=team)
        .select_related("product")
        .order_by("-created_at")
    )
    to_release = next((release for release in releases if release.id == release_id), None)
    from_release = next((release for release in releases if release.id == other_release_id), None)
    if to_release is None or from_release is None:
        return ServiceResult.failure("Release not found", status_code=404)

    result = diff_releases(team, from_release, to_release)
    if not result.ok:
        return result

    siblings = [release for release in releases if release.id != release_id]
    product = to_release.product
    return ServiceResult.success(
        {
            "diff": result.value,
            "to_release": to_release,
            "from_release": from_release,
            "product": product,
            "baseline_options": [
                {"value": reverse("core:release_diff", args=[product.id, release_id, other.id]), "label": other.name}
                for other in siblings
            ],
            "baseline_url": reverse("core:release_diff", args=[product.id, release_id, from_release.id]),
            "breadcrumbs": [
                {"label": product.name, "url": reverse("core:product_details", args=[product.id])},
                {"label": to_release.name, "url": reverse("core:release_details", args=[product.id, release_id])},
                {"label": f"Compared with {from_release.name}"},
            ],
        }
    )
