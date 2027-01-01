"""A field of the wrong shape is a gap in the document, and never the end of the run."""

from __future__ import annotations

import copy
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from sbomify.apps.plugins.builtins.bsi import BSICompliancePlugin
from sbomify.apps.plugins.builtins.cisa_2025 import CISA2025MinimumElementsPlugin
from sbomify.apps.plugins.builtins.cisa_2026 import CISAMinimumElementsPlugin
from sbomify.apps.plugins.builtins.fda_medical_device_cybersecurity import FDAMedicalDevicePlugin
from sbomify.apps.plugins.builtins.ntia import NTIAMinimumElementsPlugin
from sbomify.apps.plugins.builtins.openchain_telco import OpenChainTelcoPlugin
from sbomify.apps.plugins.builtins.pqc import PqcReadinessPlugin
from sbomify.apps.plugins.builtins.verification import SBOMVerificationPlugin

from .test_cisa_2026_plugin import cyclonedx, spdx2, spdx3

PLUGINS = [
    NTIAMinimumElementsPlugin,
    CISA2025MinimumElementsPlugin,
    CISAMinimumElementsPlugin,
    FDAMedicalDevicePlugin,
    BSICompliancePlugin,
    OpenChainTelcoPlugin,
    PqcReadinessPlugin,
]
GITHUB = "https://github.com/acme/widget"
WRONG = (None, 7, [7], [["x"]], {"x": 1})


def _cyclonedx() -> dict[str, Any]:
    document = cyclonedx(
        externalReferences=[{"type": "vcs", "url": GITHUB}], vulnerabilities=[{"id": "CVE-1"}], extensions=[{}]
    )
    document["metadata"].update(
        supplier={"name": "Acme", "url": ["https://acme.example"]},
        # BSI excuses this one from the fields of a file, and names it.
        component={"type": "application", "name": "widget", "bom-ref": "widget"},
    )
    document["components"][0].update(
        properties=[{"name": "cdx:cle:supportStatus", "value": "active"}],
        externalReferences=[{"type": "vcs", "url": GITHUB}],
    )
    return document


def _spdx2() -> dict[str, Any]:
    note = {"annotationType": "OTHER", "comment": "cle:supportStatus=active"}
    document = spdx2(annotations=[note])
    document["packages"][0].update(annotations=[note], downloadLocation=f"git+{GITHUB}")
    document["packages"][0]["externalRefs"].append({"referenceType": "vcs", "referenceLocator": GITHUB})
    return document


def _spdx3() -> dict[str, Any]:
    document = spdx3()
    package = next(e for e in document["@graph"] if e.get("type") == "software_Package")
    package.update(
        software_downloadLocation=f"git+{GITHUB}",
        externalRef=[
            {"externalRefType": "vcs", "locator": [GITHUB]},
            {"externalRefType": "sourceArtifact", "locator": [GITHUB]},
        ],
    )
    return {**document, "spdxDocument": {"elements": []}}


def _places(value: Any, at: tuple[Any, ...] = ()) -> Iterator[tuple[Any, ...]]:
    if at:
        yield at
    items = value.items() if isinstance(value, dict) else enumerate(value) if isinstance(value, list) else ()
    for key, child in items:
        yield from _places(child, (*at, key))


def _variants(document: dict[str, Any]) -> Iterator[tuple[tuple[Any, ...], Any, dict[str, Any]]]:
    for place in _places(document):
        for wrong in WRONG:
            variant = copy.deepcopy(document)
            node = variant
            for step in place[:-1]:
                node = node[step]
            node[place[-1]] = wrong
            yield place, wrong, variant


@pytest.mark.parametrize("build", [_cyclonedx, _spdx2, _spdx3])
@pytest.mark.parametrize("plugin", PLUGINS)
def test_every_field_can_have_the_wrong_shape(plugin: type, build: Any, tmp_path: Path) -> None:
    path = tmp_path / "sbom.json"
    crashed = []
    for place, wrong, variant in _variants(build()):
        path.write_text(json.dumps(variant))
        try:
            plugin().assess("sbom", path)
        except Exception as error:
            crashed.append((place, wrong, repr(error)))

    assert crashed == []


@pytest.mark.parametrize("build", [_cyclonedx, _spdx2, _spdx3])
def test_the_repository_lookup_reads_past_a_wrong_shape(build: Any) -> None:
    crashed = []
    for place, wrong, variant in _variants(build()):
        try:
            SBOMVerificationPlugin()._extract_vcs_info(variant)
        except Exception as error:
            crashed.append((place, wrong, repr(error)))

    assert crashed == []


@pytest.mark.parametrize("plugin", PLUGINS[:5])
def test_a_null_name_is_reported_by_position(plugin: type, tmp_path: Path) -> None:
    document = cyclonedx(components=[{"type": "library", "name": None}])
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(document))

    findings = plugin().assess("sbom", path).findings

    assert any("Component" in f.description and f.status == "fail" for f in findings)
