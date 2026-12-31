"""The author of an SBOM is a person or an organization, in every check that asks for one."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from sbomify.apps.plugins.builtins.cisa_2025 import CISA2025MinimumElementsPlugin
from sbomify.apps.plugins.builtins.cisa_2026 import CISAMinimumElementsPlugin
from sbomify.apps.plugins.builtins.fda_medical_device_cybersecurity import FDAMedicalDevicePlugin
from sbomify.apps.plugins.builtins.ntia import NTIAMinimumElementsPlugin

from .test_cisa_2026_plugin import spdx2, spdx3

PLUGINS = [
    NTIAMinimumElementsPlugin,
    CISA2025MinimumElementsPlugin,
    FDAMedicalDevicePlugin,
    CISAMinimumElementsPlugin,
]


def _author(plugin: type, document: dict[str, Any], tmp_path: Path) -> str:
    path = tmp_path / "sbom.json"
    path.write_text(json.dumps(document))
    findings = plugin().assess("sbom", path).findings
    return next(f.status for f in findings if (f.metadata or {}).get("element") == "sbom_author")


@pytest.mark.parametrize("plugin", PLUGINS)
@pytest.mark.parametrize(
    ("creators", "status"),
    [
        (["Organization: Acme Inc", "Tool: syft-1.51.1"], "pass"),
        (["Tool: syft-1.51.1", "Person: Jane Doe (jane@example.com)"], "pass"),
        (["Tool: syft-1.51.1"], "fail"),
        (["Organization: "], "fail"),
        ([], "fail"),
        ([None, 7], "fail"),
        ("Organization: Acme Inc", "fail"),
        (None, "fail"),
    ],
)
def test_an_spdx_2_creator(plugin: type, creators: Any, status: str, tmp_path: Path) -> None:
    document = spdx2(creationInfo={"created": "2026-07-29T10:00:00Z", "creators": creators})

    assert _author(plugin, document, tmp_path) == status


@pytest.mark.parametrize("plugin", PLUGINS)
@pytest.mark.parametrize(
    ("agent_type", "status"), [("Organization", "pass"), ("Person", "pass"), ("SoftwareAgent", "fail")]
)
def test_an_spdx_3_creator(plugin: type, agent_type: str, status: str, tmp_path: Path) -> None:
    document = spdx3()
    author = next(e for e in document["@graph"] if e["spdxId"] == "urn:org:acme")
    author["type"] = agent_type

    assert _author(plugin, document, tmp_path) == status
