"""The SPDX checks cost what the document holds, not packages times relationships.

Counted rather than timed: every element records how often it is read, and
a document twice the size may take about twice the reads.
"""

from __future__ import annotations

from typing import Any

import pytest

from sbomify.apps.plugins.builtins.bsi import BSICompliancePlugin
from sbomify.apps.plugins.builtins.cisa_2025 import CISA2025MinimumElementsPlugin
from sbomify.apps.plugins.builtins.cisa_2026 import CISAMinimumElementsPlugin
from sbomify.apps.plugins.builtins.fda_medical_device_cybersecurity import FDAMedicalDevicePlugin


class _Counted(dict[str, Any]):
    reads = 0

    def get(self, *args: Any) -> Any:
        _Counted.reads += 1
        return super().get(*args)


def _spdx3(size: int) -> dict[str, Any]:
    """Packages that share one id, one file set and one licence, each with an annotation."""
    graph: list[dict[str, Any]] = []
    for i in range(size):
        graph += [
            _Counted(type="software_Package", spdxId=f"urn:p:{i}", name=f"package {i}"),
            _Counted(type="software_Package", spdxId="urn:p:shared", name=f"shared {i}"),
            _Counted(type="software_File", spdxId=f"urn:f:{i}", name=f"file {i}"),
            _Counted(type="software_File", spdxId="urn:f:shared", name=f"shared file {i}"),
            _Counted(type="Annotation", subject=f"urn:p:{i}", statement="cle:supportStatus=active"),
            _Counted(
                {
                    "type": "Relationship",
                    "from": f"urn:p:{i}",
                    "relationshipType": "hasConcludedLicense",
                    "to": ["https://spdx.org/licenses/MIT"],
                }
            ),
            _Counted(
                {
                    "type": "Relationship",
                    "from": f"urn:p:{i}",
                    "relationshipType": "hasDistributionArtifact",
                    "to": ["urn:f:shared"],
                }
            ),
        ]
    graph.append(
        _Counted(
            {
                "type": "Relationship",
                "from": "urn:p:shared",
                "relationshipType": "hasDistributionArtifact",
                "to": [f"urn:f:{i}" for i in range(size)],
            }
        )
    )
    return {"@graph": graph}


def _spdx2(size: int) -> dict[str, Any]:
    return {
        "spdxVersion": "SPDX-2.3",
        "packages": [_Counted(SPDXID=f"SPDXRef-{i}", name=f"package {i}") for i in range(size)],
        "annotations": [
            _Counted(annotationType="OTHER", spdxElementId=f"SPDXRef-{i}", comment="cle:supportStatus=active")
            for i in range(size)
        ],
    }


@pytest.mark.parametrize(
    ("plugin", "check", "build"),
    [
        (BSICompliancePlugin, "_validate_spdx3", _spdx3),
        (CISA2025MinimumElementsPlugin, "_validate_spdx3", _spdx3),
        (CISAMinimumElementsPlugin, "_validate_spdx3", _spdx3),
        (FDAMedicalDevicePlugin, "_validate_spdx3", _spdx3),
        (FDAMedicalDevicePlugin, "_validate_spdx", _spdx2),
    ],
)
def test_twice_the_document_is_about_twice_the_reads(plugin, check, build):
    def reads(size: int) -> int:
        _Counted.reads = 0
        getattr(plugin(), check)(build(size))
        return _Counted.reads

    assert reads(80) < 2.5 * reads(40)


def test_bsi_names_a_package_once_however_many_files_fall_short():
    findings = {f.id: f for f in BSICompliancePlugin()._validate_spdx3(_spdx3(3))}
    hashes = next(f for id_, f in findings.items() if "hash" in id_)

    assert hashes.status == "fail"
    assert hashes.description.count("shared 0") == 1
