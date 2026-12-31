"""An upload is checked by the CycloneDX model's own rules, without keeping the document a second time."""

import copy
import json
import random
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

from sbomify.apps.sboms.schemas import get_cyclonedx_module, validate_cyclonedx_sbom, validation_summary
from sbomify.apps.sboms.versioning import CycloneDXSupportedVersion

TEST_DATA_DIR = Path(__file__).parent / "test_data"
VERSIONS = list(CycloneDXSupportedVersion)

# Places where the schema allows one shape or another, a list among them: the
# errors of each branch are reported under the branch's name.
EITHER_OR: dict[str, Any] = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "version": 1,
    "metadata": {
        "tools": [{"vendor": "a vendor", "name": "a tool", "version": "1", "hashes": [{"alg": "MD5", "content": "0"}]}],
        "component": {"type": "application", "name": "app", "version": "1.0", "purl": "pkg:npm/app@1.0"},
        "licenses": [{"license": {"id": "MIT"}}],
    },
    "components": [
        {
            "type": "library",
            "name": "nested",
            "licenses": [{"expression": "MIT OR Apache-2.0"}],
            "components": [{"type": "library", "name": "inner", "hashes": [{"alg": "SHA-256", "content": "a" * 64}]}],
        },
        {
            "type": "cryptographic-asset",
            "name": "TLS",
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": {
                    "type": "tls",
                    "cipherSuites": [{"name": "x", "algorithms": ["a"], "identifiers": ["0x00"]}],
                    "ikev2TransformTypes": {"encr": ["a"], "prf": ["b"]},
                },
            },
        },
    ],
    "dependencies": [{"ref": "a", "dependsOn": ["b"]}],
    "vulnerabilities": [
        {"id": "CVE-2026-1", "ratings": [{"score": 9.8}], "tools": {"components": [{"type": "library", "name": "x"}]}}
    ],
}
REPLACEMENTS: list[Any] = [
    None,
    1,
    1.5,
    True,
    "",
    "x",
    [],
    {},
    [None],
    [{}],
    [[]],
    ["x", 1],
    {"a": 1},
    {"components": [{}]},
]


def _documents() -> list[dict[str, Any]]:
    """Every CycloneDX fixture, its long lists cut to a few entries so that the variants stay quick."""
    documents = [copy.deepcopy(EITHER_OR)]
    for path in sorted(TEST_DATA_DIR.glob("*.json")):
        document = json.loads(path.read_text())
        if document.get("bomFormat") == "CycloneDX":
            documents.append({k: v[:8] if isinstance(v, list) else v for k, v in document.items()})
    return documents


def _places(node: Any) -> list[tuple[Any, Any]]:
    """Every (container, key) in a document."""
    items = node.items() if isinstance(node, dict) else enumerate(node) if isinstance(node, list) else ()
    return [place for key, value in items for place in [(node, key), *_places(value)]]


def _broken(document: dict[str, Any], rng: random.Random) -> dict[str, Any]:
    broken = copy.deepcopy(document)
    for _ in range(rng.choice([1, 1, 2])):
        container, key = rng.choice(_places(broken))
        if rng.random() < 0.25:
            del container[key]
        else:
            container[key] = copy.deepcopy(rng.choice(REPLACEMENTS))
    return broken


def _verdict(check: Any) -> Any:
    try:
        payload = check()
    except ValidationError as exc:
        return "refused", exc.title, validation_summary(exc), exc.errors()
    component = payload.metadata.component if payload.metadata else None
    # What an upload reads off the payload.
    return (
        "accepted",
        type(payload),
        payload.specVersion,
        component and (component.name, component.version, component.purl),
    )


@pytest.mark.parametrize("version", VERSIONS, ids=lambda v: v.value)
def test_documents_get_the_verdict_and_the_errors_the_model_gives(version: CycloneDXSupportedVersion) -> None:
    model = get_cyclonedx_module(version).CyclonedxSoftwareBillOfMaterialsStandard
    rng = random.Random(7)
    outcomes = set()

    for original in _documents():
        original["specVersion"] = version.value
        for document in [original, *(_broken(original, rng) for _ in range(60))]:
            document["specVersion"] = version.value
            expected = _verdict(lambda document=document: model(**document))
            assert _verdict(lambda document=document: validate_cyclonedx_sbom(document)[0]) == expected
            outcomes.add(expected[0])

    assert outcomes == {"accepted", "refused"}


def _models_in(node: Any) -> int:
    if isinstance(node, BaseModel):
        return 1 + sum(_models_in(value) for value in dict(node).values())
    if isinstance(node, list):
        return sum(_models_in(value) for value in node)
    return 0


@pytest.mark.parametrize("version", VERSIONS, ids=lambda v: v.value)
def test_an_accepted_document_leaves_no_object_per_component_behind(version: CycloneDXSupportedVersion) -> None:
    def kept(count: int) -> int:
        inner = [
            {"type": "library", "name": "inner", "version": "1", "hashes": [{"alg": "MD5", "content": "a" * 32}]}
        ] * 3
        library = {"type": "library", "name": "lib", "licenses": [{"license": {"id": "MIT"}}], "components": inner}
        document = {
            "bomFormat": "CycloneDX",
            "specVersion": version.value,
            "version": 1,
            "metadata": {"component": {"type": "application", "name": "app", "version": "1", "components": inner}},
            "components": [{**library, "version": str(number)} for number in range(count)],
        }
        payload, _ = validate_cyclonedx_sbom(document)
        assert payload.metadata.component.name == "app"
        assert len(payload.components) == count
        return _models_in(payload)

    assert kept(200) == kept(1) <= 4
