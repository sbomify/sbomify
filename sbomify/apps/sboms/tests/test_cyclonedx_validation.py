"""An upload is checked by the rules of its model, without keeping the document a second time."""

import copy
import gc
import json
import random
from pathlib import Path
from typing import Any

import pytest
from pydantic import BaseModel, ValidationError

from sbomify.apps.sboms import schemas
from sbomify.apps.sboms.apis import _extract_spdx_primary_package
from sbomify.apps.sboms.schemas import (
    SPDX3Schema,
    SPDXPackage,
    SPDXSchema,
    get_cyclonedx_module,
    validate_cyclonedx_sbom,
    validate_spdx_sbom,
    validation_summary,
)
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
        return "refused", exc.title, validation_summary(exc)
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


def _spdx_documents() -> list[dict[str, Any]]:
    documents = []
    for path in sorted(TEST_DATA_DIR.glob("*.json")):
        document = json.loads(path.read_text())
        if "spdxVersion" in document or "@graph" in document:
            documents.append({k: v[:8] if isinstance(v, list) else v for k, v in document.items()})
    return documents


def _spdx_verdict(check: Any) -> Any:
    try:
        payload = check()
        package, _ = _extract_spdx_primary_package(payload)
    except ValidationError as exc:
        return "refused", exc.title, validation_summary(exc)
    except (AttributeError, TypeError, ValueError) as exc:  # reading the document before or after the check
        return "failed", str(exc)
    return "accepted", type(payload), payload.name, payload.spdx_version, package and package.model_dump()


@pytest.mark.parametrize("model", [SPDXSchema, SPDX3Schema])
def test_spdx_documents_get_the_verdict_and_the_package_the_model_gives(model: type[BaseModel]) -> None:
    rng = random.Random(7)
    outcomes = set()

    for original in _spdx_documents():
        for document in [original, *(_broken(original, rng) for _ in range(150))]:
            expected = _spdx_verdict(lambda document=document: model.model_validate(document))
            assert _spdx_verdict(lambda document=document: _read_spdx(model, document)) == expected
            outcomes.add(expected[0])

    assert {"accepted", "refused"} <= outcomes


def _read_spdx(model: type[BaseModel], document: dict[str, Any]) -> Any:
    payload = schemas._validated(model, document)
    if isinstance(payload, SPDXSchema):
        payload.packages = schemas._ReadAsAsked(SPDXPackage, payload.packages)
    return payload


FLAWS: dict[str, Any] = {
    "values that are no component": lambda count: {"components": [1] * count},
    "two errors each": lambda count: {"components": [{}] * count},
    "a few among good ones": lambda count: {
        "components": [
            {
                "type": "library",
                "name": "{lib}",
                "hashes": [{"alg": "x" if n % 90 == 89 else "MD5", "content": "0" * 32}],
            }
            for n in range(count)
        ]
    },
    "in lists inside lists": lambda count: {
        "components": [{"type": "library", "name": "outer", "components": [{"type": "library"}] * (count // 10)}] * 10
    },
    "under one branch or the other": lambda count: {
        "metadata": {"tools": [{"vendor": 1}] * count},
        "components": [{"type": "library", "name": "lib", "licenses": [{"license": {}}] * count}],
    },
    "properties the schema does not allow": lambda count: {f"x{n}": n for n in range(count)} | {"components": [1]},
}


@pytest.mark.parametrize("count", [100, 101, 990, 2000])
@pytest.mark.parametrize("flaw", FLAWS)
def test_many_errors_are_counted_and_named_as_the_model_does(flaw: str, count: int) -> None:
    document = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, **FLAWS[flaw](count)}
    model = get_cyclonedx_module(CycloneDXSupportedVersion.v1_6).CyclonedxSoftwareBillOfMaterialsStandard

    expected = _verdict(lambda: model(**document))

    assert expected[0] == "refused"
    assert _verdict(lambda: validate_cyclonedx_sbom(document)[0]) == expected


@pytest.fixture
def held(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """How many errors pydantic held each time some were handed over."""
    sizes: list[int] = []
    tally = schemas._tally
    monkeypatch.setattr(schemas, "_tally", lambda error: sizes.append(error.error_count()) or tally(error))
    return sizes


@pytest.mark.parametrize("flaw", FLAWS)
def test_refusing_a_document_never_holds_an_error_for_each_flaw(held: list[int], flaw: str) -> None:
    """An error takes over a hundred times the two bytes of the value it is about, so they are not collected."""
    document = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, **FLAWS[flaw](20_000)}

    with pytest.raises(ValidationError) as refused:
        validate_cyclonedx_sbom(document)

    assert max(held) <= 2 * schemas._ITEMS_AT_A_TIME
    assert refused.value.error_count() <= schemas._ERRORS_SHOWN + 1


@pytest.mark.parametrize(
    "document",
    [
        {
            **{"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "dataLicense": "CC0-1.0", "name": "doc"},
            **{"creationInfo": {}, "packages": [1] * 20_000},
        },
        {"@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld", "@graph": [1] * 20_000},
    ],
    ids=["2.3", "3.0"],
)
def test_refusing_an_spdx_document_never_holds_an_error_for_each_flaw(held: list[int], document: Any) -> None:
    with pytest.raises(ValidationError) as refused:
        validate_spdx_sbom(document)

    assert max(held) <= schemas._ITEMS_AT_A_TIME
    assert validation_summary(refused.value) == "20000 validation errors"


def test_an_accepted_document_leaves_no_errors_of_the_branch_it_did_not_take(held: list[int]) -> None:
    """A union tries a list against each of its branches, and the first may refuse every item the second takes."""
    licenses = [{"expression": "MIT"}] * 20_000
    component = {"type": "library", "name": "lib", "version": "1", "licenses": licenses}
    document = {"bomFormat": "CycloneDX", "specVersion": "1.4", "version": 1, "components": [component]}

    validate_cyclonedx_sbom(document)

    assert max(held, default=0) <= 4 * schemas._ITEMS_AT_A_TIME


def test_an_spdx_package_is_a_model_only_while_it_is_looked_at() -> None:
    packages = [{"SPDXID": f"SPDXRef-{number}", "name": f"p{number}"} for number in range(500)]
    document = {"spdxVersion": "SPDX-2.3", "SPDXID": "SPDXRef-DOCUMENT", "dataLicense": "CC0-1.0", "name": "doc"}
    document |= {"creationInfo": {}, "documentDescribes": ["SPDXRef-450"], "packages": packages}

    payload, _ = validate_spdx_sbom(document)
    package, _ = _extract_spdx_primary_package(payload)

    assert package is not None and package.name == "p450"
    assert len(payload.packages) == 500
    assert [kept.name for kept in gc.get_objects() if type(kept) is SPDXPackage] == ["p450"]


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
