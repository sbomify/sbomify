"""A release aggregate reads a few fields of each member. It reads them once, and gets the same document."""

import copy
import hashlib
import json
import random
from pathlib import Path
from unittest.mock import Mock

import pytest
from django.core.cache import cache
from django.db import connection
from django.test.utils import CaptureQueriesContext

from sbomify.apps.core.models import Component, Product, Release, ReleaseArtifact
from sbomify.apps.core.tests.s3_fixtures import s3_sboms_mock  # noqa: F401
from sbomify.apps.core.tests.shared_fixtures import team_with_business_plan  # noqa: F401
from sbomify.apps.sboms import builders
from sbomify.apps.sboms.models import SBOM
from sbomify.apps.sboms.schemas import validate_cyclonedx_sbom, validate_spdx_sbom
from sbomify.apps.sboms.utils import get_release_sbom_package, get_sbom_data

TEST_DATA_DIR = Path(__file__).parent / "test_data"
OUTPUTS = [("cyclonedx", "1.6"), ("cyclonedx", "1.7"), ("spdx", "2.3"), ("spdx", "3.0")]
LISTS = ("components", "packages", "relationships", "@graph", "elements")
CDX = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.6",
    "metadata": {"component": {"type": "firmware", "name": "board", "version": "1"}, "supplier": {"name": "ACME"}},
    "components": [{"type": "library", "name": "lib"}],
}


@pytest.fixture(autouse=True)
def _own_cache():
    cache.clear()
    yield
    cache.clear()


@pytest.fixture
def same_every_time(monkeypatch):
    """Leave out what differs between two builds of one release: ids, times and signed links."""
    monkeypatch.setattr(builders, "uuid4", lambda: "00000000-0000-4000-8000-000000000000")
    monkeypatch.setattr(builders.timezone, "now", lambda now=builders.timezone.now(): now)
    monkeypatch.setattr(
        "sbomify.apps.sboms.utils.get_download_url_for_sbom", lambda sbom, user, base: f"https://example.com/{sbom.id}"
    )


def _digest(document: dict) -> str:
    return hashlib.sha256(json.dumps(document).encode()).hexdigest()


def _spdx2(name: str, depends_on: list[str], describes: str = "documentDescribes") -> dict:
    root = f"SPDXRef-{name}"
    document = {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": name,
        "documentNamespace": f"https://example.com/{name}",
        "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: test"]},
        "packages": [
            {"SPDXID": f"SPDXRef-{package}", "name": package, "versionInfo": "2", "downloadLocation": "NOASSERTION"}
            for package in ("first", name)
        ],
        "externalDocumentRefs": [
            {
                "externalDocumentId": f"DocumentRef-{number}",
                "spdxDocument": "https://example.com/other",
                "checksum": {"algorithm": "SHA256", "checksumValue": digest},
            }
            for number, digest in enumerate(depends_on)
        ],
        "relationships": [
            {
                "spdxElementId": root,
                "relationshipType": "DEPENDS_ON",
                "relatedSpdxElement": f"DocumentRef-{number}:SPDXRef-{part}",
            }
            for number in range(len(depends_on))
            for part in ("a", "b")
        ],
    }
    if describes == "documentDescribes":
        document["documentDescribes"] = [root]
    else:
        document["relationships"].append(
            {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": root}
        )
    return document


def _spdx3(name: str, depends_on: dict[str, str], *, declares_root: bool = True) -> dict:
    root = f"https://example.com/{name}#root"
    return {
        "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
        "@graph": [
            {"type": "CreationInfo", "@id": "_:c", "specVersion": "3.0.1", "created": "2026-01-01T00:00:00Z"},
            {"type": "software_Package", "spdxId": f"https://example.com/{name}#first", "name": "first"},
            {"type": "software_Package", "spdxId": root, "name": name, "software_packageVersion": "3"},
            {
                "type": "Relationship",
                "spdxId": f"https://example.com/{name}#uses",
                "relationshipType": "dependsOn",
                "from": root,
                "to": ["https://example.com/nowhere", *depends_on],
            },
            {
                "type": "SpdxDocument",
                "spdxId": f"https://example.com/{name}",
                "rootElement": [root] if declares_root else [],
                "import": [
                    {"externalSpdxId": uri, "verifiedUsing": [{"algorithm": "sha256", "hashValue": digest}]}
                    for uri, digest in depends_on.items()
                ],
            },
        ],
    }


def _accepted(document: dict) -> bool:
    """Whether an upload would take it, and so a release could hold it."""
    try:
        (validate_cyclonedx_sbom if document.get("bomFormat") == "CycloneDX" else validate_spdx_sbom)(document)
    except ValueError:
        return False
    return True


def _corpus() -> list[dict]:
    """Every BOM fixture with its long lists cut, variants of each that an upload takes, and members that depend on
    one another."""
    rng = random.Random(3)
    documents = []
    for path in sorted(TEST_DATA_DIR.glob("*.json")):
        document = json.loads(path.read_text())
        for key in LISTS:
            if len(document.get(key) or []) > 12:
                document[key] = document[key][:6] + document[key][-6:]
        documents.append(document)
        for _ in range(12):
            variant = copy.deepcopy(document)
            for _ in range(2):
                entries = variant.get(rng.choice(LISTS))
                container = rng.choice(
                    [variant, variant.get("metadata"), *(entries if isinstance(entries, list) else [])]
                )
                if not isinstance(container, dict) or not container:
                    continue
                key = rng.choice(list(container))
                if rng.random() < 0.5:
                    del container[key]
                else:
                    container[key] = rng.choice([None, "x", "", [], {}, 1, ["x"], {"name": "x"}])
            if _accepted(variant):
                documents.append(variant)

    first = _spdx2("one", [])
    second = _spdx2("two", [_digest(first), "f" * 64], describes="relationship")
    documents += [first, second, _spdx2("three", [_digest(second), _digest(first)])]
    first3 = _spdx3("four", {})
    second3 = _spdx3("five", {"https://example.com/four#root": _digest(first3)}, declares_root=False)
    documents += [first3, second3]
    documents.append(_spdx3("six", {"https://example.com/x": _digest(second3), "https://example.com/y": "f" * 64}))
    return documents


def _release(team, s3, documents: list[dict], *, name: str = "v1") -> Release:
    """A release of a private product holding these documents, on public, gated and private components."""
    product = Product.objects.create(name=f"Firmware {name}", team=team)
    release = Release.objects.create(product=product, name=name)
    visibilities = list(Component.Visibility)
    for number, document in enumerate(documents):
        component = Component.objects.create(
            name=f"{name}-{number}", team=team, visibility=visibilities[number % len(visibilities)]
        )
        body = json.dumps(document).encode()
        filename = f"{_digest(document)}.json"
        s3.uploaded_files[filename] = body
        sbom = SBOM.objects.create(
            name=component.name,
            version="1",
            component=component,
            format="cyclonedx" if "bomFormat" in document else "spdx",
            sbom_filename=filename,
            sha256_hash=_digest(document),
        )
        ReleaseArtifact.objects.create(release=release, sbom=sbom)
    return release


def _build(release: Release, folder: Path, output: tuple[str, str]) -> bytes:
    output_format, version = output
    return get_release_sbom_package(release, folder, output_format=output_format, version=version).read_bytes()


@pytest.mark.django_db
def test_an_aggregate_is_the_same_from_outlines_as_from_whole_documents(
    tmp_path,
    team_with_business_plan,
    s3_sboms_mock,
    same_every_time,
    monkeypatch,  # noqa: F811
):
    documents = _corpus()
    release = _release(team_with_business_plan, s3_sboms_mock, documents)
    outlined = [builders.member_outline(document) for document in documents]
    assert sum(outline is not None for outline in outlined) > 50

    with monkeypatch.context() as whole:
        whole.setattr(builders, "member_outline", lambda document: None)
        expected = {output: _build(release, tmp_path, output) for output in OUTPUTS}

    first = {output: _build(release, tmp_path, output) for output in OUTPUTS}
    again = {output: _build(release, tmp_path, output) for output in OUTPUTS}

    assert expected == first == again
    assert expected["spdx", "2.3"].count(b"DEPENDS_ON") == 3
    assert expected["spdx", "3.0"].count(b'"relationshipType": "dependsOn"') == 2


@pytest.mark.django_db
def test_a_member_is_fetched_and_parsed_once_for_every_build_of_every_release(
    tmp_path,
    team_with_business_plan,
    s3_sboms_mock,
    monkeypatch,  # noqa: F811
):
    documents = [_spdx2("one", []), _spdx3("two", {}), {**CDX, "serialNumber": "urn:uuid:1"}]
    release = _release(team_with_business_plan, s3_sboms_mock, documents)
    texts = {json.dumps(document).encode() for document in documents}
    parsed = []
    loads = json.loads
    monkeypatch.setattr(
        json, "loads", lambda text, **options: (text in texts and parsed.append(text)) or loads(text, **options)
    )

    _build(release, tmp_path, ("cyclonedx", "1.6"))
    assert (len(s3_sboms_mock.get_calls), len(parsed)) == (3, 3)

    s3_sboms_mock.get_calls.clear()
    parsed.clear()
    for output in OUTPUTS:
        _build(release, tmp_path, output)
    assert (s3_sboms_mock.get_calls, parsed) == ([], [])


@pytest.mark.django_db
@pytest.mark.parametrize("output", OUTPUTS, ids="-".join)
def test_a_build_asks_the_database_the_same_for_two_members_as_for_ten(
    tmp_path,
    team_with_business_plan,
    s3_sboms_mock,
    output,  # noqa: F811
):
    def queries(count: int) -> int:
        documents = [{**CDX, "version": number} for number in range(count)]
        release = _release(team_with_business_plan, s3_sboms_mock, documents, name=f"v{count}")
        with CaptureQueriesContext(connection) as captured:
            _build(Release.objects.get(id=release.id), tmp_path, output)
        return len(captured)

    assert queries(2) == queries(10)


@pytest.mark.django_db
def test_a_build_makes_two_calls_to_the_cache_however_many_members_it_reads(
    tmp_path,
    team_with_business_plan,  # noqa: F811
    s3_sboms_mock,  # noqa: F811
    monkeypatch,
):
    """Each one waits for its own timeout while the cache cannot be reached."""
    release = _release(team_with_business_plan, s3_sboms_mock, [{**CDX, "version": number} for number in range(5)])
    calls = Mock(wraps=cache)
    monkeypatch.setattr(builders, "cache", calls)

    _build(release, tmp_path, ("cyclonedx", "1.6"))

    assert [name for name, *_ in calls.method_calls] == ["get_many", "set_many"]
    assert len(calls.set_many.call_args.args[0]) == 5


@pytest.mark.django_db
def test_an_outline_that_is_large_or_not_named_by_its_content_is_not_cached(
    tmp_path,
    team_with_business_plan,
    s3_sboms_mock,  # noqa: F811
):
    large = copy.deepcopy(CDX)
    large["metadata"]["component"]["name"] = "9" * 20_000
    release = _release(team_with_business_plan, s3_sboms_mock, [large, CDX])
    named = SBOM.objects.get(sha256_hash=_digest(CDX))
    s3_sboms_mock.uploaded_files["replaceable.json"] = s3_sboms_mock.uploaded_files[named.sbom_filename]
    SBOM.objects.filter(id=named.id).update(sbom_filename="replaceable.json")

    for _ in range(2):
        s3_sboms_mock.get_calls.clear()
        built = _build(release, tmp_path, ("cyclonedx", "1.6"))
        assert len(s3_sboms_mock.get_calls) == 2
        assert b"9" * 20_000 in built and b"board" in built


@pytest.mark.django_db
@pytest.mark.parametrize("output", OUTPUTS, ids="-".join)
def test_a_member_whose_metadata_is_null_is_read_as_one_without_any(
    tmp_path,
    team_with_business_plan,
    s3_sboms_mock,
    same_every_time,
    output,  # noqa: F811
):
    without = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}
    null = {**without, "metadata": None}
    assert _accepted(null)
    release = _release(team_with_business_plan, s3_sboms_mock, [CDX, null])

    built = _build(release, tmp_path, output)
    member = SBOM.objects.get(sha256_hash=_digest(null))
    s3_sboms_mock.uploaded_files[member.sbom_filename] = json.dumps(without).encode()
    cache.clear()

    assert b"board" in built
    assert built == _build(release, tmp_path, output)


@pytest.mark.django_db
@pytest.mark.parametrize("encoding", ["utf-8-sig", "utf-16"])
def test_a_member_is_read_in_every_encoding_an_upload_takes(
    tmp_path,
    team_with_business_plan,
    s3_sboms_mock,
    encoding,  # noqa: F811
):
    release = _release(team_with_business_plan, s3_sboms_mock, [CDX])
    member = SBOM.objects.get(sha256_hash=_digest(CDX))
    s3_sboms_mock.uploaded_files[member.sbom_filename] = json.dumps(CDX).encode(encoding)

    assert b"board" in _build(release, tmp_path, ("cyclonedx", "1.6"))
    assert get_sbom_data(member.id)[1] == CDX
