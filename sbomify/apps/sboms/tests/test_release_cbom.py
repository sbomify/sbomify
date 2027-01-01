"""Merged release-level CBOM: one crypto BOM per release, built from the CBOM
artifacts pinned in the release's slots, gated like the SBOM/VEX downloads."""

from __future__ import annotations

import json

import pytest
from botocore.exceptions import EndpointConnectionError
from django.core.cache import cache
from django.test import Client
from django.urls import reverse

from sbomify.apps.core.models import Component, Product, Release, ReleaseArtifact
from sbomify.apps.sboms.cbom import build_release_cbom
from sbomify.apps.sboms.crypto_inventory import derive_crypto_inventory
from sbomify.apps.sboms.models import SBOM


def _release_with_components(team, *, is_public: bool):
    product = Product.objects.create(name="P", team=team, is_public=is_public)
    release = Release.objects.create(product=product, name="v1")
    c1 = Component.objects.create(name="c1", team=team, visibility=Component.Visibility.PUBLIC)
    c2 = Component.objects.create(name="c2", team=team, visibility=Component.Visibility.PUBLIC)
    return product, release, c1, c2


def _cbom_sbom(component, filename: str) -> SBOM:
    return SBOM.objects.create(
        name=f"cbom-{filename}",
        format="cyclonedx",
        format_version="1.6",
        sbom_filename=filename,
        component=component,
        bom_type=SBOM.BomType.CBOM,
    )


def _doc(ref: str) -> bytes:
    return json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{"type": "cryptographic-asset", "bom-ref": ref, "name": ref.split("/")[-1]}],
        }
    ).encode()


def _mock_s3(mocker, docs_by_filename: dict[str, bytes]):
    s3 = mocker.patch("sbomify.apps.core.object_store.StorageClient")
    s3.return_value.get_sbom_data.side_effect = lambda filename: docs_by_filename[filename]
    return s3


@pytest.mark.django_db
def test_build_release_cbom_merges_slot_documents(sample_team_with_owner_member, mocker):
    team = sample_team_with_owner_member.team
    _product, release, c1, c2 = _release_with_components(team, is_public=True)
    ReleaseArtifact.objects.create(release=release, sbom=_cbom_sbom(c1, "c1.cbom.json"))
    ReleaseArtifact.objects.create(release=release, sbom=_cbom_sbom(c2, "c2.cbom.json"))
    _mock_s3(mocker, {"c1.cbom.json": _doc("crypto/a"), "c2.cbom.json": _doc("crypto/b")})

    merged = build_release_cbom(release)

    assert merged is not None
    assert {c["bom-ref"] for c in merged["components"]} == {"crypto/a", "crypto/b"}


@pytest.mark.django_db
def test_build_release_cbom_unions_shared_dependency_edges(sample_team_with_owner_member, mocker):
    """Two components' CBOMs sharing a source node union their dependsOn targets
    rather than dropping the second edge (which would hide crypto usage)."""
    team = sample_team_with_owner_member.team
    _product, release, c1, c2 = _release_with_components(team, is_public=True)
    ReleaseArtifact.objects.create(release=release, sbom=_cbom_sbom(c1, "a.cbom.json"))
    ReleaseArtifact.objects.create(release=release, sbom=_cbom_sbom(c2, "b.cbom.json"))
    import json as _json

    doc_a = _json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{"bom-ref": "tls-ctx"}, {"bom-ref": "rsa2048"}],
            "dependencies": [{"ref": "tls-ctx", "dependsOn": ["rsa2048"]}],
        }
    ).encode()
    doc_b = _json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{"bom-ref": "tls-ctx"}, {"bom-ref": "ecdsaP256"}],
            "dependencies": [{"ref": "tls-ctx", "dependsOn": ["ecdsaP256"]}],
        }
    ).encode()
    _mock_s3(mocker, {"a.cbom.json": doc_a, "b.cbom.json": doc_b})

    merged = build_release_cbom(release)

    edges = {d["ref"]: sorted(d["dependsOn"]) for d in merged["dependencies"]}
    assert edges == {"tls-ctx": ["ecdsaP256", "rsa2048"]}
    assert {c["bom-ref"] for c in merged["components"]} == {"tls-ctx", "rsa2048", "ecdsaP256"}


@pytest.mark.django_db
def test_build_release_cbom_skips_non_dict_components(sample_team_with_owner_member, mocker):
    """A malformed CBOM with a non-dict component entry is skipped, not appended
    (which would produce an invalid merged CycloneDX document)."""
    import json as _json

    team = sample_team_with_owner_member.team
    _product, release, c1, _c2 = _release_with_components(team, is_public=True)
    ReleaseArtifact.objects.create(release=release, sbom=_cbom_sbom(c1, "a.cbom.json"))
    doc = _json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{"bom-ref": "good"}, "junk", None, 42],
        }
    ).encode()
    _mock_s3(mocker, {"a.cbom.json": doc})

    merged = build_release_cbom(release)
    assert all(isinstance(c, dict) for c in merged["components"])
    assert {c["bom-ref"] for c in merged["components"]} == {"good"}


@pytest.mark.django_db
def test_build_release_cbom_skips_missing_s3_object(sample_team_with_owner_member, mocker):
    """A CBOM whose stored file is lost is skipped, not a 500: asking again does not bring it back."""
    team = sample_team_with_owner_member.team
    _product, release, c1, _c2 = _release_with_components(team, is_public=True)
    ReleaseArtifact.objects.create(release=release, sbom=_cbom_sbom(c1, "gone.cbom.json"))
    _mock_s3(mocker, {"gone.cbom.json": None})

    assert build_release_cbom(release) is None


@pytest.mark.django_db
def test_a_storage_fault_fails_the_cbom_download_instead_of_leaving_a_member_out(sample_team_with_owner_member, mocker):
    team = sample_team_with_owner_member.team
    product, release, c1, c2 = _release_with_components(team, is_public=True)
    latest = Release.get_or_create_latest_release(product)
    for component, filename in ((c1, "a.cbom.json"), (c2, "b.cbom.json")):
        sbom = _cbom_sbom(component, filename)
        for holder in (release, latest):
            ReleaseArtifact.objects.create(release=holder, sbom=sbom)
    documents = {"a.cbom.json": _doc("crypto/a"), "b.cbom.json": _doc("crypto/b")}
    urls = [
        reverse("api-1:download_release_cbom", kwargs={"release_id": release.id}),
        reverse("api-1:download_product_cbom", kwargs={"product_id": product.id}),
    ]
    client = Client(raise_request_exception=False)
    cache.clear()

    def _b_cannot_be_reached(filename):
        if filename == "b.cbom.json":
            raise EndpointConnectionError(endpoint_url="http://storage")
        return documents[filename]

    _mock_s3(mocker, documents).return_value.get_sbom_data.side_effect = _b_cannot_be_reached
    assert [client.get(url).status_code for url in urls] == [500, 500]

    _mock_s3(mocker, documents)
    for response in map(client.get, urls):
        assert {c["bom-ref"] for c in response.json()["components"]} == {"crypto/a", "crypto/b"}


@pytest.mark.django_db
def test_build_release_cbom_tolerates_malformed_dependsOn(sample_team_with_owner_member, mocker):
    """A malformed dependsOn (non-list, or containing non-string entries) is
    coerced to its string targets instead of raising."""
    import json as _json

    team = sample_team_with_owner_member.team
    _product, release, c1, _c2 = _release_with_components(team, is_public=True)
    ReleaseArtifact.objects.create(release=release, sbom=_cbom_sbom(c1, "a.cbom.json"))
    doc = _json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "components": [{"bom-ref": "x"}, {"bom-ref": {"weird": 1}}, {"name": "no-ref"}],
            "dependencies": [
                {"ref": "x", "dependsOn": ["ok", {"nested": 1}, 42, None]},
                {"ref": "y", "dependsOn": "not-a-list"},
                {"ref": 99, "dependsOn": ["ignored"]},
            ],
        }
    ).encode()
    _mock_s3(mocker, {"a.cbom.json": doc})

    merged = build_release_cbom(release)
    edges = {d["ref"]: d["dependsOn"] for d in merged["dependencies"]}
    assert edges == {"x": ["ok"], "y": []}
    # Non-string / missing bom-ref components are kept without raising on the set key.
    assert len(merged["components"]) == 3
    assert all(isinstance(c, dict) for c in merged["components"])


@pytest.mark.django_db
def test_build_release_cbom_none_without_slot(sample_team_with_owner_member):
    team = sample_team_with_owner_member.team
    _product, release, _c1, _c2 = _release_with_components(team, is_public=True)
    assert build_release_cbom(release) is None


@pytest.mark.django_db
def test_download_release_cbom_public_returns_attachment(sample_team_with_owner_member, mocker):
    team = sample_team_with_owner_member.team
    _product, release, c1, _c2 = _release_with_components(team, is_public=True)
    ReleaseArtifact.objects.create(release=release, sbom=_cbom_sbom(c1, "c1.cbom.json"))
    _mock_s3(mocker, {"c1.cbom.json": _doc("crypto/a")})
    cache.clear()

    resp = Client().get(reverse("api-1:download_release_cbom", kwargs={"release_id": release.id}))

    assert resp.status_code == 200
    assert "attachment" in resp["Content-Disposition"]
    assert resp["Content-Disposition"].rstrip('"').endswith(".cbom.cdx.json")


@pytest.mark.django_db
def test_download_release_cbom_404_when_absent(sample_team_with_owner_member):
    team = sample_team_with_owner_member.team
    _product, release, _c1, _c2 = _release_with_components(team, is_public=True)
    cache.clear()
    resp = Client().get(reverse("api-1:download_release_cbom", kwargs={"release_id": release.id}))
    assert resp.status_code == 404


@pytest.mark.django_db
def test_download_release_cbom_private_requires_auth(sample_team_with_owner_member):
    team = sample_team_with_owner_member.team
    _product, release, _c1, _c2 = _release_with_components(team, is_public=False)
    resp = Client().get(reverse("api-1:download_release_cbom", kwargs={"release_id": release.id}))
    assert resp.status_code == 403


def _product_with_cbom_component(team, *, is_public: bool):
    """A product whose component carries a CBOM, linked so the rolling latest
    release picks the artifact up when the download endpoint resolves it."""
    product = Product.objects.create(name="P", team=team, is_public=is_public)
    component = Component.objects.create(name="c1", team=team, visibility=Component.Visibility.PUBLIC)
    product.components.add(component)
    sbom = _cbom_sbom(component, "c1.cbom.json")
    return product, sbom


@pytest.mark.django_db
def test_download_product_cbom_public_returns_attachment(sample_team_with_owner_member, mocker):
    team = sample_team_with_owner_member.team
    product, _sbom = _product_with_cbom_component(team, is_public=True)
    _mock_s3(mocker, {"c1.cbom.json": _doc("crypto/a")})
    cache.clear()

    resp = Client().get(reverse("api-1:download_product_cbom", kwargs={"product_id": product.id}))

    assert resp.status_code == 200
    assert "attachment" in resp["Content-Disposition"]
    assert resp["Content-Disposition"].rstrip('"').endswith(".cbom.cdx.json")


@pytest.mark.django_db
def test_download_product_cbom_404_when_absent(sample_team_with_owner_member):
    team = sample_team_with_owner_member.team
    product = Product.objects.create(name="P", team=team, is_public=True)
    cache.clear()
    resp = Client().get(reverse("api-1:download_product_cbom", kwargs={"product_id": product.id}))
    assert resp.status_code == 404


@pytest.mark.django_db
def test_download_product_cbom_private_requires_auth(sample_team_with_owner_member):
    team = sample_team_with_owner_member.team
    product, _sbom = _product_with_cbom_component(team, is_public=False)
    resp = Client().get(reverse("api-1:download_product_cbom", kwargs={"product_id": product.id}))
    assert resp.status_code == 403


@pytest.mark.django_db
def test_download_product_cbom_rejects_unknown_version(sample_team_with_owner_member):
    team = sample_team_with_owner_member.team
    product, _sbom = _product_with_cbom_component(team, is_public=True)
    resp = Client().get(
        reverse("api-1:download_product_cbom", kwargs={"product_id": product.id}),
        {"version": "2.0"},
    )
    assert resp.status_code == 400


def _lineage_docs() -> dict[str, bytes]:
    legacy = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "components": [
            {
                "type": "crypto-asset",
                "bom-ref": "legacy/aes",
                "name": "AES",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {
                        "variant": "AES-128-GCM",
                        "implementationLevel": "softwarePlainRam",
                        "certificationLevel": "none",
                    },
                    "classicalSecurityLevel": 128,
                    "nistQuantumSecurityLevel": 1,
                },
            },
            {
                "type": "crypto-asset",
                "bom-ref": "legacy/keystore",
                "name": "app-keystore",
                "cryptoProperties": {"assetType": "relatedCryptoMaterial"},
            },
        ],
    }
    modern = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "components": [
            {
                "type": "cryptographic-asset",
                "bom-ref": "modern/ecdsa",
                "name": "ECDSA-P384",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": {"algorithmFamily": "ECDSA", "ellipticCurve": "nist/P-384"},
                },
            }
        ],
    }
    return {"legacy.cbom.json": json.dumps(legacy).encode(), "modern.cbom.json": json.dumps(modern).encode()}


@pytest.mark.django_db
def test_build_release_cbom_normalizes_lineages_for_1_6(sample_team_with_owner_member, mocker):
    """Legacy spellings lift to the 1.6 shape; 1.7-only vocabulary down-converts or drops."""
    team = sample_team_with_owner_member.team
    _product, release, c1, c2 = _release_with_components(team, is_public=True)
    ReleaseArtifact.objects.create(release=release, sbom=_cbom_sbom(c1, "legacy.cbom.json"))
    ReleaseArtifact.objects.create(release=release, sbom=_cbom_sbom(c2, "modern.cbom.json"))
    _mock_s3(mocker, _lineage_docs())

    merged = build_release_cbom(release)

    assert merged is not None and merged["specVersion"] == "1.6"
    by_ref = {c["bom-ref"]: c for c in merged["components"]}
    aes = by_ref["legacy/aes"]
    assert aes["type"] == "cryptographic-asset"  # legacy type lifted
    algo = aes["cryptoProperties"]["algorithmProperties"]
    assert algo["parameterSetIdentifier"] == "AES-128-GCM"  # variant renamed
    assert algo["executionEnvironment"] == "software-plain-ram"  # legacy camelCase re-cased to the spec enum
    assert algo["certificationLevel"] == ["none"]  # bare string -> array
    assert algo["classicalSecurityLevel"] == 128  # root levels moved inside
    assert "classicalSecurityLevel" not in aes["cryptoProperties"]
    assert by_ref["legacy/keystore"]["cryptoProperties"]["assetType"] == "related-crypto-material"
    ecdsa_algo = by_ref["modern/ecdsa"]["cryptoProperties"]["algorithmProperties"]
    assert ecdsa_algo["curve"] == "nist/P-384"  # ellipticCurve down-converted
    assert "algorithmFamily" not in ecdsa_algo  # no 1.6 home -> dropped with log
    from sbomify.apps.sboms.apis import validate_cyclonedx_sbom

    assert validate_cyclonedx_sbom(merged)[1] == "1.6"  # the whole document schema-validates


@pytest.mark.django_db
def test_build_release_cbom_1_7_keeps_registry_vocabulary(sample_team_with_owner_member, mocker):
    team = sample_team_with_owner_member.team
    _product, release, c1, c2 = _release_with_components(team, is_public=True)
    ReleaseArtifact.objects.create(release=release, sbom=_cbom_sbom(c1, "legacy.cbom.json"))
    ReleaseArtifact.objects.create(release=release, sbom=_cbom_sbom(c2, "modern.cbom.json"))
    _mock_s3(mocker, _lineage_docs())

    merged = build_release_cbom(release, spec_version="1.7")

    assert merged is not None and merged["specVersion"] == "1.7"
    by_ref = {c["bom-ref"]: c for c in merged["components"]}
    ecdsa_algo = by_ref["modern/ecdsa"]["cryptoProperties"]["algorithmProperties"]
    assert ecdsa_algo["algorithmFamily"] == "ECDSA"  # kept for native 1.7
    assert ecdsa_algo["ellipticCurve"] == "nist/P-384"
    # legacy lifting happens for every target version
    assert by_ref["legacy/aes"]["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"] == "AES-128-GCM"
    from sbomify.apps.sboms.apis import validate_cyclonedx_sbom

    assert validate_cyclonedx_sbom(merged)[1] == "1.7"  # the whole document schema-validates


@pytest.mark.django_db
def test_download_release_cbom_version_param(sample_team_with_owner_member, mocker):
    team = sample_team_with_owner_member.team
    _product, release, c1, _c2 = _release_with_components(team, is_public=True)
    ReleaseArtifact.objects.create(release=release, sbom=_cbom_sbom(c1, "modern.cbom.json"))
    _mock_s3(mocker, _lineage_docs())
    cache.clear()
    url = reverse("api-1:download_release_cbom", kwargs={"release_id": release.id})

    default = Client().get(url)
    assert default.status_code == 200
    assert json.loads(default.content)["specVersion"] == "1.6"

    native = Client().get(url + "?version=1.7")
    assert native.status_code == 200
    assert json.loads(native.content)["specVersion"] == "1.7"

    assert Client().get(url + "?version=2.0").status_code == 400


@pytest.mark.django_db
def test_build_release_cbom_lifts_metadata_component_asset(sample_team_with_owner_member, mocker):
    """A pure CBOM whose sole crypto asset lives in metadata.component must
    contribute it to the merged deliverable, mirroring derive_crypto_inventory."""
    team = sample_team_with_owner_member.team
    _product, release, c1, _c2 = _release_with_components(team, is_public=True)
    ReleaseArtifact.objects.create(release=release, sbom=_cbom_sbom(c1, "meta-only.cbom.json"))
    doc = json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "metadata": {
                "component": {
                    "type": "cryptographic-asset",
                    "bom-ref": "crypto/meta-asset",
                    "name": "meta-asset",
                    "cryptoProperties": {"assetType": "algorithm"},
                }
            },
            "components": [],
        }
    ).encode()
    _mock_s3(mocker, {"meta-only.cbom.json": doc})

    merged = build_release_cbom(release)

    assert merged is not None
    assert {c["bom-ref"] for c in merged["components"]} == {"crypto/meta-asset"}


@pytest.mark.django_db
def test_a_bom_ref_two_cboms_use_for_different_assets_keeps_both(sample_team_with_owner_member, mocker):
    """Generators that number their refs give two documents the same ones."""
    from sbomify.apps.sboms.apis import validate_cyclonedx_sbom

    def asset(ref: str, name: str, crypto: dict, line: int) -> dict:
        evidence = {"occurrences": [{"location": "main.c", "line": line}]}
        return {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": name,
            "cryptoProperties": crypto,
            "evidence": evidence,
        }

    def cbom(app: str, algorithm: str, line: int) -> bytes:
        certificate = {"assetType": "certificate", "certificateProperties": {"signatureAlgorithmRef": "2"}}
        suites = [{"name": "TLS_SUITE", "algorithms": ["2", "sha"]}]
        protocol = {"assetType": "protocol", "protocolProperties": {"cipherSuites": suites, "cryptoRefArray": ["3"]}}
        return json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.6",
                "metadata": {"component": {"type": "application", "bom-ref": "1", "name": app}},
                "components": [
                    asset("2", algorithm, {"assetType": "algorithm"}, line),
                    asset("3", "certificate", certificate, line),
                    asset("4", "TLS", protocol, line),
                    asset("sha", "SHA-256", {"assetType": "algorithm"}, line),
                ],
                "dependencies": [{"ref": "1", "dependsOn": ["2", "sha"], "provides": ["4"]}],
            }
        ).encode()

    _product, release, c1, c2 = _release_with_components(sample_team_with_owner_member.team, is_public=True)
    sboms = [_cbom_sbom(c1, "a.json"), _cbom_sbom(c2, "b.json")]
    for sbom in sboms:
        ReleaseArtifact.objects.create(release=release, sbom=sbom)
    _mock_s3(mocker, {"a.json": cbom("first", "RSA-2048", 1), "b.json": cbom("second", "AES-256", 2)})

    merged = build_release_cbom(release)

    assert validate_cyclonedx_sbom(merged)[1] == "1.6"
    by_ref = {component["bom-ref"]: component for component in merged["components"]}
    assert set(by_ref) in [{"2", "3", "4", "sha", *(f"{later.id}:{ref}" for ref in "234")} for later in sboms]
    assert len(merged["components"]) == 7
    # What was built on the clashing algorithm is kept apart too, though both documents spell it the same.
    algorithms = {}
    for application in merged["dependencies"]:
        algorithm, sha = application["dependsOn"]
        protocol = by_ref[application["provides"][0]]["cryptoProperties"]["protocolProperties"]
        certificate = by_ref[protocol["cryptoRefArray"][0]]["cryptoProperties"]["certificateProperties"]
        assert protocol["cipherSuites"][0]["algorithms"] == [algorithm, sha]
        assert (certificate["signatureAlgorithmRef"], sha) == (algorithm, "sha")
        algorithms[application["ref"]] = by_ref[algorithm]["name"]
    assert sorted(algorithms.values()) == ["AES-256", "RSA-2048"]


def _merge(team, mocker, documents: list[dict], spec_version: str = "1.6") -> tuple[dict, list[str]]:
    """The CBOM of a release that pins ``documents``, checked against its schema, and the assets in it."""
    from sbomify.apps.sboms.apis import validate_cyclonedx_sbom

    release = Release.objects.create(product=Product.objects.create(name="P", team=team, is_public=True), name="v1")
    for number, document in enumerate(documents):
        component = Component.objects.create(name=f"c{number}", team=team, visibility=Component.Visibility.PUBLIC)
        ReleaseArtifact.objects.create(release=release, sbom=_cbom_sbom(component, f"{number}.json"))
    stored = {
        f"{number}.json": json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", **document}).encode()
        for number, document in enumerate(documents)
    }
    _mock_s3(mocker, stored)

    merged = build_release_cbom(release, spec_version)

    assert validate_cyclonedx_sbom(merged)[1] == spec_version
    return merged, sorted(asset.name for asset in derive_crypto_inventory(merged).assets)


@pytest.mark.django_db
def test_what_two_cboms_nest_in_one_library_is_all_kept(sample_team_with_owner_member, mocker):
    openssl = "pkg:generic/openssl@3.0"

    def asset(ref: str, name: str, line: int, **more: object) -> dict:
        return {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": name,
            "cryptoProperties": {"assetType": "algorithm"},
            "evidence": {"occurrences": [{"location": "main.c", "line": line}]},
            **more,
        }

    def cbom(*assets: dict) -> dict:
        library = {"type": "library", "bom-ref": openssl, "name": "openssl", "purl": openssl, "components": [*assets]}
        return {
            "components": [library],
            "dependencies": [{"ref": openssl, "dependsOn": [asset["bom-ref"] for asset in assets]}],
        }

    # Both know "aes", found in different places, and the second adds to it. Both number another asset "1".
    first = cbom(asset("aes", "AES-256", 1), asset("1", "SHA-256", 1))
    second = cbom(asset("aes", "AES-256", 2, components=[asset("gcm", "GCM", 2)]), asset("1", "RSA-1024", 2))

    merged, assets = _merge(sample_team_with_owner_member.team, mocker, [first, second])

    assert assets == ["AES-256", "GCM", "RSA-1024", "SHA-256"]
    assert [component["bom-ref"] for component in merged["components"]] == [openssl]
    refs = {asset.bom_ref for asset in derive_crypto_inventory(merged).assets}
    assert len(refs) == 4
    assert set(merged["dependencies"][0]["dependsOn"]) == refs - {"gcm"}


@pytest.mark.django_db
@pytest.mark.parametrize("spec_version", ["1.6", "1.7"])
def test_an_asset_nested_in_what_a_cbom_describes_is_kept(sample_team_with_owner_member, mocker, spec_version):
    nested = {
        "type": "crypto-asset",
        "bom-ref": "aes",
        "name": "AES-256",
        "cryptoProperties": {"assetType": "algorithm"},
    }
    described = {"type": "application", "bom-ref": "app", "name": "app", "components": [nested]}
    listed = {**nested, "bom-ref": "rsa", "name": "RSA-1024"}

    merged, assets = _merge(
        sample_team_with_owner_member.team,
        mocker,
        [{"metadata": {"component": described}}, {"components": [listed]}],
        spec_version,
    )

    assert assets == ["AES-256", "RSA-1024"]
    assert sorted(component["bom-ref"] for component in merged["components"]) == ["app", "rsa"]
