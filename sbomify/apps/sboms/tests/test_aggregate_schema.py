"""Every aggregate format and version on offer validates against the schema file vendored for it."""

import json

import jsonschema
import pytest
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

from sbomify.apps.core.models import Component, Product, Release, ReleaseArtifact
from sbomify.apps.core.tests.s3_fixtures import s3_sboms_mock  # noqa: F401
from sbomify.apps.core.tests.shared_fixtures import team_with_business_plan  # noqa: F401
from sbomify.apps.sboms.builders import get_supported_output_formats
from sbomify.apps.sboms.models import SBOM, ProductLink
from sbomify.apps.sboms.spdx3_validation import SCHEMA_DIR, spdx3_schema_errors
from sbomify.apps.sboms.utils import get_release_sbom_package

DRAFT7_SCHEMAS = {
    ("cyclonedx", "1.6"): "cdx_bom-1.6.schema.json",
    ("cyclonedx", "1.7"): "cdx_bom-1.7.schema.json",
    ("spdx", "2.3"): "spdx_2.3-schema.json",
}


def _spdx2(name: str, **document) -> dict:
    return {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": name,
        "packages": [
            {
                "SPDXID": "SPDXRef-Root",
                "name": name,
                "versionInfo": "1.0",
                "supplier": "Organization: Example",
                "downloadLocation": "NOASSERTION",
            }
        ],
        **document,
    }


def _spdx3(name: str) -> dict:
    root = f"https://example.com/{name}#root"
    return {
        "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
        "@graph": [
            {"type": "software_Package", "spdxId": root, "name": name, "software_packageVersion": "1.0"},
            {"type": "SpdxDocument", "spdxId": f"https://example.com/{name}", "rootElement": [root]},
        ],
    }


# One member per way a builder can link one: with and without a primary component, by the
# format's own document reference, and by a stub package where that reference cannot be made.
MEMBERS = {
    "cdx": {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": {
            "supplier": {"name": "Example"},
            "component": {"name": "cdx", "type": "library", "version": "1.0"},
        },
    },
    "cdx-without-primary": {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []},
    "spdx2-linked": _spdx2("spdx2-linked", documentNamespace="https://example.com/spdx2-linked"),
    "spdx2-stub": _spdx2("spdx2-stub"),
    "spdx3-linked": _spdx3("spdx3-linked"),
    "spdx3-stub": _spdx3("spdx3-stub"),
}


@pytest.mark.django_db
@pytest.mark.parametrize("members", [MEMBERS, {}], ids=["every-kind-of-member", "no-members"])
@pytest.mark.parametrize(
    ("output_format", "version"),
    [(name, version) for name, versions in get_supported_output_formats().items() for version in versions],
)
def test_the_aggregate_validates_against_the_vendored_schema(
    output_format, version, members, tmp_path, team_with_business_plan, s3_sboms_mock  # noqa: F811
):
    team = team_with_business_plan
    product = Product.objects.create(name="Product", team=team, is_public=True)
    for link_type in ProductLink.LinkType.values:
        ProductLink.objects.create(
            product=product, team=team, link_type=link_type, title=link_type, url=f"https://example.com/{link_type}"
        )
    release = Release.objects.create(product=product, name="v1.0.0")
    for number, (name, document) in enumerate(members.items()):
        s3_sboms_mock.uploaded_files[f"{name}.json"] = json.dumps(document).encode()
        component = Component.objects.create(
            name=name, team=team, visibility=Component.Visibility.PUBLIC, component_type=Component.ComponentType.BOM
        )
        sbom = SBOM.objects.create(
            name=name,
            component=component,
            format="cyclonedx" if name.startswith("cdx") else "spdx",
            sbom_filename=f"{name}.json",
            sha256_hash=None if name == "spdx3-stub" else f"{number:064x}",
        )
        ReleaseArtifact.objects.create(release=release, sbom=sbom)

    path = get_release_sbom_package(release, tmp_path, output_format=output_format, version=version)
    aggregate = json.loads(path.read_bytes())

    if (output_format, version) == ("spdx", "3.0"):
        assert spdx3_schema_errors(aggregate, "3.0.1") == []
        return
    schema = json.loads((SCHEMA_DIR / DRAFT7_SCHEMAS[output_format, version]).read_text())
    # The CycloneDX schemas refer out to licence and signature schemas no aggregate uses.
    registry = Registry(retrieve=lambda uri: Resource(contents={}, specification=DRAFT7))
    jsonschema.Draft7Validator(schema, registry=registry).validate(aggregate)
