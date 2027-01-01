"""How an aggregate links its SPDX members. A member document is untrusted input, so every odd shape has an answer."""

from types import SimpleNamespace

import pytest

from sbomify.apps.sboms.utils import (
    spdx2_inbound_member_dependencies,
    spdx2_member_link,
    spdx3_inbound_member_dependency_uris,
    spdx3_member_import,
)

OWN, FIRST, SECOND, UNKNOWN = ("a" * 64, "b" * 64, "c" * 64, "d" * 64)
NAMESPACE = "https://example.com/spdx/member"
ROOT = "https://example.com/spdx3/root"
CONTEXT = "https://spdx.org/rdf/3.0.1/spdx-context.jsonld"


def _row(digest: object = OWN) -> SimpleNamespace:
    return SimpleNamespace(sha256_hash=digest)


def _spdx2(**fields: object) -> dict:
    return {"spdxVersion": "SPDX-2.3", "documentNamespace": NAMESPACE, **fields}


def _describes(element: object, kind: str = "DESCRIBES", source: str = "SPDXRef-DOCUMENT") -> dict:
    return {"spdxElementId": source, "relationshipType": kind, "relatedSpdxElement": element}


class TestSpdx2MemberLink:
    def test_the_link_carries_the_namespace_and_the_digest(self):
        document = _spdx2(documentDescribes=["SPDXRef-App", "SPDXRef-Other"])

        external, element = spdx2_member_link(_row(), document, "DocumentRef-4")

        assert external == {
            "externalDocumentId": "DocumentRef-4",
            "spdxDocument": NAMESPACE,
            "checksum": {"algorithm": "SHA256", "checksumValue": OWN},
        }
        assert element == "DocumentRef-4:SPDXRef-App"

    @pytest.mark.parametrize(
        ("row", "document"),
        [
            pytest.param(_row(), _spdx2(spdxVersion="SPDX-3.0"), id="another SPDX line"),
            pytest.param(_row(), {"bomFormat": "CycloneDX"}, id="not SPDX"),
            pytest.param(_row(), _spdx2(documentNamespace=""), id="empty namespace"),
            pytest.param(_row(), _spdx2(documentNamespace=["x"]), id="namespace is a list"),
            pytest.param(_row(None), _spdx2(), id="no digest"),
            pytest.param(_row("a" * 40), _spdx2(), id="digest of another length"),
            pytest.param(_row("A" * 64), _spdx2(), id="digest in capitals"),
            pytest.param(_row(OWN + "\n"), _spdx2(), id="digest with a line break"),
            pytest.param(SimpleNamespace(), _spdx2(), id="row without a digest field"),
        ],
    )
    def test_a_member_that_cannot_be_checked_is_not_linked(self, row, document):
        assert spdx2_member_link(row, document, "DocumentRef-1") is None

    @pytest.mark.parametrize(
        ("fields", "expected"),
        [
            pytest.param({"relationships": [_describes("SPDXRef-App")]}, "SPDXRef-App", id="from a relationship"),
            pytest.param(
                {"documentDescribes": ["Other:SPDXRef-X"], "relationships": [_describes("SPDXRef-App")]},
                "SPDXRef-App",
                id="a reference to elsewhere is passed over",
            ),
            pytest.param(
                {
                    "relationships": [
                        "text",
                        _describes(None),
                        _describes("SPDXRef-A b"),
                        _describes("SPDXRef-App"),
                        _describes("SPDXRef-Other"),
                    ]
                },
                "SPDXRef-App",
                id="the first usable relationship counts",
            ),
            pytest.param(
                {"relationships": [_describes("SPDXRef-X", "CONTAINS"), _describes("SPDXRef-Y", source="SPDXRef-Z")]},
                "SPDXRef-DOCUMENT",
                id="other relationships do not count",
            ),
            pytest.param({"documentDescribes": [], "relationships": {}}, "SPDXRef-DOCUMENT", id="nothing usable"),
            pytest.param({"documentDescribes": [{"id": 1}]}, "SPDXRef-DOCUMENT", id="not a text"),
        ],
    )
    def test_the_described_element_is_always_a_valid_local_id(self, fields, expected):
        _, element = spdx2_member_link(_row(), _spdx2(**fields), "DocumentRef-1")

        assert element == f"DocumentRef-1:{expected}"


def _document_ref(ref_id: object, digest: object, algorithm: str = "SHA256") -> dict:
    return {"externalDocumentId": ref_id, "checksum": {"algorithm": algorithm, "checksumValue": digest}}


def _depends(element: object, kind: str = "DEPENDS_ON") -> dict:
    return {"spdxElementId": "SPDXRef-App", "relationshipType": kind, "relatedSpdxElement": element}


class TestSpdx2Dependencies:
    MEMBERS = {OWN: "DocumentRef-1:SPDXRef-App", FIRST: "DocumentRef-2:SPDXRef-Lib", SECOND: "DocumentRef-3:SPDXRef-Os"}

    def _targets(self, refs: object, relationships: object) -> list[str]:
        edges = spdx2_inbound_member_dependencies(
            {"externalDocumentRefs": refs, "relationships": relationships}, self.MEMBERS[OWN], OWN, self.MEMBERS
        )
        assert all(
            edge["spdxElementId"] == self.MEMBERS[OWN] and edge["relationshipType"] == "DEPENDS_ON" for edge in edges
        )
        return [edge["relatedSpdxElement"] for edge in edges]

    def test_each_member_it_depends_on_is_one_edge(self):
        refs = [_document_ref("DocumentRef-lib", FIRST), _document_ref("DocumentRef-os", SECOND)]
        relationships = [
            _depends("DocumentRef-lib:SPDXRef-One"),
            _depends("DocumentRef-lib:SPDXRef-Two"),
            _depends("DocumentRef-os:SPDXRef-One"),
        ]

        assert self._targets(refs, relationships) == [self.MEMBERS[FIRST], self.MEMBERS[SECOND]]

    @pytest.mark.parametrize(
        ("refs", "relationships"),
        [
            pytest.param(None, [_depends("DocumentRef-x:SPDXRef-A")], id="no references"),
            pytest.param([_document_ref("DocumentRef-x", FIRST)], {"a": 1}, id="relationships are not a list"),
            pytest.param([_document_ref("DocumentRef-x", FIRST)], [], id="only declared"),
            pytest.param([_document_ref("DocumentRef-x", FIRST)], ["text"], id="relationship is a text"),
            pytest.param(
                [_document_ref("DocumentRef-x", FIRST)],
                [_depends("DocumentRef-x:SPDXRef-A", "DESCRIBES")],
                id="not a dependency",
            ),
            pytest.param([_document_ref("DocumentRef-x", FIRST)], [_depends("SPDXRef-A")], id="a local dependency"),
            pytest.param([_document_ref("DocumentRef-x", FIRST)], [_depends(None)], id="no target"),
            pytest.param(
                [_document_ref("DocumentRef-x", FIRST)], [_depends("DocumentRef-y:SPDXRef-A")], id="undeclared document"
            ),
            pytest.param(
                [_document_ref("DocumentRef-x", UNKNOWN)], [_depends("DocumentRef-x:SPDXRef-A")], id="not a member"
            ),
            pytest.param([_document_ref("DocumentRef-x", OWN)], [_depends("DocumentRef-x:SPDXRef-A")], id="itself"),
            pytest.param(
                [_document_ref("DocumentRef-x", FIRST, "SHA1")], [_depends("DocumentRef-x:SPDXRef-A")], id="other hash"
            ),
            pytest.param(
                [_document_ref("DocumentRef-x", "short")], [_depends("DocumentRef-x:SPDXRef-A")], id="broken digest"
            ),
            pytest.param(
                ["text", {"externalDocumentId": "DocumentRef-x", "checksum": "text"}, _document_ref(1, FIRST)],
                [_depends("DocumentRef-x:SPDXRef-A")],
                id="odd references",
            ),
        ],
    )
    def test_nothing_else_makes_an_edge(self, refs, relationships):
        assert self._targets(refs, relationships) == []


def _spdx3(*elements: object, key: str = "@graph") -> dict:
    return {"@context": CONTEXT, key: list(elements)}


class TestSpdx3MemberImport:
    def test_the_import_points_at_the_root_and_carries_the_digest(self):
        document = _spdx3(
            {"type": "software_Package", "spdxId": "https://example.com/other"},
            {"type": "SpdxDocument", "rootElement": [ROOT, "https://example.com/second"]},
        )

        entry, root = spdx3_member_import(_row(), document, "https://example.com/download")

        assert root == ROOT
        assert entry == {
            "type": "ExternalMap",
            "externalSpdxId": ROOT,
            "locationHint": "https://example.com/download",
            "verifiedUsing": [{"type": "Hash", "algorithm": "sha256", "hashValue": OWN}],
        }

    @pytest.mark.parametrize(
        "elements",
        [
            pytest.param(
                [
                    {"type": "software_Package", "spdxId": "https://example.com/package"},
                    {"type": "SpdxDocument", "rootElement": []},
                    {"type": "software_Sbom", "spdxId": ROOT},
                ],
                id="the SBOM element comes before a package",
            ),
            pytest.param(
                [
                    "text",
                    {"type": "SpdxDocument", "rootElement": [None]},
                    {"type": "software_Sbom", "spdxId": ""},
                    {"type": "software_Package"},
                    {"type": "software_Package", "spdxId": ROOT},
                    {"type": "software_Package", "spdxId": "https://example.com/second"},
                ],
                id="the first package with an id",
            ),
        ],
    )
    @pytest.mark.parametrize("key", ["@graph", "elements"])
    def test_a_document_without_a_root_is_linked_by_its_subject(self, elements, key):
        _, root = spdx3_member_import(_row(), _spdx3(*elements, key=key), "https://example.com/download")

        assert root == ROOT

    @pytest.mark.parametrize(
        ("row", "document"),
        [
            pytest.param(
                _row(), _spdx2(elements=[{"type": "software_Package", "spdxId": ROOT}]), id="another SPDX line"
            ),
            pytest.param(_row(None), _spdx3({"type": "software_Package", "spdxId": ROOT}), id="no digest"),
            pytest.param(_row(), _spdx3({"type": "security_Vulnerability", "spdxId": ROOT}), id="no subject"),
            pytest.param(_row(), {"@context": CONTEXT, "@graph": {"type": "SpdxDocument"}}, id="graph is not a list"),
        ],
    )
    def test_a_member_that_cannot_be_referenced_is_not_imported(self, row, document):
        assert spdx3_member_import(row, document, "https://example.com/download") is None


def _import(uri: object, digest: object, algorithm: str = "sha256") -> dict:
    return {"externalSpdxId": uri, "verifiedUsing": [{"algorithm": algorithm, "hashValue": digest}]}


def _imports(*entries: object) -> dict:
    return {"type": "SpdxDocument", "import": list(entries)}


def _depends3(to: object, kind: str = "dependsOn") -> dict:
    return {"type": "Relationship", "relationshipType": kind, "to": to}


class TestSpdx3Dependencies:
    MEMBERS = {OWN: "https://example.com/own", FIRST: "https://example.com/lib", SECOND: "https://example.com/os"}

    def _targets(self, *elements: object, key: str = "@graph") -> list[str]:
        return spdx3_inbound_member_dependency_uris(_spdx3(*elements, key=key), OWN, self.MEMBERS)

    @pytest.mark.parametrize("key", ["@graph", "elements"])
    def test_each_member_it_depends_on_is_named_once(self, key):
        targets = self._targets(
            _depends3(["urn:lib", "urn:os"]),
            _depends3("urn:lib"),
            _imports(_import("urn:lib", FIRST), _import("urn:os", SECOND)),
            key=key,
        )

        assert targets == [self.MEMBERS[FIRST], self.MEMBERS[SECOND]]

    @pytest.mark.parametrize(
        "elements",
        [
            pytest.param([_imports(_import("urn:x", FIRST))], id="only imported"),
            pytest.param([_depends3("urn:x")], id="not imported"),
            pytest.param([_imports(_import("urn:x", FIRST)), _depends3("urn:x", "contains")], id="not a dependency"),
            pytest.param([_imports(_import("urn:x", FIRST)), _depends3([None, 1])], id="targets are not texts"),
            pytest.param([_imports(_import("urn:x", UNKNOWN)), _depends3("urn:x")], id="not a member"),
            pytest.param([_imports(_import("urn:x", OWN)), _depends3("urn:x")], id="itself"),
            pytest.param([_imports(_import("urn:x", FIRST, "sha1")), _depends3("urn:x")], id="other hash"),
            pytest.param([_imports(_import("urn:x", "short")), _depends3("urn:x")], id="broken digest"),
            pytest.param(
                [
                    "text",
                    {"type": "SpdxDocument", "import": "urn:x"},
                    _imports("text", _import(None, FIRST), {"externalSpdxId": "urn:x", "verifiedUsing": None}),
                    _imports({"externalSpdxId": "urn:x", "verifiedUsing": ["text"]}),
                    _depends3("urn:x"),
                ],
                id="odd imports",
            ),
        ],
    )
    def test_nothing_else_is_a_dependency(self, elements):
        assert self._targets(*elements) == []

    def test_a_graph_that_is_not_a_list_has_no_dependencies(self):
        assert spdx3_inbound_member_dependency_uris({"@graph": {"type": "Relationship"}}, OWN, self.MEMBERS) == []
