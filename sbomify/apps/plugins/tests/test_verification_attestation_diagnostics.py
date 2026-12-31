"""A 404 from the attestations API has to say what it was looking for.

Over 48 hours of production the GitHub-attestation check succeeded zero times
out of 78 lookups, across four separate repositories. Every one ended the same
way: four retries over ~34 minutes, then a run finalised with

    No attestation found yet for this SBOM (digest: sha256:<hex>)

That message cannot be acted on. GitHub returns a bare 404 whether the
attestation has not been published yet or the repository attests a different
subject entirely, and the retry ladder only helps with the first. Attesting the
container image rather than the SBOM, or attesting a copy of the document
written before a step rewrote it, produces a digest that will never match no
matter how long we wait — and nothing in the output let an operator tell that
apart from a slow publish.

The lookup key is the SHA-256 of the SBOM exactly as sbomify stored it. Saying
so, and saying which repository was searched, is what turns the failure into
something a user can compare against ``gh attestation list``.
"""

from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from sbomify.apps.plugins.builtins.verification import (
    AttestationNotYetAvailableError,
    SBOMVerificationPlugin,
)
from sbomify.apps.plugins.sdk.base import SBOMContext

ORG = "example-org"
REPO = "example-repo"


def _cyclonedx_with_vcs(tmp_path: Path) -> tuple[Path, str]:
    import hashlib

    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "component": {
                "type": "application",
                "name": "widget",
                "externalReferences": [
                    {"type": "vcs", "url": f"https://github.com/{ORG}/{REPO}"},
                ],
            }
        },
    }
    raw = json.dumps(doc).encode()
    path = tmp_path / "sbom.json"
    path.write_bytes(raw)
    return path, hashlib.sha256(raw).hexdigest()


def _response(status: int) -> MagicMock:
    response = MagicMock()
    response.status_code = status
    response.json.return_value = {"message": "Not Found"}
    response.text = "Not Found"
    return response


@pytest.fixture
def sbom(tmp_path: Path) -> tuple[Path, str]:
    return _cyclonedx_with_vcs(tmp_path)


class TestTheNotFoundMessage:
    """This text becomes the finding's description once the retries run out,
    so it is the only thing most users will ever see about the failure."""

    def _raise_404(self, sbom: tuple[Path, str]) -> AttestationNotYetAvailableError:
        sbom_file, sha256 = sbom
        plugin = SBOMVerificationPlugin()
        session = MagicMock()
        session.get.return_value = _response(404)

        with (
            patch("sbomify.apps.plugins.builtins.verification.get_http_session", return_value=session),
            patch.object(plugin, "_fetch_blob", return_value=None),
            pytest.raises(AttestationNotYetAvailableError) as excinfo,
        ):
            plugin.assess("sbom-1", sbom_file, context=SBOMContext(sha256_hash=sha256))
        return excinfo.value

    def test_it_names_the_digest_that_was_searched_for(self, sbom) -> None:
        _, sha256 = sbom

        assert f"sha256:{sha256}" in str(self._raise_404(sbom))

    def test_it_says_what_the_digest_is_of(self, sbom) -> None:
        """Without this the digest is an opaque token. With it, an operator can
        compare it against what their workflow actually attested."""
        message = str(self._raise_404(sbom))

        assert "as sbomify stored it" in message

    def test_it_names_the_repository_searched(self, sbom) -> None:
        """Which repo was searched is derived from the SBOM's VCS reference, not
        chosen by the user, so it is worth stating outright."""
        assert f"{ORG}/{REPO}" in str(self._raise_404(sbom))

    def test_it_names_the_failure_that_retrying_cannot_fix(self, sbom) -> None:
        """The retry ladder only helps a slow publish. A mismatched subject is
        permanent, and the message has to admit that possibility or the user
        waits for something that will never arrive."""
        assert "attested a different file" in str(self._raise_404(sbom))

    def test_it_does_not_assert_the_attestation_is_absent(self, sbom) -> None:
        """GitHub answers 404 for a private or nonexistent repo too, because
        sbomify cannot see private repositories. Asserting the digest was searched for
        and not found sent operators to rewrite a correct attest step when the
        real cause was that sbomify cannot see the repository at all."""
        message = str(self._raise_404(sbom))

        assert "private" in message
        assert "cannot see private repositories" in message
        assert "has no attestation" not in message

    def test_it_says_what_to_add_when_nothing_is_attested(self, sbom) -> None:
        """A repository that never set attestation up is the commonest cause,
        and the one instruction that clears it is the attest step."""
        assert "actions/attest-build-provenance" in str(self._raise_404(sbom))

    def test_it_titles_the_finding_left_when_the_retries_run_out(self, sbom) -> None:
        assert self._raise_404(sbom).title == "No attestation found"

    def test_it_follows_the_copy_rules(self, sbom) -> None:
        message = str(self._raise_404(sbom))

        assert "\u2014" not in message and "\u2013" not in message


class TestTheFindingOnOtherFailures:
    """Non-404 download failures take the warning path instead, and need the
    same diagnosis."""

    def _finding(self, sbom: tuple[Path, str]):
        sbom_file, sha256 = sbom
        plugin = SBOMVerificationPlugin()
        session = MagicMock()
        session.get.return_value = _response(500)

        with (
            patch("sbomify.apps.plugins.builtins.verification.get_http_session", return_value=session),
            patch.object(plugin, "_fetch_blob", return_value=None),
        ):
            result = plugin.assess("sbom-1", sbom_file, context=SBOMContext(sha256_hash=sha256))
        return next(f for f in result.findings if f.id == "verification:github-attestation")

    def test_the_digest_is_in_the_description(self, sbom) -> None:
        _, sha256 = sbom

        assert f"sha256:{sha256}" in self._finding(sbom).description

    def test_the_digest_is_machine_readable_in_metadata(self, sbom) -> None:
        """An operator comparing against ``gh attestation list`` should not have
        to scrape it out of prose."""
        _, sha256 = sbom

        assert self._finding(sbom).metadata["subject_digest"] == f"sha256:{sha256}"

    def test_the_underlying_error_is_still_reported(self, sbom) -> None:
        """The added diagnosis must not displace what GitHub actually said."""
        assert "500" in self._finding(sbom).metadata["error"]

    def test_it_does_not_blame_the_workflow_for_a_server_error(self, sbom) -> None:
        """This branch fires for every failed download — timeouts, 403 rate
        limits, 5xx, an unparseable body, even a local write error. Naming a
        subject-digest mismatch as the cause told operators whose attestation
        was fine to go and rewrite a correct workflow."""
        description = self._finding(sbom).description

        assert "500" in description
        assert description.index("GitHub's response") < description.index("If the attestation exists")

    def test_it_keeps_the_advice_for_repos_with_no_attest_step(self, sbom) -> None:
        """The one instruction that clears this finding for a repo that never
        set attestation up. Rewriting the text around a digest mismatch had
        dropped it, leaving those users with advice about a step they do not
        have."""
        assert "attest-build-provenance" in self._finding(sbom).description

    def test_it_follows_the_copy_rules(self, sbom) -> None:
        description = self._finding(sbom).description

        assert "\u2014" not in description and "\u2013" not in description


def _cyclonedx_with_dependency_vcs(tmp_path: Path) -> tuple[Path, str]:
    """An SBOM whose own subject carries no VCS reference, so the lookup falls
    through to a dependency's repository."""
    import hashlib

    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {"component": {"type": "application", "name": "widget"}},
        "components": [
            {
                "type": "library",
                "name": "requests",
                "externalReferences": [{"type": "vcs", "url": "https://github.com/psf/requests"}],
            }
        ],
    }
    raw = json.dumps(doc).encode()
    path = tmp_path / "sbom.json"
    path.write_bytes(raw)
    return path, hashlib.sha256(raw).hexdigest()


class TestItSaysWhereTheRepositoryCameFrom:
    """``_extract_vcs_info`` falls back to the first component carrying a VCS
    reference, which for a Python SBOM is typically an upstream OSS project.
    That repository is never asked; only the SBOM's own one is."""

    def _finding_for(self, sbom_file: Path, sha256: str):
        plugin = SBOMVerificationPlugin()
        session = MagicMock()
        session.get.return_value = _response(500)

        with (
            patch("sbomify.apps.plugins.builtins.verification.get_http_session", return_value=session),
            patch.object(plugin, "_fetch_blob", return_value=None),
        ):
            result = plugin.assess("sbom-1", sbom_file, context=SBOMContext(sha256_hash=sha256))
        return next(f for f in result.findings if f.id == "verification:github-attestation")

    def test_a_dependency_repo_is_not_asked(self, tmp_path: Path) -> None:
        """A package's repository cannot hold an attestation for this SBOM. Asking it made
        the run retry for hours and end on a high "No attestation found" error."""
        plugin = SBOMVerificationPlugin()
        session = MagicMock()

        with (
            patch("sbomify.apps.plugins.builtins.verification.get_http_session", return_value=session),
            patch.object(plugin, "_fetch_blob", return_value=None),
        ):
            sbom_file, sha256 = _cyclonedx_with_dependency_vcs(tmp_path)
            result = plugin.assess("sbom-1", sbom_file, context=SBOMContext(sha256_hash=sha256))
        finding = next(f for f in result.findings if f.id == "verification:github-attestation")

        assert session.get.call_count == 0
        # Nothing is wrong with the SBOM, so this is a note, not something to review.
        assert (finding.status, finding.severity) == ("info", "info")
        assert finding.metadata["reason"] == "vcs_from_package"
        assert "psf/requests" in finding.description

    def test_the_documents_own_repo_is_not_qualified(self, sbom) -> None:
        """The common case must stay direct — hedging it would make every
        message read as uncertain."""
        finding = self._finding_for(*sbom)

        assert f"{ORG}/{REPO}" in finding.description
        assert "from a package reference" not in finding.description
        assert finding.metadata["vcs_source"] == "document"


class TestTheRetryMessageIsQualifiedToo:
    """The 404 path is the one users actually reach, and it becomes the run's
    error after the retry budget is spent. Only the SBOM's own repository gets
    there, so its message names that repository plainly.
    """

    def _raise_404_for(self, sbom_file: Path, sha256: str) -> str:
        plugin = SBOMVerificationPlugin()
        session = MagicMock()
        session.get.return_value = _response(404)

        with (
            patch("sbomify.apps.plugins.builtins.verification.get_http_session", return_value=session),
            patch.object(plugin, "_fetch_blob", return_value=None),
            pytest.raises(AttestationNotYetAvailableError) as excinfo,
        ):
            plugin.assess("sbom-1", sbom_file, context=SBOMContext(sha256_hash=sha256))
        return str(excinfo.value)

    def test_the_documents_own_repo_is_not(self, sbom) -> None:
        message = self._raise_404_for(*sbom)

        assert f"{ORG}/{REPO}" in message
        assert "from a package reference" not in message


class TestTheRepositoryNameIsOneGitHubAllows:
    @pytest.mark.parametrize(
        ("url", "repo"),
        [
            ("https://github.com/acme/widget", "widget"),
            ("https://github.com/acme/widget.git", "widget"),
            ("https://github.com/acme/widget/tree/main", "widget"),
            ("https://github.com/acme/widget@v1.2.3", "widget"),
            ("https://github.com/acme/widget?tab=readme", "widget"),
            ("git@github.com:acme/widget.git", "widget"),
            ("https://github.com/acme/.github", ".github"),
            ("https://github.com/acme/foo_bar.js", "foo_bar.js"),
        ],
    )
    def test_a_repository_is_read(self, url: str, repo: str) -> None:
        assert SBOMVerificationPlugin._parse_github_url(url) == {"org": "acme", "repo": repo}

    @pytest.mark.parametrize(
        "path", ["../user", "acme/..", "./widget", "acme/user?x=", "acme/a%2fb", "acme/a#b", "acme/a b", "/widget"]
    )
    def test_anything_else_names_no_repository(self, path: str) -> None:
        assert SBOMVerificationPlugin._parse_github_url(f"git@github.com:{path}") is None


class TestEveryFormatReportsItsSource:
    """A handler that forgets to tag its result must not be read as the
    document's own subject, which is the permissive answer."""

    def test_spdx_is_package_derived(self, tmp_path: Path) -> None:
        doc = {
            "spdxVersion": "SPDX-2.3",
            "SPDXID": "SPDXRef-DOCUMENT",
            "packages": [{"name": "widget", "downloadLocation": "git+https://github.com/example-org/example-repo"}],
        }
        path = tmp_path / "s.spdx.json"
        path.write_text(json.dumps(doc))

        info = SBOMVerificationPlugin()._extract_vcs_info(json.loads(path.read_text()))

        assert info is not None
        assert info["source"] == "package"

    def test_a_cyclonedx_document_subject_is_not(self, tmp_path: Path) -> None:
        _, _sha = _cyclonedx_with_vcs(tmp_path)
        doc = json.loads((tmp_path / "sbom.json").read_text())

        info = SBOMVerificationPlugin()._extract_vcs_info(doc)

        assert info is not None
        assert info["source"] == "document"


def _spdx_with_the_subject_last(*, document_describes: bool) -> dict:
    """The order syft writes: dependencies first, the described package last."""
    doc: dict = {
        "spdxVersion": "SPDX-2.3",
        "SPDXID": "SPDXRef-DOCUMENT",
        "packages": [
            {
                "SPDXID": "SPDXRef-Package-python-requests",
                "name": "requests",
                "downloadLocation": "NOASSERTION",
                "externalRefs": [
                    {
                        "referenceCategory": "OTHER",
                        "referenceType": "vcs",
                        "referenceLocator": "git+https://github.com/psf/requests",
                    }
                ],
            },
            {
                "SPDXID": "SPDXRef-DocumentRoot-Image-widget",
                "name": "widget",
                "downloadLocation": "NOASSERTION",
                "externalRefs": [
                    {
                        "referenceCategory": "OTHER",
                        "referenceType": "vcs",
                        "referenceLocator": f"git+https://github.com/{ORG}/{REPO}@7da37e7fcc14d31248c38912920ebe09f2e952b1",
                    }
                ],
            },
        ],
        "relationships": [
            {
                "spdxElementId": "SPDXRef-DOCUMENT",
                "relatedSpdxElement": "SPDXRef-DocumentRoot-Image-widget",
                "relationshipType": "DESCRIBES",
            }
        ],
    }
    if document_describes:
        doc["documentDescribes"] = ["SPDXRef-DocumentRoot-Image-widget"]
    return doc


class TestAnSpdxSubjectIsTheDescribedPackage:
    """SPDX names its subject with DESCRIBES, not by listing it first.

    syft writes the described package last, after every dependency, so reading
    ``packages[0]`` asked a dependency's repository for the attestation of the
    SBOM itself. GitHub answered 404 every time, and the run failed after its
    retries although the subject's own repository held a valid attestation.
    """

    @pytest.mark.parametrize("document_describes", [True, False])
    def test_the_described_package_names_the_repository(self, document_describes: bool) -> None:
        info = SBOMVerificationPlugin()._extract_vcs_info(
            _spdx_with_the_subject_last(document_describes=document_describes)
        )

        assert info == {"org": ORG, "repo": REPO, "source": "document"}

    def test_the_lookup_goes_to_the_subjects_repository(self, tmp_path: Path) -> None:
        import hashlib

        raw = json.dumps(_spdx_with_the_subject_last(document_describes=True)).encode()
        path = tmp_path / "sbom.spdx.json"
        path.write_bytes(raw)
        plugin = SBOMVerificationPlugin()
        session = MagicMock()
        session.get.return_value = _response(404)

        with (
            patch("sbomify.apps.plugins.builtins.verification.get_http_session", return_value=session),
            patch.object(plugin, "_fetch_blob", return_value=None),
            pytest.raises(AttestationNotYetAvailableError),
        ):
            plugin.assess("sbom-1", path, context=SBOMContext(sha256_hash=hashlib.sha256(raw).hexdigest()))

        assert session.get.call_args.args[0].startswith(f"https://api.github.com/repos/{ORG}/{REPO}/attestations/")

    @pytest.mark.parametrize("document_describes", [True, False])
    def test_a_subject_with_no_github_reference_names_no_repository(self, document_describes: bool) -> None:
        # packages[0] is a dependency, and its repository never attests this SBOM.
        doc = _spdx_with_the_subject_last(document_describes=document_describes)
        doc["packages"][1]["externalRefs"] = []

        assert SBOMVerificationPlugin()._extract_vcs_info(doc) is None

    @pytest.mark.parametrize("field", ["documentDescribes", "relationships"])
    def test_a_null_subject_field_is_read_as_absent(self, field: str) -> None:
        doc = _spdx_with_the_subject_last(document_describes=True)
        doc[field] = None

        assert SBOMVerificationPlugin()._extract_vcs_info(doc) == {"org": ORG, "repo": REPO, "source": "document"}

    def test_a_describes_relationship_with_no_target_names_no_subject(self) -> None:
        doc = _spdx_with_the_subject_last(document_describes=False)
        del doc["packages"][0]["SPDXID"]
        doc["relationships"] = [{"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES"}]

        info = SBOMVerificationPlugin()._extract_vcs_info(doc)

        assert info == {"org": "psf", "repo": "requests", "source": "package"}


class TestAnSpdx3SubjectIsTheRootPackage:
    @staticmethod
    def _document(*root: str, subject_repo: str | None = f"https://github.com/{ORG}/{REPO}") -> dict:
        def package(spdx_id: str, url: str | None) -> dict:
            refs = [{"type": "ExternalRef", "externalRefType": "vcs", "locator": [url]}] if url else []
            return {"type": "software_Package", "spdxId": spdx_id, "name": spdx_id, "externalRef": refs}

        return {
            "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
            "@graph": [
                {"type": "SpdxDocument", "spdxId": "urn:doc", "rootElement": list(root)},
                {"type": "software_Sbom", "spdxId": "urn:sbom", "rootElement": ["urn:subject"]},
                package("urn:dependency", "https://github.com/upstream/library"),
                package("urn:subject", subject_repo),
            ],
        }

    @pytest.mark.parametrize("root", ["urn:subject", "urn:sbom"])
    def test_the_root_package_names_the_repository(self, root: str) -> None:
        """The document names the package itself, or an Sbom that names it."""
        info = SBOMVerificationPlugin()._extract_vcs_info(self._document(root))

        assert info == {"org": ORG, "repo": REPO, "source": "document"}

    @pytest.mark.parametrize("roots", [(), ("urn:subject",)])
    def test_a_dependency_repository_stays_tagged_as_one(self, roots: tuple[str, ...]) -> None:
        document = self._document(*roots, subject_repo=None)

        info = SBOMVerificationPlugin()._extract_vcs_info(document)

        assert info == {"org": "upstream", "repo": "library", "source": "package"}
