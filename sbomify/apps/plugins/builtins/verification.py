"""SBOM Verification plugin for signature, provenance, and attestation checking.

This plugin unifies the previously-separate ``github-attestation`` and
``sbom-verification`` plugins into a single attestation-category check that
runs every available verification source in one pass:

1. Re-computes SHA-256 and compares to the stored digest.
2. Checks whether a sbomify-stored cryptographic signature is attached
   (cosign-bundle via the ``signature_blob_key`` on the SBOM row).
3. Validates the stored signature with the ``sigstore`` library
   (``Verifier.production().verify_artifact``). An older cosign bundle is
   first rewritten in the current format, with its inclusion proof from
   Rekor. The signer is reported, not judged.
4. Checks whether a sbomify-stored provenance attestation is attached
   and whether a subject digest matches the SBOM hash. It counts as an
   attestation only when a Sigstore bundle's DSSE signature verifies
   over a statement naming the SBOM.
5. If the SBOM declares a GitHub VCS link, fetches the GitHub Sigstore
   attestation bundle from the public Attestations API and verifies it
   with ``cosign verify-blob-attestation``. A missing attestation is only
   retried while no stored source has verified the SBOM; after one has, it
   is recorded as an ``info`` note instead.
6. Emits an aggregating ``verification:attestation`` summary finding
   whose status is ``pass`` when *any* cryptographic source verified
   and ``fail`` when none did. This is the signal BSI consumes via
   ``requires_one_of: [{"type": "category", "value": "attestation"}]`` —
   a digest-only "pass" must NOT satisfy the attestation requirement.

The plugin is in the ``attestation`` category so a single ``requires_one_of``
clause in BSI / FDA / etc. can match either a sbomify-stored signature
or a GitHub-published attestation.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import logging
import math
import re
import shutil
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import requests
from django.conf import settings

from sbomify.apps.plugins.builtins._components import dict_entries
from sbomify.apps.plugins.builtins._spdx3_helpers import extract_spdx3_elements, is_spdx3, spdx3_refs
from sbomify.apps.plugins.builtins._spdx_shared import (
    iter_spdx3_elements,
    spdx2_root_spdxid,
    spdx3_document_subjects,
)
from sbomify.apps.plugins.sdk.base import AssessmentPlugin, RetryLaterError, SBOMContext
from sbomify.apps.plugins.sdk.enums import AssessmentCategory, ScanMode
from sbomify.apps.plugins.sdk.results import (
    AssessmentResult,
    AssessmentSummary,
    Finding,
    PluginMetadata,
)
from sbomify.apps.plugins.utils import get_http_session
from sbomify.apps.sboms.provenance import (
    ProvenanceFormatError,
    matching_subject,
    parse_statements,
    subject_digests,
)

logger = logging.getLogger(__name__)


class AttestationNotYetAvailableError(RetryLaterError):
    """Raised when GitHub returns 404 because the attestation isn't published yet.

    GitHub's attestation pipeline is asynchronous — a ``404`` immediately
    after a workflow run does not mean the attestation will never exist.
    Inheriting from ``RetryLaterError`` signals the task layer to schedule
    a retry rather than mark the run failed.
    """


class GitHubRateLimitedError(RetryLaterError):
    """Raised when GitHub refuses the lookup because its API rate limit was hit.

    The limit resets within the hour, so the attestation is still there to be
    found. Treating the refusal as final failed SBOMs whose attestations were
    fine, simply because their release uploaded more SBOMs than the remaining
    quota allowed.
    """


class SBOMVerificationPlugin(AssessmentPlugin):
    """Unified SBOM signature, provenance, and attestation verification plugin.

    Produces up to seven findings. The first six are evidence sub-checks;
    the seventh ``verification:attestation`` is the consolidated pass/fail
    that drives ``_is_passing`` for upstream consumers (BSI, FDA, etc.).
    """

    VERSION = "2.3.0"

    # Stored sources that can verify an SBOM without GitHub.
    _CRYPTO_FINDING_IDS = frozenset({"verification:signature-valid", "verification:provenance-digest"})

    DEFAULT_TIMEOUT = 60
    REKOR_URL = "https://rekor.sigstore.dev"
    DEFAULT_CERTIFICATE_OIDC_ISSUER = "https://token.actions.githubusercontent.com"
    # cosign v3 strictly validates --type against the predicate type when
    # --new-bundle-format is active (default in v3). actions/attest-build-provenance
    # emits https://slsa.dev/provenance/v1, which cosign aliases to "slsaprovenance1".
    GITHUB_ATTESTATION_PREDICATE_TYPE = "slsaprovenance1"
    # ponytail: each one is a cosign run of up to DEFAULT_TIMEOUT, and all have to
    # fit in the task's time limit. Filter on the predicate type if five is too few.
    MAX_GITHUB_BUNDLES = 5

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        super().__init__(config)
        # The plugin config UI doesn't enforce field types, so a saved
        # team-level value could be a string or anything else. Coerce
        # defensively and fall back to the default rather than failing
        # plugin instantiation on a bad config blob.
        raw_timeout = self.config.get("timeout", self.DEFAULT_TIMEOUT)
        try:
            self.timeout = int(raw_timeout)
        except (TypeError, ValueError):
            logger.warning(
                "Invalid timeout config %r; falling back to default %s seconds",
                raw_timeout,
                self.DEFAULT_TIMEOUT,
            )
            self.timeout = self.DEFAULT_TIMEOUT
        self.certificate_oidc_issuer = self.config.get(
            "certificate_oidc_issuer",
            self.DEFAULT_CERTIFICATE_OIDC_ISSUER,
        )

    def get_metadata(self) -> PluginMetadata:
        return PluginMetadata(
            name="sbom-verification",
            version=self.VERSION,
            category=AssessmentCategory.ATTESTATION,
            # GitHub's attestation pipeline is asynchronous — a 404 on the
            # public Attestations API immediately after a workflow run can
            # mean "not yet published" rather than "doesn't exist". The
            # github-attestation flow raises ``RetryLaterError`` (via the
            # ``AttestationNotYetAvailableError`` subclass) on 404, which
            # is the contract for ``ScanMode.CONTINUOUS``.
            scan_mode=ScanMode.CONTINUOUS,
            supported_bom_types=["sbom"],
        )

    # ------------------------------------------------------------------
    # Storage hook (separated for test-time mocking)
    # ------------------------------------------------------------------

    def _fetch_blob(self, key: str) -> bytes | None:
        from sbomify.apps.core.object_store import StorageClient

        s3 = StorageClient("SBOMS")
        return s3.get_sbom_data(key)

    # ------------------------------------------------------------------
    # 1. Digest integrity
    # ------------------------------------------------------------------

    def _check_digest_integrity(
        self,
        sbom_data: bytes,
        context: SBOMContext | None,
    ) -> Finding:
        computed = hashlib.sha256(sbom_data).hexdigest()
        stored = context.sha256_hash if context else None

        if not stored:
            return Finding(
                id="verification:digest-integrity",
                title="No Stored Hash Available",
                description="Cannot verify digest integrity. There is no stored hash to compare against.",
                status="warning",
                severity="medium",
                metadata={"computed_hash": computed, "stored_hash": None},
            )

        if computed == stored:
            return Finding(
                id="verification:digest-integrity",
                title="Digest Integrity Verified",
                description="SHA-256 hash matches the stored value.",
                status="pass",
                severity="info",
                metadata={"computed_hash": computed, "stored_hash": stored},
            )

        return Finding(
            id="verification:digest-integrity",
            title="Digest Integrity Failed",
            description=(f"SHA-256 mismatch. Expected {stored[:16]}... got {computed[:16]}..."),
            status="fail",
            severity="critical",
            metadata={"computed_hash": computed, "stored_hash": stored},
        )

    # ------------------------------------------------------------------
    # 2. Stored-signature presence + validity
    # ------------------------------------------------------------------

    def _check_signature_present(self, context: SBOMContext | None) -> Finding:
        if context and context.signature_blob_key:
            return Finding(
                id="verification:signature-present",
                title="Signature Attached",
                description="A cryptographic signature is attached to this SBOM.",
                status="pass",
                severity="info",
                metadata={"signature_blob_key": context.signature_blob_key},
            )
        return Finding(
            id="verification:signature-present",
            title="No Signature Attached",
            description="No cryptographic signature is attached to this SBOM.",
            status="warning",
            severity="medium",
            metadata={},
        )

    def _check_signature_valid(self, sbom_data: bytes, context: SBOMContext | None) -> Finding:
        if not context or not context.signature_blob_key:
            return Finding(
                id="verification:signature-valid",
                title="Signature Validation Skipped",
                description="No signature to validate.",
                status="warning",
                severity="low",
                metadata={},
            )

        sig_type = context.signature_type or "unknown"

        blob = self._fetch_blob(context.signature_blob_key)
        if blob is None:
            return Finding(
                id="verification:signature-valid",
                title="Signature Blob Missing",
                description="Signature key is set but the blob could not be retrieved from storage.",
                status="fail",
                severity="high",
                metadata={"signature_blob_key": context.signature_blob_key},
            )

        if sig_type == "cosign-bundle":
            return self._verify_cosign_bundle(blob, sbom_data)

        return Finding(
            id="verification:signature-valid",
            title="Unsupported Signature Type",
            description=f"Signature type '{sig_type}' is not yet supported for validation.",
            status="warning",
            severity="low",
            metadata={"signature_type": sig_type},
        )

    def _verify_cosign_bundle(self, bundle_bytes: bytes, sbom_data: bytes) -> Finding:
        """Verify a Sigstore bundle against the SBOM content.

        Two formats reach this. ``cosign`` v3 writes the Sigstore bundle
        (``mediaType``, ``verificationMaterial``), which the ``sigstore``
        library verifies in process. ``cosign`` v2, and v3 with
        ``--new-bundle-format=false``, writes the older cosign bundle
        (``base64Signature``, ``cert``, ``rekorBundle``), which the library
        cannot load as is. That one is rewritten in the current format first,
        with the inclusion proof Rekor publishes for it.

        Either way the signature, certificate chain and transparency log entry
        are checked, and the signer is reported. Which signer is acceptable is
        not decided here: there is no identity policy to check it against.
        """
        try:
            document = json.loads(bundle_bytes)
        except (json.JSONDecodeError, UnicodeDecodeError):
            document = None
        if not isinstance(document, dict):
            return self._signature_finding(
                "fail", "Signature Is Not a Sigstore Bundle", "The signature file is not a JSON Sigstore bundle."
            )

        if "mediaType" in document:
            return self._verify_sigstore_bundle(bundle_bytes, sbom_data)
        if "base64Signature" in document:
            return self._verify_legacy_cosign_bundle(document, sbom_data)
        return self._signature_finding(
            "fail",
            "Signature Is Not a Sigstore Bundle",
            "The signature file is JSON, but neither a Sigstore bundle nor a cosign bundle.",
        )

    @staticmethod
    def _signature_finding(
        status: str, title: str, description: str, metadata: dict[str, Any] | None = None
    ) -> Finding:
        return Finding(
            id="verification:signature-valid",
            title=title,
            description=description,
            status=status,
            severity="info" if status == "pass" else ("low" if status == "warning" else "high"),
            metadata={"signature_type": "cosign-bundle", **(metadata or {})},
        )

    def _signature_verified(self, identity: dict[str, str], bundle_format: str) -> Finding:
        signer = identity.get("identity") or "an unknown identity"
        issuer = identity.get("issuer")
        description = f"The signature over this SBOM is valid. Signed by {signer}"
        description += f" (issuer {issuer})." if issuer else "."
        description += " sbomify does not check which signers to trust, so confirm this is the one you expect."
        return self._signature_finding(
            "pass",
            "Cosign Signature Cryptographically Valid",
            description,
            {"bundle_format": bundle_format, "identity_verified": False, **identity},
        )

    @staticmethod
    def _short_error(exc: BaseException) -> str:
        message = str(exc).strip().splitlines()
        return (message[0] if message else type(exc).__name__)[:300]

    @staticmethod
    def _signer_identity(certificate: Any) -> dict[str, str]:
        """The subject and OIDC issuer a Fulcio certificate was issued for."""
        from cryptography import x509

        identity: dict[str, str] = {}
        try:
            names = certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            for kind in (x509.RFC822Name, x509.UniformResourceIdentifier, x509.OtherName):
                values = names.get_values_for_type(kind)
                if values:
                    value = values[0]
                    identity["identity"] = value if isinstance(value, str) else repr(value)
                    break
        except x509.ExtensionNotFound:
            pass

        # Fulcio records the issuer twice: 57264.1.8 as a DER UTF8String, and
        # the deprecated 57264.1.1 as raw bytes.
        for oid, der in (("1.3.6.1.4.1.57264.1.8", True), ("1.3.6.1.4.1.57264.1.1", False)):
            try:
                raw = certificate.extensions.get_extension_for_oid(x509.ObjectIdentifier(oid)).value.value
            except x509.ExtensionNotFound:
                continue
            if der and len(raw) > 2 and raw[0] == 0x0C:
                raw = raw[2:] if raw[1] < 0x80 else raw[2 + (raw[1] & 0x7F) :]
            identity["issuer"] = raw.decode("utf-8", "replace")
            break
        return identity

    def _verify_sigstore_bundle(
        self, bundle_bytes: bytes, sbom_data: bytes, bundle_format: str = "sigstore"
    ) -> Finding:
        try:
            from sigstore.models import Bundle
            from sigstore.verify import Verifier
            from sigstore.verify.policy import UnsafeNoOp
        except ImportError:
            return self._signature_finding(
                "warning",
                "Sigstore Library Not Available",
                "The sigstore library is not installed, so the bundle cannot be verified.",
            )

        try:
            bundle = Bundle.from_json(bundle_bytes)
            Verifier.production().verify_artifact(input_=sbom_data, bundle=bundle, policy=UnsafeNoOp())
        except Exception as exc:
            error = self._short_error(exc)
            return self._signature_finding(
                "fail",
                "Cosign Signature Verification Failed",
                f"Cosign bundle verification failed: {error}",
                {"bundle_format": bundle_format, "error": error},
            )
        return self._signature_verified(self._signer_identity(bundle.signing_certificate), bundle_format)

    def _verify_legacy_cosign_bundle(self, document: dict[str, Any], sbom_data: bytes) -> Finding:
        """Verify a cosign v2 bundle with the same in-process verifier.

        The older format carries the certificate, the signature and Rekor's
        signed entry timestamp, but not the inclusion proof the Sigstore
        bundle format requires. The proof is public: Rekor serves it for the
        entry's log index. It is fetched, the bundle is rewritten in the
        current format, and ``_verify_sigstore_bundle`` checks it exactly as
        it checks a bundle cosign v3 wrote. Nothing fetched is trusted on its
        own: the verifier checks the proof against Rekor's signed checkpoint
        from the Sigstore trust root.
        """
        if not document.get("cert"):
            return self._signature_finding(
                "warning",
                "Key-Based Signature Not Verified",
                (
                    "This cosign bundle was signed with a key, not keylessly. sbomify has no public key to "
                    "check it against. Sign without --key to get a verifiable bundle."
                ),
                {"bundle_format": "cosign-legacy"},
            )

        try:
            payload = document["rekorBundle"]["Payload"]
            log_index = int(payload["logIndex"])
            body = payload["body"]
            entry_timestamp = document["rekorBundle"]["SignedEntryTimestamp"]
            certificate = self._pem_to_der(base64.b64decode(document["cert"]))
            kind = json.loads(base64.b64decode(body))
        except (KeyError, TypeError, ValueError) as exc:
            return self._signature_finding(
                "fail",
                "Cosign Signature Verification Failed",
                f"The cosign bundle is incomplete: {self._short_error(exc)}",
                {"bundle_format": "cosign-legacy"},
            )

        proof = self._fetch_rekor_inclusion_proof(log_index, body)
        if isinstance(proof, str):
            return self._signature_finding(
                "warning",
                "Transparency Log Unavailable",
                f"The signature could not be checked against the Rekor transparency log: {proof}",
                {"bundle_format": "cosign-legacy"},
            )

        converted = {
            "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
            "verificationMaterial": {
                "certificate": {"rawBytes": base64.b64encode(certificate).decode()},
                "tlogEntries": [
                    {
                        "logIndex": str(log_index),
                        "logId": {"keyId": base64.b64encode(bytes.fromhex(payload["logID"])).decode()},
                        "kindVersion": {"kind": kind.get("kind", ""), "version": kind.get("apiVersion", "")},
                        "integratedTime": str(payload["integratedTime"]),
                        "inclusionPromise": {"signedEntryTimestamp": entry_timestamp},
                        "inclusionProof": proof,
                        "canonicalizedBody": body,
                    }
                ],
            },
            "messageSignature": {
                "messageDigest": {
                    "algorithm": "SHA2_256",
                    "digest": base64.b64encode(hashlib.sha256(sbom_data).digest()).decode(),
                },
                "signature": document["base64Signature"],
            },
        }
        return self._verify_sigstore_bundle(json.dumps(converted).encode(), sbom_data, "cosign-legacy")

    @staticmethod
    def _pem_to_der(pem: bytes) -> bytes:
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding

        return x509.load_pem_x509_certificate(pem).public_bytes(Encoding.DER)

    def _fetch_rekor_inclusion_proof(self, log_index: int, body: str) -> dict[str, Any] | str:
        """Rekor's inclusion proof for ``log_index``, or why it could not be had."""
        try:
            response = get_http_session().get(
                f"{self.REKOR_URL}/api/v1/log/entries",
                params={"logIndex": log_index},
                headers={"Accept": "application/json"},
                timeout=self.timeout,
            )
        except requests.RequestException as exc:
            return f"request failed ({type(exc).__name__})"
        if response.status_code != 200:
            return f"Rekor returned HTTP {response.status_code} for log index {log_index}"
        try:
            entries = response.json()
            entry = next(iter(entries.values()))
            proof = entry["verification"]["inclusionProof"]
            if entry["body"] != body:
                return f"the Rekor entry at log index {log_index} is not the one this bundle names"
            return {
                "logIndex": str(proof["logIndex"]),
                "rootHash": base64.b64encode(bytes.fromhex(proof["rootHash"])).decode(),
                "treeSize": str(proof["treeSize"]),
                "hashes": [base64.b64encode(bytes.fromhex(h)).decode() for h in proof["hashes"]],
                "checkpoint": {"envelope": proof["checkpoint"]},
            }
        except (ValueError, KeyError, TypeError, AttributeError, StopIteration):
            return f"Rekor returned an unexpected response for log index {log_index}"

    # ------------------------------------------------------------------
    # 3. Stored-provenance presence + subject-digest match
    # ------------------------------------------------------------------

    def _check_provenance_present(self, context: SBOMContext | None) -> Finding:
        if context and context.provenance_blob_key:
            return Finding(
                id="verification:provenance-present",
                title="Provenance Attached",
                description="A provenance attestation is attached to this SBOM.",
                status="pass",
                severity="info",
                metadata={"provenance_blob_key": context.provenance_blob_key},
            )
        return Finding(
            id="verification:provenance-present",
            title="No Provenance Attached",
            description="No provenance attestation is attached to this SBOM.",
            status="warning",
            severity="medium",
            metadata={},
        )

    def _check_provenance_digest(self, context: SBOMContext | None) -> Finding:
        if not context or not context.provenance_blob_key:
            return Finding(
                id="verification:provenance-digest",
                title="Provenance Digest Check Skipped",
                description="No provenance attestation to check.",
                status="warning",
                severity="low",
                metadata={},
            )

        blob = self._fetch_blob(context.provenance_blob_key)
        if blob is None:
            return Finding(
                id="verification:provenance-digest",
                title="Provenance Blob Missing",
                description="Provenance key is set but the blob could not be retrieved from storage.",
                status="fail",
                severity="high",
                metadata={"provenance_blob_key": context.provenance_blob_key},
            )

        return self._verify_provenance_subjects(blob, context.sha256_hash)

    def _verify_provenance_subjects(
        self,
        blob: bytes,
        expected_hash: str | None,
    ) -> Finding:
        """Parse a provenance attestation and check subject digests.

        Supports:
        Every shape ``sbomify.apps.sboms.provenance`` reads: a Statement, a
        DSSE envelope, a Sigstore bundle with a ``dsseEnvelope``, or JSONL of
        those.
        """
        try:
            statements = parse_statements(blob)
        except ProvenanceFormatError as exc:
            parse_failed = str(exc).startswith("Invalid JSON")
            return Finding(
                id="verification:provenance-digest",
                title="Provenance Parse Error" if parse_failed else "Provenance Format Unrecognised",
                description=(
                    f"Could not parse provenance JSON: {exc}"
                    if parse_failed
                    else "Provenance payload is neither a DSSE envelope, a Sigstore bundle nor an in-toto Statement."
                ),
                status="fail",
                severity="high",
                metadata={"error": str(exc)},
            )

        digests = subject_digests(statements)
        if not digests:
            return Finding(
                id="verification:provenance-digest",
                title="No Subjects in Provenance",
                description="The provenance statement contains no subject entries.",
                status="fail",
                severity="high",
                metadata={},
            )

        if not expected_hash:
            return Finding(
                id="verification:provenance-digest",
                title="Cannot Compare: No Stored Hash",
                description="Provenance subjects found but no stored SHA-256 hash to compare against.",
                status="warning",
                severity="medium",
                metadata={"subjects_count": len(digests)},
            )

        if (subject := matching_subject(statements, expected_hash)) is not None:
            return self._signed_provenance_finding(blob, expected_hash, subject.get("name"))

        return Finding(
            id="verification:provenance-digest",
            title="Provenance Digest Mismatch",
            description="No provenance subject SHA-256 digest matches the stored SBOM hash.",
            status="fail",
            severity="high",
            metadata={
                "expected_hash": expected_hash,
                "subject_digests": digests,
            },
        )

    def _signed_provenance_finding(self, blob: bytes, expected_hash: str, subject_name: Any) -> Finding:
        """A subject matches; pass only if a Sigstore bundle signs a statement naming the SBOM.

        Anyone who can upload can write a Statement naming the SBOM's digest,
        so the match alone does not say who built it.
        """
        metadata: dict[str, Any] = {"matched_subject": subject_name, "digest": expected_hash}
        text = blob.decode("utf-8")
        try:
            documents = [json.loads(text)]
        except json.JSONDecodeError:
            documents = [json.loads(line) for line in text.splitlines() if line.strip()]
        bundles = [doc for doc in documents if "dsseEnvelope" in doc and "verificationMaterial" in doc]

        error = ""
        if bundles:
            try:
                from sigstore.models import Bundle
                from sigstore.verify import Verifier
                from sigstore.verify.policy import UnsafeNoOp
            except ImportError:
                return Finding(
                    id="verification:provenance-digest",
                    title="Sigstore Library Not Available",
                    description="The sigstore library is not installed, so the provenance signature cannot be checked.",
                    status="warning",
                    severity="medium",
                    metadata=metadata,
                )
            verifier = Verifier.production()
            for document in bundles:
                try:
                    bundle = Bundle.from_json(json.dumps(document))
                    _, payload = verifier.verify_dsse(bundle, UnsafeNoOp())
                    statement = json.loads(payload)
                except Exception as exc:
                    error = self._short_error(exc)
                    continue
                if isinstance(statement, dict) and matching_subject([statement], expected_hash) is not None:
                    signer = self._signer_identity(bundle.signing_certificate)
                    return Finding(
                        id="verification:provenance-digest",
                        title="Signed Provenance Matches",
                        description=(
                            f"A signed provenance attestation names this SBOM's SHA-256 digest. "
                            f"Signed by {signer.get('identity', 'an unknown identity')}, "
                            f"issued by {signer.get('issuer', 'an unknown issuer')}."
                        ),
                        status="pass",
                        severity="info",
                        metadata={**metadata, **signer},
                    )

        if error:
            return Finding(
                id="verification:provenance-digest",
                title="Provenance Signature Invalid",
                description=f"The provenance names this SBOM, but its signature did not verify: {error}",
                status="fail",
                severity="high",
                metadata={**metadata, "error": error},
            )
        return Finding(
            id="verification:provenance-digest",
            title="Provenance Not Signed",
            description=(
                "The provenance names this SBOM, but it is not a signed Sigstore bundle, so sbomify cannot "
                "check who made it. Attach the bundle that cosign attest-blob --bundle or GitHub artifact "
                "attestations write."
            ),
            status="warning",
            severity="medium",
            metadata=metadata,
        )

    # ------------------------------------------------------------------
    # 4. GitHub-published attestation (formerly the github-attestation plugin)
    # ------------------------------------------------------------------

    def _check_github_attestation(
        self,
        sbom_data: bytes,
        sbom_path: Path,
        sbom_dict: dict[str, Any] | None,
        context: SBOMContext | None,
    ) -> Finding:
        """Try to verify a GitHub-published Sigstore attestation for the SBOM.

        Logic:
        1. Extract VCS info (org/repo) from the SBOM. No VCS → skipped (warning).
        2. Compute or reuse SHA-256.
        3. Fetch the bundle from ``GET /repos/{org}/{repo}/attestations/sha256:{digest}``
           — public, no auth required. ``404`` raises
           ``AttestationNotYetAvailableError`` so the task layer schedules a retry.
        4. Run ``cosign verify-blob-attestation`` to validate.
        """
        if sbom_dict is None:
            return self._gha_finding(
                "warning",
                "GitHub Attestation Skipped",
                "SBOM could not be parsed; skipping GitHub attestation lookup.",
                metadata={"reason": "sbom_parse_failed"},
            )

        vcs_info = self._extract_vcs_info(sbom_dict)
        if not vcs_info:
            return self._gha_finding(
                "warning",
                "No GitHub VCS Information Found",
                (
                    "Could not find GitHub VCS information in the SBOM. "
                    "GitHub attestation lookup requires externalReferences with "
                    "type 'vcs' (CycloneDX) or referenceType 'vcs' (SPDX) pointing "
                    "to a GitHub repository."
                ),
                metadata={"reason": "no_vcs_info"},
            )

        github_org = vcs_info.get("org", "")
        github_repo = vcs_info.get("repo", "")
        if vcs_info.get("source") != "document":
            # Only a package names a repository. That project's attestations are for
            # its own builds, never for this SBOM, so asking it only bought hours of
            # retries ending on "No attestation found". Nothing is wrong with the SBOM, so it is a note.
            return self._gha_finding(
                "info",
                "No GitHub Repository for This SBOM",
                (
                    f"The SBOM names a GitHub repository only for one of its packages "
                    f"({github_org}/{github_repo}), not for itself. sbomify looks for a GitHub "
                    "attestation in the repository the SBOM's own subject names, so it did not ask."
                ),
                metadata={"reason": "vcs_from_package", "vcs_source": vcs_info.get("source", "package")},
            )
        # ``--certificate-identity-regexp`` interprets its argument as a
        # regex, so any metacharacters (``.``, ``+``, etc.) in the org or
        # repo would broaden the match and weaken identity verification.
        # Escape both segments when building the default pattern. An
        # explicit override in plugin config is left untouched — operators
        # who set a custom pattern are expected to know it's a regex.
        identity_regexp = self.config.get(
            "certificate_identity_regexp",
            rf"^https://github\.com/{re.escape(github_org)}/{re.escape(github_repo)}/.*",
        )

        precomputed = context.sha256_hash if context else None
        digest = precomputed or hashlib.sha256(sbom_data).hexdigest()

        # Per-source failures below emit ``warning`` rather than ``fail`` so
        # they don't drive ``fail_count > 0`` on the run when another source
        # (stored signature/provenance) has already verified the SBOM. The
        # aggregating ``verification:attestation`` summary is the single
        # ``fail`` signal for "no source verified" — it's what BSI's
        # ``requires_one_of: attestation`` consumes.
        bundle = self._download_github_bundle(github_org, github_repo, digest)
        if not bundle.get("success"):
            return self._gha_finding(
                "warning",
                "No GitHub Attestation Found",
                # States what was asked and what came back, and stops there.
                # This branch is reached by every failed download — timeouts,
                # 403 rate limits, 5xx, an unparseable body, even a local
                # write error — so naming a subject-digest mismatch as the
                # cause told operators with a perfectly good attestation to go
                # rewrite a correct workflow. The digest is still here, because
                # comparing it against `gh attestation list` is what actually
                # distinguishes the cases; the conclusion is left to whoever
                # can see both sides.
                (
                    f"Could not retrieve an attestation from GitHub for this SBOM. sbomify asked "
                    f"{github_org}/{github_repo} for subject digest "
                    f"sha256:{digest}, the SHA-256 of this SBOM as sbomify stored it. GitHub's "
                    f"response: {bundle.get('error', 'unknown')}. If the attestation exists and "
                    f"the digest above does not match its subject, the workflow is attesting a "
                    f"different artifact, or attesting the SBOM before a later step rewrites it. "
                    f"If there is no attest step at all, add actions/attest-build-provenance for "
                    f"the file this SBOM is uploaded from."
                ),
                metadata={
                    "github_org": github_org,
                    "github_repo": github_repo,
                    "vcs_source": vcs_info.get("source", "unknown"),
                    # The digest is the whole diagnosis: an operator comparing it
                    # against `gh attestation list` sees immediately whether the
                    # subject is absent or merely different.
                    "subject_digest": f"sha256:{digest}",
                    "error": bundle.get("error", "unknown"),
                },
            )

        # One digest can carry several attestations, such as one for the SBOM and
        # one for the build. Any of them that verifies answers the question.
        verified: dict[str, Any] = {}
        messages: list[str] = []
        for candidate in bundle["bundles"]:
            try:
                with tempfile.NamedTemporaryFile("w", suffix=".json") as handle:
                    json.dump(candidate, handle)
                    handle.flush()
                    verified = self._verify_with_cosign(sbom_path, Path(handle.name), identity_regexp)
            except OSError as exc:
                verified = {"verified": False, "message": f"Failed to write bundle file: {exc}"}
            if verified.get("verified"):
                break
            messages.append(verified["message"])

        if verified.get("verified"):
            return self._gha_finding(
                "pass",
                "GitHub Attestation Verified",
                f"Successfully verified SBOM attestation from {github_org}/{github_repo}.",
                metadata={
                    "github_org": github_org,
                    "github_repo": github_repo,
                    "vcs_source": vcs_info.get("source", "unknown"),
                    "certificate_identity": identity_regexp,
                    "oidc_issuer": self.certificate_oidc_issuer,
                },
            )
        message = "; ".join(dict.fromkeys(messages))
        return self._gha_finding(
            "warning",
            "GitHub Attestation Verification Failed",
            message,
            metadata={"github_org": github_org, "github_repo": github_repo, "error": message},
        )

    @staticmethod
    def _gha_finding(
        status: str,
        title: str,
        description: str,
        metadata: dict[str, Any],
    ) -> Finding:
        return Finding(
            id="verification:github-attestation",
            title=title,
            description=description,
            status=status,
            severity="info" if status in ("pass", "info") else ("medium" if status == "warning" else "high"),
            metadata=metadata,
        )

    @staticmethod
    def _is_rate_limited(response: requests.Response) -> bool:
        """GitHub signals a rate limit as a 429, or as a 403 with no quota left.

        A 403 is also how GitHub refuses access outright, so the remaining-quota
        header or the message is what tells the two apart.
        """
        if response.status_code == 429:
            return True
        if response.status_code != 403:
            return False
        if response.headers.get("X-RateLimit-Remaining") == "0":
            return True
        return "rate limit" in response.text.lower()

    @staticmethod
    def _rate_limit_retry_after_seconds(response: requests.Response) -> int:
        """Honor GitHub's wait headers, with an hour fallback for an unknown reset."""
        delays = []
        if retry_after := response.headers.get("Retry-After"):
            try:
                seconds = int(retry_after)
                if seconds >= 0:
                    delays.append(max(1, seconds))
            except ValueError:
                pass
        if response.headers.get("X-RateLimit-Remaining") == "0":
            try:
                reset = int(response.headers.get("X-RateLimit-Reset", ""))
                # Retry after the reset second rather than racing its boundary.
                delays.append(max(1, math.ceil(reset - time.time()) + 1))
            except ValueError:
                delays.append(3600)
        return max(delays, default=3600)

    def _download_github_bundle(self, org: str, repo: str, digest: str) -> dict[str, Any]:
        """Fetch the attestation bundles from GitHub's public Attestations API.

        Raises ``AttestationNotYetAvailableError`` on ``404`` and
        ``GitHubRateLimitedError`` on a rate limit so the task layer can
        schedule a retry.
        """
        api_url = f"https://api.github.com/repos/{org}/{repo}/attestations/sha256:{digest}"
        logger.info("Fetching attestation from %s", api_url)

        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        # Unauthenticated calls share 60 requests an hour per egress IP across
        # every workspace; a token raises that to 5,000.
        if token := settings.GITHUB_API_TOKEN:
            headers["Authorization"] = f"Bearer {token}"

        try:
            session = get_http_session()
            response = session.get(api_url, headers=headers, timeout=self.timeout)
        except requests.Timeout:
            return {"success": False, "error": "Attestation bundle download timed out"}
        except requests.RequestException as exc:
            return {"success": False, "error": f"Error fetching attestation from GitHub: {exc}"}

        if response.status_code == 404:
            # If the retries run out, this message and title become the
            # finding the user reads, so it has to carry the one fact that
            # distinguishes "not published yet" from "will never match": what
            # the digest is a digest OF. A 404 here is indistinguishable
            # between the two, and attesting a different subject (the container
            # image, or a copy of the SBOM written before augmentation rewrote
            # it) is the failure mode that never resolves however long we retry.
            raise AttestationNotYetAvailableError(
                f"GitHub returned no attestation for this SBOM from {org}/{repo}. "
                f"sbomify asked for the SHA-256 of the SBOM as sbomify stored it: sha256:{digest}. "
                f"If the workflow has no attest step, add actions/attest-build-provenance for the "
                f"file you upload. If it already attests, it attested a different file, such as a "
                f"container image or the SBOM before a later step changed it. sbomify cannot see "
                f"private repositories, so a private repository also returns nothing.",
                title="No attestation found",
            )
        if self._is_rate_limited(response):
            raise GitHubRateLimitedError(
                f"GitHub refused the attestation lookup for this SBOM from {org}/{repo} "
                f"because sbomify reached GitHub's API rate limit. This says nothing about the SBOM or its "
                f"attestation. sbomify asked for sha256:{digest}. Run the assessment again later.",
                title="GitHub rate limit reached",
                retry_after_seconds=self._rate_limit_retry_after_seconds(response),
            )
        if response.status_code != 200:
            return {
                "success": False,
                "error": f"GitHub API error: {response.status_code} - {response.text}",
            }

        # GitHub's edge can return HTML on rate-limit / abuse / 5xx pages
        # even when the upstream status code arrived as 200 (rare but
        # observed). Guard the JSON parse so the run records an
        # auditable error rather than crashing the worker.
        try:
            data = response.json()
        except (ValueError, requests.exceptions.JSONDecodeError) as exc:
            return {
                "success": False,
                "error": f"GitHub API returned an invalid JSON response: {exc}",
            }
        attestations = data.get("attestations") if isinstance(data, dict) else None
        if not isinstance(attestations, list) or not attestations:
            return {"success": False, "error": "No attestations returned from GitHub API"}

        bundles = [a["bundle"] for a in attestations if isinstance(a, dict) and a.get("bundle")]
        if not bundles:
            return {"success": False, "error": "Attestation response missing bundle data"}
        return {"success": True, "bundles": bundles[: self.MAX_GITHUB_BUNDLES]}

    def _verify_with_cosign(
        self,
        sbom_path: Path,
        bundle_path: Path,
        identity_regexp: str,
    ) -> dict[str, Any]:
        cosign_path = shutil.which("cosign")
        if not cosign_path:
            return {
                "verified": False,
                "message": "cosign binary not found. Install cosign to verify GitHub attestations.",
            }

        cmd = [
            cosign_path,
            "verify-blob-attestation",
            "--bundle",
            str(bundle_path),
            "--new-bundle-format",
            "--type",
            self.GITHUB_ATTESTATION_PREDICATE_TYPE,
            "--certificate-identity-regexp",
            identity_regexp,
            "--certificate-oidc-issuer",
            self.certificate_oidc_issuer,
            str(sbom_path),
        ]
        logger.debug("Running cosign: %s", " ".join(cmd))

        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout)
        except subprocess.TimeoutExpired:
            return {"verified": False, "message": "cosign verify-blob-attestation timed out"}
        except OSError as exc:
            return {"verified": False, "message": f"Failed to launch cosign: {exc}"}

        if result.returncode == 0:
            return {"verified": True, "message": "ok"}
        error_msg = result.stderr.strip() or result.stdout.strip() or "unknown error"
        return {"verified": False, "message": f"cosign returned {result.returncode}: {error_msg}"}

    # ------------------------------------------------------------------
    # VCS extraction (ported from the github-attestation plugin)
    # ------------------------------------------------------------------

    def _extract_vcs_info(self, sbom_data: dict[str, Any]) -> dict[str, str] | None:
        """Resolve the GitHub repository this SBOM points at, and where from.

        The ``source`` key is what stops a caller putting a dependency's
        repository in front of a user unqualified. ``document`` means the
        SBOM's own subject declared it; anything else means it was inferred
        from a package or component entry, which for a Python SBOM is
        typically an upstream project nobody here controls. Defaulted here
        rather than at each return so a format handler that forgets to tag its
        result is treated as the cautious case rather than as the document's
        own.
        """
        if is_spdx3(sbom_data):
            resolved = self._extract_vcs_info_spdx3(sbom_data)
        elif "spdxVersion" in sbom_data or "SPDXID" in sbom_data:
            resolved = self._extract_vcs_info_spdx(sbom_data)
        else:
            resolved = self._extract_vcs_info_cyclonedx(sbom_data)

        if resolved is not None and "source" not in resolved:
            resolved = {**resolved, "source": "package"}
        return resolved

    def _extract_vcs_info_cyclonedx(self, sbom_data: dict[str, Any]) -> dict[str, str] | None:
        metadata = sbom_data.get("metadata")
        subject = metadata.get("component") if isinstance(metadata, dict) else None
        for owner in dict_entries([subject, sbom_data]):
            url = self._find_vcs_url_cyclonedx(owner.get("externalReferences"))
            if url:
                parsed = self._parse_github_url(url)
                if parsed:
                    return {**parsed, "source": "document"}

        # Falling back to a dependency's repository. Recorded, because the
        # difference matters to anything that puts the name in front of a
        # reader: this is somebody else's project, and advice to go and change
        # that workflow is advice about a repository they do not own.
        for comp in dict_entries(sbom_data.get("components")):
            url = self._find_vcs_url_cyclonedx(comp.get("externalReferences"))
            if url:
                parsed = self._parse_github_url(url)
                if parsed:
                    return {**parsed, "source": "component"}
        return None

    def _extract_vcs_info_spdx3(self, sbom_data: dict[str, Any]) -> dict[str, str] | None:
        def spdx_id(element: dict[str, Any]) -> str:
            return str(element.get("spdxId") or element.get("@id") or "")

        # The document can name an Sbom as its root, which names the package in turn.
        _, subjects = spdx3_document_subjects(sbom_data)
        for element in iter_spdx3_elements(sbom_data):
            if spdx_id(element) in subjects:
                subjects.update(ref for ref in spdx3_refs(element.get("rootElement")) if isinstance(ref, str))

        # The subject is read first. Any other package is a dependency, whose
        # repository never attests this SBOM, and its answer is tagged so.
        _, packages, *_ = extract_spdx3_elements(sbom_data)
        for package in sorted(packages, key=lambda package: spdx_id(package) not in subjects):
            if parsed := self._vcs_info_of_spdx3_package(package):
                return {**parsed, "source": "document" if spdx_id(package) in subjects else "package"}
        return None

    def _vcs_info_of_spdx3_package(self, element: dict[str, Any]) -> dict[str, str] | None:
        download_location = element.get("software_downloadLocation", "")
        if download_location and download_location not in ("NOASSERTION", "NONE"):
            vcs_url = self._parse_spdx_download_location(download_location) or download_location
            parsed = self._parse_github_url(vcs_url)
            if parsed:
                return parsed

        for ref in dict_entries(element.get("externalRef")):
            if str(ref.get("externalRefType", "")).lower() != "vcs":
                continue
            locators = ref.get("locator") or []
            for locator in locators if isinstance(locators, list) else [locators]:
                parsed = self._parse_github_url(locator) if locator else None
                if parsed:
                    return parsed
        return None

    def _extract_vcs_info_spdx(self, sbom_data: dict[str, Any]) -> dict[str, str] | None:
        packages = dict_entries(sbom_data.get("packages"))
        if not packages:
            return None

        # The subject is the package the document DESCRIBES. syft lists it last,
        # after every dependency, so packages[0] is only a fallback for a
        # document that names no subject, and its answer is tagged
        # package-derived like the CycloneDX component one. A named subject
        # with no GitHub reference names no repository: packages[0] would be a
        # dependency, whose repository never attests this SBOM.
        if (root := spdx2_root_spdxid(sbom_data)) is not None:
            subject = next((pkg for pkg in packages if pkg.get("SPDXID") == root), None)
            parsed = self._vcs_info_of_spdx_package(subject) if subject is not None else None
            return {**parsed, "source": "document"} if parsed else None
        return self._vcs_info_of_spdx_package(packages[0])

    def _vcs_info_of_spdx_package(self, main_pkg: dict[str, Any]) -> dict[str, str] | None:
        download_location = main_pkg.get("downloadLocation", "")
        if download_location and download_location not in ("NOASSERTION", "NONE"):
            vcs_url = self._parse_spdx_download_location(download_location)
            if vcs_url:
                parsed = self._parse_github_url(vcs_url)
                if parsed:
                    return parsed

        for ref in dict_entries(main_pkg.get("externalRefs")):
            if str(ref.get("referenceType", "")).lower() == "vcs":
                locator = ref.get("referenceLocator", "")
                parsed = self._parse_github_url(locator) if locator else None
                if parsed:
                    return parsed
        return None

    @staticmethod
    def _parse_spdx_download_location(download_location: Any) -> str | None:
        if not isinstance(download_location, str) or not download_location.startswith("git+"):
            return None
        url_part = download_location[4:]
        if "@" in url_part:
            url_part = url_part.rsplit("@", 1)[0]
        return url_part

    def _find_vcs_url_cyclonedx(self, external_refs: Any) -> str | None:
        for ref in dict_entries(external_refs):
            ref_type = str(ref.get("type", "")).lower()
            url = str(ref.get("url", ""))
            if ref_type in ("vcs", "git") and self._is_github_url(url):
                return url
        return None

    @staticmethod
    def _is_github_url(url: str) -> bool:
        if not url:
            return False
        if url.startswith("git@github.com:"):
            return True
        try:
            return urlparse(url).netloc == "github.com"
        except Exception:
            return False

    @staticmethod
    def _github_repository(org: str, repo: str) -> dict[str, str] | None:
        """The repository, or None when the names are not ones GitHub allows.

        The document chose both, and both go into a GitHub API address.
        """
        if all(re.fullmatch(r"(?!\.{1,2}$)[A-Za-z0-9._-]+", name) for name in (org, repo)):
            return {"org": org, "repo": repo}
        return None

    @staticmethod
    def _parse_github_url(url: Any) -> dict[str, str] | None:
        if not isinstance(url, str):
            return None
        # ``removesuffix`` (PEP 616) strips the literal ``.git`` extension.
        # The previously-used ``rstrip('.git')`` was a longstanding bug:
        # ``rstrip`` treats its argument as a *charset*, so "widget" → "widge".
        if url.startswith("git@github.com:"):
            path = url.removeprefix("git@github.com:").removesuffix(".git")
            parts = path.split("/")
            if len(parts) >= 2:
                return SBOMVerificationPlugin._github_repository(parts[0], parts[1].split("@")[0])
            return None
        try:
            parsed = urlparse(url)
            if parsed.netloc != "github.com":
                return None
            path = parsed.path.strip("/").removesuffix(".git")
            parts = path.split("/")
            if len(parts) >= 2:
                return SBOMVerificationPlugin._github_repository(parts[0], parts[1].split("@")[0])
        except Exception as exc:
            logger.debug("Failed to parse GitHub URL %r: %s", url, exc)
        return None

    # ------------------------------------------------------------------
    # 5. Aggregating attestation summary
    # ------------------------------------------------------------------

    @staticmethod
    def _attestation_summary(findings: list[Finding]) -> Finding:
        """Consolidate cryptographic findings into one pass/fail signal.

        BSI / FDA / etc. use the orchestrator's ``_is_passing`` aggregation
        on this plugin's run to satisfy ``requires_one_of: attestation``.
        Without this summary, a digest-pass plus all-warnings would still
        report ``pass_count > 0`` and falsely satisfy the requirement —
        despite no attestation source ever being verified. The summary
        emits ``fail`` when no cryptographic source verified, forcing
        ``fail_count > 0`` so the orchestrator does not consider the run
        passing.
        """
        crypto_findings = [
            f
            for f in findings
            if f.id in SBOMVerificationPlugin._CRYPTO_FINDING_IDS or f.id == "verification:github-attestation"
        ]
        passed = [f for f in crypto_findings if f.status == "pass"]
        failed = [f for f in crypto_findings if f.status == "fail"]

        if passed:
            sources = ", ".join(sorted({f.id.split(":", 1)[1] for f in passed}))
            return Finding(
                id="verification:attestation",
                title="Attestation Verified",
                description=f"At least one cryptographic source verified the SBOM: {sources}.",
                status="pass",
                severity="info",
                metadata={
                    "sources_passed": [f.id for f in passed],
                    "sources_failed": [f.id for f in failed],
                },
            )

        if failed:
            sources = ", ".join(sorted({f.id.split(":", 1)[1] for f in failed}))
            return Finding(
                id="verification:attestation",
                title="Attestation Verification Failed",
                description=(
                    f"Attestation source(s) ran but none verified the SBOM: {sources}. "
                    "Review the individual sub-findings for details."
                ),
                status="fail",
                severity="high",
                metadata={"sources_failed": [f.id for f in failed]},
            )

        return Finding(
            id="verification:attestation",
            title="No Attestation Source Available",
            description=(
                "No cryptographic attestation could be verified for this SBOM. "
                "Attach a cosign-bundle signature, a signed provenance bundle, or "
                "publish the SBOM via GitHub Actions with artifact attestations enabled."
            ),
            status="fail",
            severity="high",
            metadata={"sources_passed": [], "sources_failed": []},
        )

    # ------------------------------------------------------------------
    # Main entry point
    # ------------------------------------------------------------------

    def assess(
        self,
        sbom_id: str,
        sbom_path: Path,
        dependency_status: dict[str, Any] | None = None,
        context: SBOMContext | None = None,
    ) -> AssessmentResult:
        sbom_data = sbom_path.read_bytes()

        try:
            sbom_dict = json.loads(sbom_data)
        except (json.JSONDecodeError, UnicodeDecodeError):
            sbom_dict = None

        findings: list[Finding] = [
            self._check_digest_integrity(sbom_data, context),
            self._check_signature_present(context),
            self._check_signature_valid(sbom_data, context),
            self._check_provenance_present(context),
            self._check_provenance_digest(context),
        ]
        verified_elsewhere = any(f.id in self._CRYPTO_FINDING_IDS and f.status == "pass" for f in findings)
        try:
            github = self._check_github_attestation(sbom_data, sbom_path, sbom_dict, context)
        except RetryLaterError as exc:
            # Waiting on GitHub only makes sense while nothing else has
            # verified the SBOM. Once a stored signature or provenance has,
            # retrying holds that result back for hours and, when the
            # retries run out, replaces it with an error.
            if not verified_elsewhere:
                raise
            github = self._gha_finding(
                "warning",
                exc.title or "No GitHub Attestation Found",
                str(exc),
                metadata={"reason": "not_retried_other_source_verified"},
            )
        if verified_elsewhere and github.status == "warning":
            # GitHub is one way to verify an SBOM, not a requirement. With
            # another source verified, its absence is worth noting, not
            # reviewing.
            github = dataclasses.replace(github, status="info", severity="info")
        findings.append(github)
        findings.append(self._attestation_summary(findings))

        pass_count = sum(1 for f in findings if f.status == "pass")
        fail_count = sum(1 for f in findings if f.status == "fail")
        warning_count = sum(1 for f in findings if f.status == "warning")
        info_count = sum(1 for f in findings if f.status == "info")

        summary = AssessmentSummary(
            total_findings=len(findings),
            pass_count=pass_count,
            fail_count=fail_count,
            warning_count=warning_count,
            error_count=0,
            info_count=info_count,
        )

        return AssessmentResult(
            plugin_name="sbom-verification",
            plugin_version=self.VERSION,
            category=AssessmentCategory.ATTESTATION.value,
            assessed_at=datetime.now(timezone.utc).isoformat(),
            summary=summary,
            findings=findings,
            metadata={
                "sbom_id": sbom_id,
                "file_path": str(sbom_path),
            },
        )
