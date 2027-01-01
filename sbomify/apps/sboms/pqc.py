"""Post-quantum (PQC) readiness classification for crypto assets.

Classifies a :class:`~sbomify.apps.sboms.crypto_inventory.CryptoAsset` as
quantum-safe, quantum-vulnerable, needs-review, or unknown, and aggregates an
inventory into an overall readiness verdict.

The table is grounded in NIST guidance — FIPS 203 (ML-KEM), 204 (ML-DSA),
205 (SLH-DSA), draft 206 (FN-DSA/Falcon), NIST IR 8547, and NSA CNSA 2.0 — and
was adversarially verified. Notable, sometimes counter-intuitive, rules:

- Standardized PQC (ML-KEM/ML-DSA/SLH-DSA, incl. legacy names Kyber/Dilithium/
  SPHINCS+) is SAFE. Selected-but-not-yet-finalized PQC (FN-DSA/Falcon, HQC) and
  stateful special-use schemes (XMSS/LMS) are REVIEW.
- Shor-breakable public-key crypto (RSA, DSA, DH, ECDH, ECDSA, EdDSA incl.
  Ed25519/Ed448, X25519/X448, ElGamal, any EC) is VULNERABLE.
- Symmetric/hash are only Grover-weakened, not broken: AES-192/256, ChaCha20,
  SHA-256/384/512, SHA-3 are SAFE; **SHA-256 is SAFE — Grover does not attack
  collision resistance and NIST keeps SHA-2 approved**. AES-128 (~64-bit
  post-Grover), 3DES (withdrawn; legacy-decrypt only) and bare/unsized symmetric
  are REVIEW. MD5/SHA-1 are classically broken -> REVIEW.
- ``nistQuantumSecurityLevel`` is a NIST *strength-category floor*, not a
  quantum-safe flag. Algorithm identity decides the verdict; the declared level
  only raises a ``data_quality_flag`` when it looks mislabeled, and never on its
  own asserts SAFE for an unrecognized algorithm.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum

from sbomify.apps.sboms.crypto_inventory import CryptoAsset, CryptoInventory


class PqcStatus(str, Enum):
    SAFE = "quantum_safe"
    VULNERABLE = "quantum_vulnerable"
    REVIEW = "review"
    UNKNOWN = "unknown"


# Overall inventory readiness verdicts.
OVERALL_AT_RISK = "at_risk"
OVERALL_NEEDS_REVIEW = "needs_review"
OVERALL_READY = "ready"
OVERALL_NOT_ASSESSED = "not_assessed"


@dataclass(frozen=True)
class PqcAssessment:
    status: PqcStatus
    family: str | None
    reason: str
    data_quality_flag: str | None = None


@dataclass(frozen=True)
class PqcResult:
    asset: CryptoAsset
    assessment: PqcAssessment


@dataclass(frozen=True)
class PqcSummary:
    overall: str
    counts: dict[str, int]
    results: tuple[PqcResult, ...]


# Substrings distinctive enough to match once the PQC families have been ruled
# out first (e.g. "dsa" here only reaches ECDSA/DSA/EdDSA, since ML-DSA/SLH-DSA/
# FN-DSA are matched earlier).
_VULNERABLE_SUBSTRINGS = (
    "ecdsa",
    "eddsa",
    "ed25519",
    "ed448",
    "ecdh",
    "x25519",
    "x448",
    "elgamal",
    "ecmqv",
    "ecies",
    "diffie",
    "hellman",
    "ffdh",
    "dsa",
    "secp",
    "brainpool",
    "prime256v1",
    "curve25519",
    "curve448",
    "nistp",
)
# "rsa" and "sect" also occur in words ("universal", "sector"), and a whole-token
# match would miss RSASSA-PSS and SHA256withRSA, so only the words are left out.
_RSA_OR_SECT_RE = re.compile(r"(?<!ve)rsa|rsa(?!l|r[iy]|ti)|sect[-_ ]?[0-9]")
# Short tokens matched whole to avoid false positives.
_VULNERABLE_TOKENS = frozenset({"dh", "dhe", "ec", "ecc", "mqv", "p-256", "p-384", "p-521", "p256", "p384", "p521"})

_PQC_SAFE_SUBSTRINGS = ("ml-kem", "mlkem", "kyber", "ml-dsa", "mldsa", "dilithium", "slh-dsa", "slhdsa", "sphincs")
# PQC-adjacent but not a finalized FIPS standard, or stateful special-use.
_PQC_REVIEW_SUBSTRINGS = (
    "fn-dsa",
    "falcon",
    "hqc",
    "bike",
    "mceliece",
    "frodo",
    "ntru",
    "saber",
    "xmss",
    "lms",
    "hss",
)


# OID -> identity words fed into the haystack, so an OID-only asset classifies
# through the same rules as a named one. PQC arcs verified against NIST CSOR
# (sigAlgs 17-19 ML-DSA, 20-31 SLH-DSA, kems 1-3 ML-KEM); classical identifiers
# per RFC 8017, RFC 3279, RFC 5758, and RFC 8410.
_OID_WORDS: dict[str, str] = {
    "1.2.840.113549.1.1.1": "rsa",
    "1.2.840.113549.1.1.10": "rsa pss",
    "1.2.840.113549.1.1.11": "rsa sha-256",
    "1.2.840.113549.1.3.1": "diffie hellman",
    "1.2.840.10046.2.1": "diffie hellman",
    "1.2.840.10040.4.1": "dsa",
    "1.2.840.10045.2.1": "ec",
    "1.2.840.10045.4.3.1": "ecdsa sha-224",
    "1.2.840.10045.4.3.2": "ecdsa sha-256",
    "1.2.840.10045.4.3.3": "ecdsa sha-384",
    "1.2.840.10045.4.3.4": "ecdsa sha-512",
    "1.3.101.110": "x25519",
    "1.3.101.111": "x448",
    "1.3.101.112": "ed25519",
    "1.3.101.113": "ed448",
    "2.16.840.1.101.3.4.2.1": "sha-256",
    "2.16.840.1.101.3.4.2.2": "sha-384",
    "2.16.840.1.101.3.4.2.3": "sha-512",
    "2.16.840.1.101.3.4.4.1": "ml-kem",
    "2.16.840.1.101.3.4.4.2": "ml-kem",
    "2.16.840.1.101.3.4.4.3": "ml-kem",
}
# An AES key size stated beside the cipher (AES-256-GCM, 256-bit AES, JOSE A256GCM) or
# after its mode (AES-GCM-256). Any other number in a name belongs to a digest, a tag or a KDF.
_AES_MODE = (
    r"(?:gcm(?:[^a-z0-9]?siv)?|ccm|cbc|ctr|cfb(?:128|8|1)?|ofb|ecb|ocb|eax|cmac|gmac"
    r"|kwp?|(?:key[^a-z0-9]?)?wrap|nopadding|pkcs[57](?:padding)?)"
)
_AES_KEY_SIZE_RE = re.compile(
    rf"aes(?:[^a-z0-9]*{_AES_MODE})*[^a-z0-9]*(128|192|256)(?![0-9])"
    r"|(?<!sha)(?<!sha[^a-z0-9])(128|192|256)[^a-z0-9]?bits?[^a-z0-9]?aes"
    r"|(?<![a-z0-9])a(128|192|256)(?:gcm|cbc|kw)"
)
_BARE_SIZE_RE = re.compile(r"\s*(128|192|256)(?:[^a-z0-9]?bits?)?\s*")
_NAMED_KEY_SIZE_RE = re.compile(
    r"(?<![0-9])(128|192|256)[^a-z0-9]?bits?[^a-z0-9]?key"
    r"|key[^a-z0-9]?(?:size|length)?[^a-z0-9]*(128|192|256)(?![0-9])"
)
# Where a bare 256, or the size of "the key", may not be the AES key: it can be the digest's
# size, and XTS, SIV and CBC with HMAC split one key into two of half the length
# (IEEE 1619, RFC 5297, RFC 7518).
_BARE_SIZE_UNCLEAR_RE = re.compile(r"sha(?![a-z])|shake|hmac|hs[0-9]|xts|(?<!gcm)(?<!gcm[^a-z0-9])siv")
_SIG_ALGS_ARC = "2.16.840.1.101.3.4.3."
_AES_ARC = "2.16.840.1.101.3.4.1."


def _oid_words(oid: str | None) -> str:
    """Identity words for a recognized algorithm OID, else empty."""
    if not oid:
        return ""
    exact = _OID_WORDS.get(oid)
    if exact:
        return exact
    if oid.startswith(_SIG_ALGS_ARC):
        tail = oid[len(_SIG_ALGS_ARC) :]
        if tail in {"17", "18", "19"}:
            return "ml-dsa"
        if tail.isdigit() and 20 <= int(tail) <= 31:
            return "slh-dsa"
    if oid.startswith(_AES_ARC):
        tail = oid[len(_AES_ARC) :]
        if tail.isdigit():
            arc = int(tail)
            if 1 <= arc <= 8:
                return "aes 128"
            if 21 <= arc <= 28:
                return "aes 192"
            if 41 <= arc <= 48:
                return "aes 256"
        return "aes"
    return ""


# OpenSSL 3 names the family as well: SHA2-384 is SHA-384.
_SHA2_RE = re.compile(r"sha[-_ ]?2[-_ ]?(?=(?:224|256|384|512)(?![0-9]))")


def _haystack(asset: CryptoAsset) -> str:
    parts = [
        asset.name,
        asset.algorithm_family,
        asset.curve,
        asset.parameter_set,
        asset.primitive,
        asset.normalized_family,
        asset.normalized_curve,
        _oid_words(asset.oid),
    ]
    return _SHA2_RE.sub("sha-", " ".join(p for p in parts if isinstance(p, str) and p).lower())


def _tokens(haystack: str) -> set[str]:
    return set(re.split(r"[^a-z0-9]+", haystack))


def asset_identity_haystack(asset: CryptoAsset) -> str:
    """Lowercased identity words for an asset (name, family, curve, params, OID).

    Shared with other classifiers so OID resolution and field precedence stay
    in one place.
    """
    return _haystack(asset)


def identity_tokens(haystack: str) -> set[str]:
    """Whole tokens of an identity haystack, for short names like "des" or "dh"."""
    return _tokens(haystack)


def _aes_key_bits(asset: CryptoAsset) -> int | None:
    """The smallest AES key size the asset states, or None when it states none."""
    fields = [f.lower() for f in (asset.name, asset.algorithm_family, asset.parameter_set, _oid_words(asset.oid)) if f]
    sizes = [int(size) for f in fields for match in _AES_KEY_SIZE_RE.findall(f) for size in match if size]
    if not any(_BARE_SIZE_UNCLEAR_RE.search(f) for f in fields):
        sizes += [int(size) for f in fields for match in _NAMED_KEY_SIZE_RE.findall(f) for size in match if size]
        if bare := _BARE_SIZE_RE.fullmatch((asset.parameter_set or "").lower()):
            sizes.append(int(bare[1]))
    return min(sizes, default=None)


def _classify_symmetric_or_hash(hay: str, aes_bits: int | None) -> tuple[PqcStatus, str, str] | None:
    """Symmetric ciphers and hashes (Grover-weakened, not Shor-broken), or None."""
    if "md5" in hay or re.search(r"sha-?1(?![0-9])", hay):
        return PqcStatus.REVIEW, "broken-hash", "Classically broken (collisions); remediate regardless of quantum"
    if any(t in hay for t in ("3des", "triple-des", "tripledes", "tdea", "des-ede", "des3")):
        return PqcStatus.REVIEW, "3DES", "Withdrawn (SP 800-67); legacy decrypt only, review usage"
    if "aes" in hay:
        if aes_bits in (192, 256):
            return PqcStatus.SAFE, "AES", "Grover-resistant at >=192-bit keys"
        if aes_bits == 128:
            return PqcStatus.REVIEW, "AES-128", "~64-bit post-Grover; below the CNSA 2.0 256-bit bar, review"
        return PqcStatus.REVIEW, "AES", "Key size unspecified; AES-128 and AES-256 differ, review"
    if "chacha" in hay:
        return PqcStatus.SAFE, "ChaCha20", "256-bit stream cipher, Grover-resistant"
    if re.search(r"\bdes\b", hay):
        return PqcStatus.REVIEW, "DES", "56-bit, broken; remediate"
    if any(t in hay for t in ("sha-512", "sha512", "sha-384", "sha384", "sha3-512", "sha3-384", "shake256")):
        return PqcStatus.SAFE, "SHA-2/3", "Grover-resistant digest (>=384-bit)"
    if any(t in hay for t in ("sha-256", "sha256", "sha3-256", "shake128", "sha-224", "sha224")):
        # SHA-256 is SAFE: Grover does not speed up collision search and NIST keeps SHA-2 approved.
        return PqcStatus.SAFE, "SHA-256", "Grover leaves ~128-bit; NIST keeps SHA-2 approved"
    return None


def _classify_identity(
    hay: str, tokens: set[str], has_registry_curve: bool = False, aes_bits: int | None = None
) -> tuple[PqcStatus, str | None, str, bool]:
    """Return ``(status, family, reason, is_pqc_safe_family)`` from algorithm identity."""
    if any(s in hay for s in _PQC_SAFE_SUBSTRINGS):
        return PqcStatus.SAFE, "PQC", "Standardized post-quantum algorithm (FIPS 203/204/205)", True
    if any(s in hay for s in _PQC_REVIEW_SUBSTRINGS):
        return PqcStatus.REVIEW, "PQC-candidate", "Selected/stateful PQC, not a finalized FIPS standard; review", False
    # Any registry-identified elliptic curve implies EC crypto, whatever the
    # asset is called — every curve in the registry is Shor-breakable.
    if (
        any(s in hay for s in _VULNERABLE_SUBSTRINGS)
        or _RSA_OR_SECT_RE.search(hay)
        or (tokens & _VULNERABLE_TOKENS)
        or has_registry_curve
    ):
        return (
            PqcStatus.VULNERABLE,
            "classical-asymmetric",
            "Broken by Shor's algorithm (factoring / discrete log)",
            False,
        )
    sym = _classify_symmetric_or_hash(hay, aes_bits)
    if sym is not None:
        status, family, reason = sym
        return status, family, reason, False
    return PqcStatus.UNKNOWN, None, "Algorithm not recognized", False


def classify_crypto_asset(asset: CryptoAsset) -> PqcAssessment:
    """Classify one crypto asset's post-quantum status from its identity.

    Algorithm identity (name / algorithmFamily / curve) decides the verdict.
    ``nistQuantumSecurityLevel`` is used only as a corroborating signal: it
    promotes an otherwise-unrecognized asset to ``review`` (never ``safe``) and
    raises a data-quality flag when it conflicts with the identity verdict.
    """
    hay = _haystack(asset)
    tokens = _tokens(hay)
    status, family, reason, is_pqc_safe = _classify_identity(
        hay, tokens, asset.normalized_curve is not None, _aes_key_bits(asset)
    )

    level = asset.nist_quantum_security_level

    if status is PqcStatus.UNKNOWN and level is not None and level >= 1:
        return PqcAssessment(
            status=PqcStatus.REVIEW,
            family=family,
            reason="Declares a NIST PQC security category but the algorithm is unrecognized; review",
        )

    data_quality_flag = None
    if status is PqcStatus.VULNERABLE and level is not None and level >= 1:
        data_quality_flag = (
            f"Declares nistQuantumSecurityLevel {level} on a quantum-vulnerable algorithm; likely mislabeled"
        )
    elif status is PqcStatus.SAFE and is_pqc_safe and level == 0:
        data_quality_flag = "PQC algorithm declares nistQuantumSecurityLevel 0; likely mislabeled"

    return PqcAssessment(status=status, family=family, reason=reason, data_quality_flag=data_quality_flag)


_SIGNATURE_HINTS = ("ecdsa", "eddsa", "ed25519", "ed448", "dsa", "signature")
_KEY_ESTABLISHMENT_HINTS = ("ecdh", "x25519", "x448", "diffie", "hellman", "ffdh", "kem", "pke", "ecies", "mqv")


def replacement_for(asset: CryptoAsset, status: PqcStatus) -> str | None:
    """NIST-standardized migration target for a quantum-vulnerable asset.

    Signature use maps to ML-DSA (FIPS 204) / SLH-DSA (FIPS 205); key
    establishment to ML-KEM (FIPS 203); ambiguous identities get both.
    """
    if status is not PqcStatus.VULNERABLE:
        return None
    hay = _haystack(asset)
    tokens = _tokens(hay)
    if any(h in hay for h in _SIGNATURE_HINTS):
        return "ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)"
    if any(h in hay for h in _KEY_ESTABLISHMENT_HINTS) or (tokens & {"dh", "dhe"}):
        return "ML-KEM (FIPS 203)"
    return "ML-KEM (FIPS 203) for key establishment; ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures"


def assess_inventory(inventory: CryptoInventory) -> PqcSummary:
    """Classify every asset and roll up to an overall readiness verdict.

    Overall (conservative, most-severe-wins): any vulnerable -> ``at_risk``;
    else any review, or any *algorithm* asset we could not classify ->
    ``needs_review``; else any safe -> ``ready``; else ``not_assessed``.
    """
    results = tuple(PqcResult(asset, classify_crypto_asset(asset)) for asset in inventory.assets)
    counts = {status.value: 0 for status in PqcStatus}
    for result in results:
        counts[result.assessment.status.value] += 1

    unclassified_algorithms = sum(
        1 for r in results if r.assessment.status is PqcStatus.UNKNOWN and r.asset.asset_type == "algorithm"
    )

    if counts[PqcStatus.VULNERABLE.value]:
        overall = OVERALL_AT_RISK
    elif counts[PqcStatus.REVIEW.value] or unclassified_algorithms:
        overall = OVERALL_NEEDS_REVIEW
    elif counts[PqcStatus.SAFE.value]:
        overall = OVERALL_READY
    else:
        overall = OVERALL_NOT_ASSESSED

    return PqcSummary(overall=overall, counts=counts, results=results)
