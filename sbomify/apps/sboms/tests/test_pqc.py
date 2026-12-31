"""Tests for the post-quantum (PQC) readiness classification (#1001 increment 4).

The classification table is grounded in NIST guidance (FIPS 203/204/205, draft 206,
NIST IR 8547, NSA CNSA 2.0) and adversarially verified. Key, sometimes
counter-intuitive, decisions encoded here:

- SHA-256 is SAFE (Grover does not speed up collision search; NIST keeps SHA-2
  approved) — NOT "review".
- ``nistQuantumSecurityLevel`` is a NIST strength-category floor, not a quantum-safe
  flag: algorithm identity decides the verdict; the declared level only raises a
  data-quality flag when it looks mislabeled.
"""

from __future__ import annotations

import pytest

from sbomify.apps.sboms.crypto_inventory import CryptoAsset, CryptoInventory
from sbomify.apps.sboms.pqc import (
    PqcStatus,
    assess_inventory,
    classify_crypto_asset,
)


def _algo(name: str | None, **kw) -> CryptoAsset:
    return CryptoAsset(name=name, bom_ref=None, oid=None, asset_type="algorithm", **kw)


# --- standardized PQC -> SAFE -------------------------------------------------


@pytest.mark.parametrize(
    "name",
    ["ML-KEM-768", "Kyber768", "CRYSTALS-Kyber", "ML-DSA-65", "Dilithium3", "SLH-DSA-SHA2-128s", "SPHINCS+"],
)
def test_standardized_pqc_is_safe(name):
    assert classify_crypto_asset(_algo(name)).status is PqcStatus.SAFE


# --- quantum-vulnerable asymmetric -> VULNERABLE ------------------------------


@pytest.mark.parametrize(
    "name",
    ["RSA-2048", "ECDSA-P256", "Ed25519", "Ed448", "X25519", "DH-2048", "ECDH-P384", "DSA", "ElGamal"],
)
def test_shor_breakable_asymmetric_is_vulnerable(name):
    assert classify_crypto_asset(_algo(name)).status is PqcStatus.VULNERABLE


def test_ecdsa_recognized_via_algorithm_family_1_7():
    assert classify_crypto_asset(_algo(None, algorithm_family="ECDSA")).status is PqcStatus.VULNERABLE


def test_elliptic_curve_recognized_via_curve_field():
    asset = _algo(None, primitive="signature", curve="secp256r1")
    assert classify_crypto_asset(asset).status is PqcStatus.VULNERABLE


# --- symmetric / hash (size-dependent) ---------------------------------------


def test_aes_256_is_safe():
    assert classify_crypto_asset(_algo("AES-256-GCM")).status is PqcStatus.SAFE


def test_aes_128_is_review():
    assert classify_crypto_asset(_algo("AES-128-CBC")).status is PqcStatus.REVIEW


@pytest.mark.parametrize(
    "name",
    [
        "TLS_AES_128_GCM_SHA256",
        "AES-128-CBC-HMAC-SHA256",
        "AES128-GCM-SHA256",
        "PBEWithHmacSHA256AndAES_128",
        "PBEWITHSHA256AND128BITAES-CBC-BC",
        "AES-GCM-128",
        "AES-128/AES-256",
    ],
)
def test_aes_128_is_review_whatever_else_the_name_counts(name):
    verdict = classify_crypto_asset(_algo(name))
    assert verdict.status is PqcStatus.REVIEW
    assert verdict.family == "AES-128"


@pytest.mark.parametrize(
    "name",
    [
        "AES256",
        "aes-256-gcm",
        "aes256-gcm@openssh.com",
        "id-aes192-CBC",
        "AES/256/CBC",
        "AES (256-bit)",
        "256-bit AES",
        "AES-GCM-256",
        "AES-GCM-SIV-256",
        "AES/CBC/PKCS5Padding-256",
        "AES-CBC-PKCS7-256",
        "AES-KeyWrap-256",
        "AES Key Wrap 256",
        "AES with 256-bit key",
        "AES in GCM mode, 256-bit key, 128-bit tag",
        "AES key size: 256 bits",
        "AES-CFB128-256",
        "AES-256-GCM-128",
        "TLS_AES_256_GCM_SHA384",
        "PBEWithHmacSHA512AndAES_256",
        "PBEWITHSHA256AND256BITAES-CBC-BC",
    ],
)
def test_aes_192_and_256_are_safe_however_the_size_is_spelled(name):
    assert classify_crypto_asset(_algo(name)).status is PqcStatus.SAFE


@pytest.mark.parametrize(
    ("name", "parameter_set"),
    [
        ("AES-CBC-HMAC-SHA256", None),
        ("AES-CBC-HMAC-SHA256", "256"),
        ("AEAD_AES_SIV_CMAC_256", None),
        ("AES-XTS", "256"),
        ("AES-XTS with 256-bit key", None),
        ("AES-CBC-HMACSHA256", "256"),
        ("AES-CBC-HS256 with 256-bit key", None),
        ("AES with 256-bit digest", None),
    ],
)
def test_a_number_that_is_not_the_aes_key_size_leaves_it_unspecified(name, parameter_set):
    verdict = classify_crypto_asset(_algo(name, algorithm_family="AES", parameter_set=parameter_set))
    assert verdict.status is PqcStatus.REVIEW
    assert verdict.family == "AES"


@pytest.mark.parametrize(
    ("name", "expected"),
    [("A128CBC-HS256", PqcStatus.REVIEW), ("A256GCM", PqcStatus.SAFE), ("A256CBC-HS512", PqcStatus.SAFE)],
)
def test_a_jose_name_states_the_aes_key_size(name, expected):
    assert classify_crypto_asset(_algo(name, algorithm_family="AES")).status is expected


@pytest.mark.parametrize("name", ["AES", "AES-GCM", "AES-GCM-SIV"])
def test_the_parameter_set_gives_the_key_size_the_name_leaves_out(name):
    assert classify_crypto_asset(_algo(name, parameter_set="256")).status is PqcStatus.SAFE


def test_a_name_and_parameter_set_that_disagree_count_as_the_smaller_key():
    assert classify_crypto_asset(_algo("AES-128-GCM", parameter_set="256")).status is PqcStatus.REVIEW


@pytest.mark.parametrize("name", ["Universal Hash", "UniversalHash", "Adversarial KDF", "Sector Cipher"])
def test_a_word_that_contains_an_algorithm_name_is_not_that_algorithm(name):
    assert classify_crypto_asset(_algo(name)).status is PqcStatus.UNKNOWN


@pytest.mark.parametrize(
    "name",
    [
        "SHA256withRSA",
        "RSASSA-PSS",
        "RSAES-OAEP",
        "sha256WithRSAEncryption",
        "rsa2048",
        "NaiveRSA",
        "ssh-rsa",
        "SHA256withDSA",
        "SHA512withECDSA",
        "sect233k1",
        "ECDHE-RSA-AES256-GCM-SHA384",
    ],
)
def test_a_vulnerable_member_of_a_joined_name_is_still_found(name):
    assert classify_crypto_asset(_algo(name)).status is PqcStatus.VULNERABLE


def test_aes_without_key_size_is_review():
    assert classify_crypto_asset(_algo("AES")).status is PqcStatus.REVIEW


def test_chacha20_is_safe():
    assert classify_crypto_asset(_algo("ChaCha20-Poly1305")).status is PqcStatus.SAFE


def test_sha256_is_safe_not_review():
    # Adversarially verified: Grover does not attack collision resistance; NIST keeps SHA-2 approved.
    assert classify_crypto_asset(_algo("SHA-256")).status is PqcStatus.SAFE


@pytest.mark.parametrize("name", ["SHA-512", "SHA2-512", "SHA2-256"])
def test_sha2_is_safe(name: str):
    assert classify_crypto_asset(_algo(name)).status is PqcStatus.SAFE


@pytest.mark.parametrize("name", ["MD5", "SHA-1"])
def test_classically_broken_hash_is_review(name):
    assert classify_crypto_asset(_algo(name)).status is PqcStatus.REVIEW


# --- gray zone -> REVIEW ------------------------------------------------------


@pytest.mark.parametrize("name", ["3DES", "TripleDES", "Falcon-512", "FN-DSA", "HQC-128"])
def test_gray_zone_is_review(name):
    assert classify_crypto_asset(_algo(name)).status is PqcStatus.REVIEW


# --- unknown ------------------------------------------------------------------


def test_unrecognized_algorithm_is_unknown():
    assert classify_crypto_asset(_algo("FooCipher9000")).status is PqcStatus.UNKNOWN


def test_certificate_without_algorithm_info_is_unknown():
    cert = CryptoAsset(name="server-cert", bom_ref=None, oid=None, asset_type="certificate")
    assert classify_crypto_asset(cert).status is PqcStatus.UNKNOWN


# --- declared nistQuantumSecurityLevel = corroborating / data-quality only -----


def test_vulnerable_family_with_declared_pqc_level_flags_mislabel_but_stays_vulnerable():
    asset = _algo("RSA-2048", nist_quantum_security_level=3)
    result = classify_crypto_asset(asset)
    assert result.status is PqcStatus.VULNERABLE  # identity wins, not the integer
    assert result.data_quality_flag is not None


def test_pqc_family_declared_level_zero_flags_data_quality_but_stays_safe():
    asset = _algo("ML-KEM-768", nist_quantum_security_level=0)
    result = classify_crypto_asset(asset)
    assert result.status is PqcStatus.SAFE
    assert result.data_quality_flag is not None


def test_unrecognized_with_declared_pqc_level_is_review_not_safe():
    # The integer alone must never assert SAFE on an unrecognized algorithm.
    asset = _algo("MysteryKEM", nist_quantum_security_level=5)
    assert classify_crypto_asset(asset).status is PqcStatus.REVIEW


# --- inventory summary --------------------------------------------------------


def _inv(*assets: CryptoAsset) -> CryptoInventory:
    return CryptoInventory(assets=tuple(assets))


def test_summary_at_risk_when_any_vulnerable():
    summary = assess_inventory(_inv(_algo("RSA-2048"), _algo("ML-KEM-768"), _algo("AES-256")))
    assert summary.overall == "at_risk"
    assert summary.counts[PqcStatus.VULNERABLE.value] == 1
    assert summary.counts[PqcStatus.SAFE.value] == 2
    assert len(summary.results) == 3


def test_summary_ready_when_all_safe():
    summary = assess_inventory(_inv(_algo("ML-KEM-768"), _algo("AES-256"), _algo("SHA-512")))
    assert summary.overall == "ready"


def test_summary_needs_review_when_review_present_no_vulnerable():
    summary = assess_inventory(_inv(_algo("ML-KEM-768"), _algo("AES-128")))
    assert summary.overall == "needs_review"


def test_summary_needs_review_for_unclassifiable_algorithm():
    summary = assess_inventory(_inv(_algo("ML-KEM-768"), _algo("FooCipher9000")))
    assert summary.overall == "needs_review"


def test_summary_not_assessed_when_no_classifiable_assets():
    summary = assess_inventory(_inv())
    assert summary.overall == "not_assessed"


# --- parameterSetIdentifier, primitive, OIDs (classifier identity signals) ----


def test_aes_with_parameter_set_256_is_safe():
    verdict = classify_crypto_asset(_algo("AES", parameter_set="256"))
    assert verdict.status is PqcStatus.SAFE


@pytest.mark.parametrize("name", ["Shared AES key", "Shard AES"])
def test_a_word_that_starts_like_a_digest_is_not_one(name):
    assert classify_crypto_asset(_algo(name, parameter_set="256")).status is PqcStatus.SAFE


def test_aes_with_parameter_set_128_stays_review():
    verdict = classify_crypto_asset(_algo("AES", parameter_set="128"))
    assert verdict.status is PqcStatus.REVIEW


def test_oid_only_assets_classify():
    cases = {
        "1.2.840.113549.1.1.1": PqcStatus.VULNERABLE,  # rsaEncryption
        "1.2.840.10045.2.1": PqcStatus.VULNERABLE,  # ecPublicKey
        "1.3.101.112": PqcStatus.VULNERABLE,  # Ed25519
        "2.16.840.1.101.3.4.4.2": PqcStatus.SAFE,  # ML-KEM-768
        "2.16.840.1.101.3.4.3.18": PqcStatus.SAFE,  # ML-DSA-65
        "2.16.840.1.101.3.4.3.24": PqcStatus.SAFE,  # SLH-DSA-SHA2-256s
        "2.16.840.1.101.3.4.1.42": PqcStatus.SAFE,  # aes256-CBC
        "2.16.840.1.101.3.4.1.2": PqcStatus.REVIEW,  # aes128-CBC
        "2.16.840.1.101.3.4.2.1": PqcStatus.SAFE,  # SHA-256
    }
    for oid, expected in cases.items():
        asset = CryptoAsset(name=None, bom_ref=None, oid=oid, asset_type="algorithm")
        assert classify_crypto_asset(asset).status is expected, oid


def test_registry_normalized_curve_alone_is_vulnerable():
    # A bare curve name like "P-256" matches no vulnerable substring, but the
    # registry identifies it, and every registry curve is Shor-breakable.
    asset = CryptoAsset(
        name="some-ec-key",
        bom_ref=None,
        oid=None,
        asset_type="relatedCryptoMaterial",
        curve="P-256",
        normalized_curve="nist/P-256",
    )
    assert classify_crypto_asset(asset).status is PqcStatus.VULNERABLE
