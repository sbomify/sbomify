"""Tests for the certificate-lifecycle assessment plugin."""

from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from freezegun import freeze_time

from sbomify.apps.plugins.builtins.cert_lifecycle import CertificateLifecyclePlugin
from sbomify.apps.plugins.sdk import AssessmentCategory


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _cert(name: str, not_before: datetime | str | None, not_after: datetime | str | None) -> dict:
    props: dict = {"subjectName": name}
    if not_before is not None:
        props["notValidBefore"] = _iso(not_before) if isinstance(not_before, datetime) else not_before
    if not_after is not None:
        props["notValidAfter"] = _iso(not_after) if isinstance(not_after, datetime) else not_after
    return {
        "type": "cryptographic-asset",
        "name": name,
        "bom-ref": name.lower(),
        "cryptoProperties": {"assetType": "certificate", "certificateProperties": props},
    }


def _algorithm(name: str) -> dict:
    return {
        "type": "cryptographic-asset",
        "name": name,
        "bom-ref": name.lower(),
        "cryptoProperties": {"assetType": "algorithm"},
    }


def _cbom(*components: dict) -> dict:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "components": list(components)}


def _assess(doc: dict, tmp_path: Path):
    path = tmp_path / "cbom.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return CertificateLifecyclePlugin().assess("test-sbom-id", path)


def _one(component: dict, tmp_path: Path):
    return _assess(_cbom(component), tmp_path).findings[0]


_NOW = datetime.now(timezone.utc)


def test_metadata_runs_on_cbom_and_sbom():
    metadata = CertificateLifecyclePlugin().get_metadata()
    assert metadata.name == "certificate-lifecycle"
    assert metadata.category is AssessmentCategory.COMPLIANCE
    assert metadata.supported_bom_types == ["cbom", "sbom"]


def test_expired_certificate_fails(tmp_path: Path):
    finding = _one(_cert("CN=old.example.com", _NOW - timedelta(days=400), _NOW - timedelta(days=10)), tmp_path)
    assert finding.status == "fail"
    assert "expired" in finding.description.lower()


def test_expiring_soon_certificate_warns(tmp_path: Path):
    # An hour of slack so the day count survives truncation to whole days.
    finding = _one(
        _cert("CN=soon.example.com", _NOW - timedelta(days=100), _NOW + timedelta(days=10, hours=1)), tmp_path
    )
    assert finding.status == "warning"
    assert "10" in finding.description


@pytest.mark.parametrize(
    ("issued", "ceiling"),
    [
        ("2026-03-14", 398),
        ("2026-03-15", 200),
        ("2027-03-14", 200),
        ("2027-03-15", 100),
        ("2029-03-14", 100),
        ("2029-03-15", 47),
    ],
)
def test_the_ceiling_is_the_one_of_the_day_of_issue(issued: str, ceiling: int, tmp_path: Path):
    not_before = datetime.fromisoformat(issued).replace(tzinfo=timezone.utc)

    # Graded long before the expiry, so that only the length of the window decides.
    with freeze_time(not_before - timedelta(days=100)):
        at_the_ceiling = _one(_cert("CN=a", not_before, not_before + timedelta(days=ceiling)), tmp_path)
        over_it = _one(_cert("CN=a", not_before, not_before + timedelta(days=ceiling + 1)), tmp_path)

    assert at_the_ceiling.status == "pass"
    assert over_it.status == "warning"
    assert f"exceeds the {ceiling}-day" in over_it.description


@freeze_time("2026-06-01")
def test_the_ceiling_is_not_applied_to_a_ca(tmp_path: Path):
    issued = datetime(2026, 4, 1, tzinfo=timezone.utc)

    def certificate(name: str, issuer: str, **properties: object) -> dict:
        component = _cert(name, issued, issued + timedelta(days=3650))
        component["cryptoProperties"]["certificateProperties"].update(issuerName=issuer, **properties)
        return component

    def constraints(value: str) -> list[dict]:
        return [{"commonExtensionName": "basicConstraints", "commonExtensionValue": value}]

    document = _cbom(
        certificate("CN=root", "CN=root"),
        certificate("CN=intermediate", "CN=root"),
        certificate("CN=leaf", "CN=intermediate", certificateExtensions=constraints("CA:FALSE")),
        certificate("CN=other intermediate", "CN=not listed", certificateExtensions=constraints("CA:TRUE, pathlen:0")),
    )

    assert [f.status for f in _assess(document, tmp_path).findings] == ["pass", "pass", "warning", "pass"]


@freeze_time("2026-06-01")
def test_pre_sc081_certificates_keep_the_398_day_ceiling(tmp_path: Path):
    from datetime import datetime, timezone as tz

    issued = datetime(2026, 1, 1, tzinfo=tz.utc)
    finding = _one(_cert("CN=grandfathered.example.com", issued, issued + timedelta(days=350)), tmp_path)
    assert finding.status in ("pass", "warning")
    if finding.status == "warning":
        assert "Expiring" in finding.title


@freeze_time("2026-06-01")
def test_healthy_certificate_passes(tmp_path: Path):
    finding = _one(_cert("CN=ok.example.com", "2026-05-01T00:00:00Z", "2026-10-28T00:00:00Z"), tmp_path)
    assert finding.status == "pass"


def test_unparseable_dates_are_info(tmp_path: Path):
    finding = _one(_cert("CN=odd.example.com", None, "not-a-date"), tmp_path)
    assert finding.status == "info"

    missing = _one(_cert("CN=missing.example.com", None, None), tmp_path)
    assert missing.status == "info"


def test_algorithm_only_document_skips_quietly(tmp_path: Path):
    result = _assess(_cbom(_algorithm("AES-256-GCM")), tmp_path)
    assert result.metadata and result.metadata.get("skipped") is True
    assert result.findings[0].status == "info"


def test_result_serializes_to_json(tmp_path: Path):
    result = _assess(_cbom(_cert("CN=x", _NOW, _NOW + timedelta(days=1))), tmp_path)
    payload = json.dumps(result.to_dict())
    assert json.loads(payload)["category"] == "compliance"
