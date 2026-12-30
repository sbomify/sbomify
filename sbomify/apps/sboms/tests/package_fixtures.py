"""Stored artifacts for package index tests: the bytes a sync reads, and how often it read them."""

from __future__ import annotations

import datetime
import itertools
import json
from typing import Any

import pytest
from django.utils import timezone

from sbomify.apps.sboms import package_index
from sbomify.apps.sboms.models import SBOM, Component


def cyclonedx(*components: dict[str, Any]) -> dict[str, Any]:
    return {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": list(components)}


class StoredArtifacts:
    """Stored artifact bytes by SBOM id, and how often each was read. An exception stands for a failed read."""

    def __init__(self) -> None:
        self.documents: dict[str, Any] = {}
        self.reads: dict[str, int] = {}

    def fetch(self, sbom_id: str) -> tuple[SBOM, bytes]:
        self.reads[sbom_id] = self.reads.get(sbom_id, 0) + 1
        document = self.documents[sbom_id]
        if isinstance(document, Exception):
            raise document
        return SBOM.objects.get(pk=sbom_id), json.dumps(document).encode()


@pytest.fixture
def artifacts(monkeypatch: pytest.MonkeyPatch) -> StoredArtifacts:
    stored = StoredArtifacts()
    monkeypatch.setattr(package_index, "get_sbom_data_bytes", stored.fetch)
    return stored


_clock = itertools.count(1)


def upload(artifacts: StoredArtifacts, component: Component, version: str, document: Any, **fields: Any) -> SBOM:
    """An artifact on the component, newer than every one before it."""
    fields.setdefault("format", "cyclonedx")
    sbom = SBOM.objects.create(
        name=component.name, version=version, component=component, sbom_filename=f"{version}.json", **fields
    )
    SBOM.objects.filter(pk=sbom.pk).update(created_at=timezone.now() + datetime.timedelta(minutes=next(_clock)))
    artifacts.documents[sbom.id] = document
    return sbom
