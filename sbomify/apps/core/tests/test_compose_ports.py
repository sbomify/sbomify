"""Which ports the compose files open on the host."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml

REPO_ROOT = Path(__file__).resolve().parents[4]


def _published(filename: str) -> dict[str, list[str]]:
    services: dict[str, Any] = yaml.safe_load((REPO_ROOT / filename).read_text())["services"]
    return {name: service["ports"] for name, service in services.items() if "ports" in service}


def test_production_publishes_the_proxy_only() -> None:
    """Docker opens a published port ahead of the host's firewall, ufw included."""
    published = _published("docker-compose.yml")

    assert list(published) == ["sbomify-caddy"]
    assert all(port.startswith("${BIND_IP:-127.0.0.1}:") for port in published["sbomify-caddy"])


def test_development_publishes_the_datastores_on_loopback() -> None:
    """Django run on the host needs both; the network does not."""
    published = _published("docker-compose.dev.yml")

    assert published["sbomify-db"] == ["127.0.0.1:${POSTGRES_PORT:-5432}:5432"]
    assert published["sbomify-redis"] == ["127.0.0.1:${REDIS_PORT:-6379}:6379"]
