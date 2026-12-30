"""A production start is refused on a secret this repository publishes.

The start-up cases run ``manage.py check`` in a subprocess with the environment
the compose files give a service, so a fallback added or changed there cannot
drift from the values the app refuses.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from django.core.exceptions import ImproperlyConfigured
from pytest_django.fixtures import SettingsWrapper

from sbomify.apps.core.apps import CoreConfig

REPO_ROOT = Path(__file__).resolve().parents[4]
PRODUCTION = ("docker-compose.yml",)
DEVELOPMENT = ("docker-compose.yml", "docker-compose.dev.yml")
OWN_SECRETS = {
    "SECRET_KEY": "own-key-that-is-long-enough-for-the-signer",
    "SIGNED_URL_SALT": "own-salt",
    "KEYCLOAK_CLIENT_SECRET": "own-client-secret",
    "DATABASE_PASSWORD": "own-password",
}


def _start(service: str, files: tuple[str, ...], **variables: str) -> subprocess.CompletedProcess[str]:
    """Start Django as ``service`` would, with only ``variables`` set for Compose."""

    def resolve(text: str) -> str:
        # Innermost first, because one fallback contains another variable.
        while (out := re.sub(r"\$\{(\w+):-([^${}]*)\}", lambda m: variables.get(m[1]) or m[2], text)) != text:
            text = out
        return text

    environment = {"PATH": os.environ["PATH"]}
    for filename in files:
        services = yaml.safe_load((REPO_ROOT / filename).read_text())["services"]
        environment |= {name: resolve(str(value)) for name, value in services[service]["environment"].items()}
    return subprocess.run(
        [sys.executable, "manage.py", "check"],
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
        env=environment,
        timeout=180,
    )


@pytest.mark.parametrize("service", ["sbomify-migrations", "sbomify-backend", "sbomify-worker", "sbomify-scheduler"])
def test_production_does_not_start_on_the_compose_fallbacks(service: str) -> None:
    result = _start(service, PRODUCTION)

    assert result.returncode != 0
    # Not every service is handed the client secret, and one without it has none to refuse.
    environment = yaml.safe_load((REPO_ROOT / "docker-compose.yml").read_text())["services"][service]["environment"]
    expected = set(OWN_SECRETS) - ({"KEYCLOAK_CLIENT_SECRET"} - set(environment))
    assert set(re.findall(r"^- (\w+): ", result.stderr, re.MULTILINE)) == expected


def test_production_starts_on_its_own_secrets() -> None:
    result = _start("sbomify-backend", PRODUCTION, **OWN_SECRETS)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("variables", [{}, {"DEBUG": "False"}], ids=["defaults", "debug-off"])
def test_development_starts_with_nothing_set(variables: dict[str, str]) -> None:
    result = _start("sbomify-backend", DEVELOPMENT, **variables)
    assert result.returncode == 0, result.stderr


@pytest.fixture
def production(settings: SettingsWrapper, monkeypatch: pytest.MonkeyPatch) -> SettingsWrapper:
    settings.DEBUG = False
    settings.LOCAL_DEV = False
    monkeypatch.setenv("AM_I_IN_DOCKER_CONTAINER", "1")
    for name in ("SECRET_KEY", "SIGNED_URL_SALT", "KEYCLOAK_CLIENT_SECRET"):
        setattr(settings, name, OWN_SECRETS[name])
    monkeypatch.setitem(settings.DATABASES["default"], "PASSWORD", OWN_SECRETS["DATABASE_PASSWORD"])
    return settings


@pytest.mark.parametrize(
    "name,value",
    [
        ("SECRET_KEY", "change-me-in-production"),
        ("SECRET_KEY", "PASTE_GENERATED_SECRET_HERE"),
        ("SIGNED_URL_SALT", "PASTE_GENERATED_SALT_HERE"),
        ("KEYCLOAK_CLIENT_SECRET", "your-secret"),
        ("KEYCLOAK_CLIENT_SECRET", "secret"),
        ("DATABASE_PASSWORD", "PASTE_GENERATED_PASSWORD_HERE"),
        ("DATABASE_PASSWORD", "password"),
    ],
)
def test_a_documented_placeholder_is_refused(
    production: SettingsWrapper, monkeypatch: pytest.MonkeyPatch, name: str, value: str
) -> None:
    if name == "DATABASE_PASSWORD":
        monkeypatch.setitem(production.DATABASES["default"], "PASSWORD", value)
    else:
        setattr(production, name, value)
    with pytest.raises(ImproperlyConfigured) as refusal:
        CoreConfig._refuse_published_secrets()

    assert re.findall(r"^- (\w+): ", str(refusal.value), re.MULTILINE) == [name]


def test_the_database_refusal_says_how_to_keep_the_data(
    production: SettingsWrapper, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Postgres keeps the password its volume was created with, whatever the variable says."""
    monkeypatch.setitem(production.DATABASES["default"], "PASSWORD", "sbomify")
    monkeypatch.setitem(production.DATABASES["default"], "USER", "owner")
    monkeypatch.setitem(production.DATABASES["default"], "NAME", "boms")

    with pytest.raises(ImproperlyConfigured) as refusal:
        CoreConfig._refuse_published_secrets()

    assert r"docker compose exec sbomify-db psql -U owner -d boms -c '\password'" in str(refusal.value)
    # Else the start that follows can be on another database: DATABASE_NAME is one of the settings lost.
    assert "`--env-file ./override.env`, which replaces .env" in str(refusal.value)


def test_a_start_outside_compose_is_left_alone(production: SettingsWrapper, monkeypatch: pytest.MonkeyPatch) -> None:
    """The Helm chart's local values reuse the client secret, with DEBUG off."""
    monkeypatch.delenv("AM_I_IN_DOCKER_CONTAINER")
    production.KEYCLOAK_CLIENT_SECRET = "dev-client-secret"

    CoreConfig._refuse_published_secrets()
