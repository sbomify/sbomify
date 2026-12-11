"""Deployment settings refuse a SECRET_KEY published in this repository.

The refusal runs at import time, so the end-to-end cases import
``sbomify.settings`` in a subprocess with a controlled environment.
"""

from __future__ import annotations

import os
import subprocess
import sys

import pytest
from django.core.exceptions import ImproperlyConfigured

from sbomify.settings import PUBLIC_SECRET_KEYS, check_secret_key

COMPOSE_DEFAULT = "django-insecure-your-development-secret-key-here-CHANGE-ME!"


def _import_settings(env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    child_env = {k: v for k, v in os.environ.items() if k not in ("SECRET_KEY", "DEBUG", "DJANGO_SETTINGS_MODULE")}
    child_env.update(env)
    return subprocess.run(
        [sys.executable, "-c", "import sbomify.settings"],
        capture_output=True,
        text=True,
        env=child_env,
        timeout=180,
    )


def test_compose_default_is_rejected_in_production() -> None:
    result = _import_settings(
        {"SECRET_KEY": COMPOSE_DEFAULT, "DEBUG": "False", "DJANGO_SETTINGS_MODULE": "sbomify.settings"}
    )
    assert result.returncode != 0
    assert "SECRET_KEY is a published default" in result.stderr


def test_generated_key_is_accepted_in_production() -> None:
    result = _import_settings(
        {
            "SECRET_KEY": "x7Qp2v9LmZ4rT8wK1nB6yH3cF5dJ0sA",
            "DEBUG": "False",
            "DJANGO_SETTINGS_MODULE": "sbomify.settings",
        }
    )
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("key", sorted(PUBLIC_SECRET_KEYS) + [f'"{COMPOSE_DEFAULT}"'])
def test_public_keys_rejected_when_not_debug(key: str) -> None:
    with pytest.raises(ImproperlyConfigured):
        check_secret_key(key, debug=False, settings_module="sbomify.settings")


def test_development_and_tests_keep_the_defaults() -> None:
    check_secret_key(COMPOSE_DEFAULT, debug=True, settings_module="sbomify.settings")
    check_secret_key(COMPOSE_DEFAULT, debug=False, settings_module="sbomify.test_settings")


def test_empty_key_is_left_to_django() -> None:
    check_secret_key("", debug=False, settings_module="sbomify.settings")
