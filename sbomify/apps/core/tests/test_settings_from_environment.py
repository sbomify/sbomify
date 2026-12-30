"""Settings that clean up what an operator wrote, read in a new process because they are evaluated at import."""

import os
import subprocess
import sys

import pytest


def _setting(name: str, **env: str) -> str:
    result = subprocess.run(
        [sys.executable, "-c", f"import sbomify.settings as s; print(s.{name})"],
        capture_output=True,
        text=True,
        env={**os.environ, **env},
        timeout=180,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout.strip().splitlines()[-1]


@pytest.mark.parametrize(
    ("written", "read"),
    [
        ("TC.Example.com", "tc.example.com"),
        ("https://tc.example.com:443/", "tc.example.com"),
        ("tc.example.com:80", "tc.example.com"),
        ("tc.example.com:8080", "tc.example.com:8080"),
    ],
)
def test_the_trust_center_domain_is_spelled_as_browsers_send_it(written, read):
    """It is compared with the Host header, and a difference silently turns caching off."""
    assert _setting("TRUST_CENTER_DOMAIN", TRUST_CENTER_DOMAIN=written) == read
