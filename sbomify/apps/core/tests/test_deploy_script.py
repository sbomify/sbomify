"""The configuration check in bin/deploy.sh, run against a stand-in for docker."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

DEPLOY_SCRIPT = Path(__file__).resolve().parents[4] / "bin" / "deploy.sh"


def _deploy(tmp_path: Path, refused_by: str) -> tuple[int, list[str]]:
    """Pipe deploy.sh into bash and return its exit code and the docker calls it made."""
    docker = tmp_path / "docker"
    # `docker compose run` reads stdin to the end, as the real one does.
    docker.write_text(
        f'#!/bin/sh\necho "$*" >> {tmp_path}/calls\n'
        f'case "$*" in *" run "*) cat > /dev/null;; esac\n'
        f'case "$*" in *" run "*" {refused_by} "*) exit 1;; esac\n'
    )
    docker.chmod(0o755)
    result = subprocess.run(
        ["bash", "-s"],
        input=DEPLOY_SCRIPT.read_bytes(),
        capture_output=True,
        cwd=tmp_path,
        env={"PATH": f"{tmp_path}:/usr/bin:/bin"},
        timeout=60,
    )
    return result.returncode, (tmp_path / "calls").read_text().splitlines()


def test_a_piped_deploy_continues_past_an_accepted_configuration(tmp_path: Path) -> None:
    returncode, calls = _deploy(tmp_path, refused_by="nobody")

    assert returncode == 0
    assert any(" run " in call for call in calls)
    assert any(" up " in call for call in calls)


@pytest.mark.parametrize("service", ["sbomify-migrations", "sbomify-backend", "sbomify-worker", "sbomify-scheduler"])
def test_a_configuration_one_service_refuses_stops_the_deploy(tmp_path: Path, service: str) -> None:
    """A Compose override file can set a secret on a single service."""
    returncode, calls = _deploy(tmp_path, refused_by=service)

    assert returncode != 0
    assert not any(" up " in call for call in calls)
