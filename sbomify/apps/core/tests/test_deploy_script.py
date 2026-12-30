"""The configuration check in bin/deploy.sh, run against a stand-in for docker."""

from __future__ import annotations

import subprocess
from pathlib import Path

import pytest

DEPLOY_SCRIPT = Path(__file__).resolve().parents[4] / "bin" / "deploy.sh"


def _deploy(tmp_path: Path, check_exits: int) -> tuple[int, list[str]]:
    """Pipe deploy.sh into bash and return its exit code and the docker calls it made."""
    docker = tmp_path / "docker"
    # `docker compose run` reads stdin to the end, as the real one does.
    docker.write_text(
        f'#!/bin/sh\necho "$*" >> {tmp_path}/calls\n'
        f'case "$*" in *" run "*) cat > /dev/null; exit {check_exits};; esac\n'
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


@pytest.mark.parametrize("check_exits,deploys", [(0, True), (1, False)], ids=["accepted", "refused"])
def test_a_piped_deploy_continues_only_past_an_accepted_configuration(
    tmp_path: Path, check_exits: int, deploys: bool
) -> None:
    returncode, calls = _deploy(tmp_path, check_exits)

    assert any(" run " in call for call in calls)
    assert (returncode == 0) is deploys
    assert any(" up " in call for call in calls) is deploys
