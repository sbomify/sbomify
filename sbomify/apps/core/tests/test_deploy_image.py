"""Which image bin/deploy.sh runs, tried against stand-ins for docker and cosign."""

from __future__ import annotations

import os
import subprocess
from pathlib import Path

import pytest

DEPLOY_SCRIPT = Path(__file__).resolve().parents[4] / "bin" / "deploy.sh"
DIGEST = "sha256:" + "a" * 64
SERVICES = ("backend", "caddy", "db", "migrations", "redis", "scheduler", "worker")

# `config` answers like the real one: the shell before override.env before the
# default of docker-compose.yml. Every other call notes the image it would run.
DOCKER = f"""#!/bin/bash
tag="$SBOMIFY_TAG"; image="$SBOMIFY_IMAGE"
. ./override.env
ref="${{image:-${{SBOMIFY_IMAGE:-ghcr.io/sbomify/sbomify}}}}:${{tag:-${{SBOMIFY_TAG:-latest}}}}"
case "$*" in
  *" config") echo "name: x"; echo "services:"
    for s in {" ".join(SERVICES)}; do
      echo "  sbomify-$s:"; echo "    environment:"; echo "      image: decoy"
      case $s in db|redis|caddy) echo "    image: $s:1";; worker) echo "    image: ${{WORKER_IMAGE:-$ref}}";;
        *) echo "    image: $ref";; esac
    done; echo "volumes:"; echo "  sbomify-backend:"; echo "    image: decoy";;
  pull*) echo "pull $2" >> calls; echo "latest: Pulling"; echo "$PULL_SAYS"; echo "Status: done";;
  *" up "*) echo "up $ref" >> calls;;
esac
"""
COSIGN = """#!/bin/bash
case "$1" in version) echo "GitVersion:    v3.0.2";; *) echo "verify ${@: -1}" >> calls; exit $COSIGN_EXITS;; esac
"""


def _deploy(
    tmp_path: Path, override: str = "", cosign: bool = True, **env: str
) -> tuple[subprocess.CompletedProcess[str], list[str]]:
    """Run deploy.sh and return its result and what it pulled, verified and started."""
    (tmp_path / "override.env").write_text(override)
    (tmp_path / "calls").touch()
    stand_ins = tmp_path / "bin"
    stand_ins.mkdir()
    for name, script in {"docker": DOCKER, "cosign": COSIGN}.items():
        if name != "cosign" or cosign:
            (stand_ins / name).write_text(script)
            (stand_ins / name).chmod(0o755)
    # Only what the script needs, so that a cosign of the machine's own is not found.
    for tool in ("bash", "awk", "sort", "sed", "grep", "cut", "head", "wc", "timeout"):
        found = next(d for d in ("/usr/bin", "/bin", "/usr/local/bin") if os.path.exists(f"{d}/{tool}"))
        (stand_ins / tool).symlink_to(f"{found}/{tool}")
    defaults = {"PATH": str(stand_ins), "PULL_SAYS": f"Digest: {DIGEST}", "COSIGN_EXITS": "0"}
    result = subprocess.run(
        ["bash", str(DEPLOY_SCRIPT)], capture_output=True, text=True, cwd=tmp_path, env=defaults | env, timeout=60
    )
    return result, (tmp_path / "calls").read_text().splitlines()


@pytest.mark.parametrize(
    ("override", "env", "name", "tag"),
    [
        ("", {}, "ghcr.io/sbomify/sbomify", "latest"),
        ("SBOMIFY_TAG=v1.2.3", {}, "ghcr.io/sbomify/sbomify", "v1.2.3"),
        ("SBOMIFY_TAG=v1.2.3", {"SBOMIFY_TAG": "v1.2.4"}, "ghcr.io/sbomify/sbomify", "v1.2.4"),
        ("SBOMIFY_IMAGE=host:5000/sbomify", {}, "host:5000/sbomify", "latest"),
        (f"SBOMIFY_TAG=v1.2.3@{DIGEST}", {}, "ghcr.io/sbomify/sbomify", "v1.2.3"),
    ],
    ids=["default", "override.env", "shell-wins", "registry-with-port", "already-pinned"],
)
def test_every_service_starts_on_the_digest_that_was_verified(
    tmp_path: Path, override: str, env: dict[str, str], name: str, tag: str
) -> None:
    result, calls = _deploy(tmp_path, override, **env)

    assert result.returncode == 0, result.stdout + result.stderr
    pulled, verified, *started = calls
    assert pulled.removesuffix(f"@{DIGEST}") == f"pull {name}:{tag}"
    assert verified == f"verify {name}@{DIGEST}"
    assert set(started) == {f"up {name}:{tag}@{DIGEST}"}


@pytest.mark.parametrize(
    ("cosign", "env", "says"),
    [
        (False, {}, "DEPLOY_UNVERIFIED_IMAGE=yes"),
        (False, {"DEPLOY_UNVERIFIED_IMAGE": "1"}, "DEPLOY_UNVERIFIED_IMAGE=yes"),
        (True, {"COSIGN_EXITS": "1"}, "verification failed"),
        (True, {"PULL_SAYS": "Digest: none"}, "no digest"),
        (True, {"WORKER_IMAGE": "elsewhere/sbomify:v1"}, "elsewhere/sbomify:v1"),
        (True, {"WORKER_IMAGE": "ghcr.io/sbomify/sbomify:latest"}, "ghcr.io/sbomify/sbomify:latest"),
    ],
    ids=["no-cosign", "no-cosign-half-meant", "bad-signature", "no-digest", "other-image", "unpinned-service"],
)
def test_nothing_starts_that_was_not_verified(tmp_path: Path, cosign: bool, env: dict[str, str], says: str) -> None:
    result, calls = _deploy(tmp_path, cosign=cosign, **env)

    assert result.returncode == 1
    assert says in result.stdout
    assert not [call for call in calls if call.startswith("up ")]


def test_an_operator_can_say_to_deploy_unverified(tmp_path: Path) -> None:
    result, calls = _deploy(tmp_path, "SBOMIFY_IMAGE=own/build", cosign=False, DEPLOY_UNVERIFIED_IMAGE="yes")

    assert result.returncode == 0, result.stdout + result.stderr
    assert set(calls) == {"up own/build:latest"}
