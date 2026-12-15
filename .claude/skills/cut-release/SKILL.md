---
name: cut-release
description: Cut a new sbomify release and write its release notes. Thin pointer to the org-wide sbomify release skill, plus the facts specific to this repo. Use whenever the user says "cut a release", "ship a release", "tag a release", "make a new release", or asks for release notes.
---

# Cut a release

The release process is shared by every repo in the `sbomify` org and lives in
one place: the **`sbomify-release`** skill, kept in the sbomify knowledge base
under `skills/release/` (`SKILL.md` for the process, `repos.md` for per-repo
profiles). Load and follow it. Do not copy its steps here: copies drift.

If the `sbomify-release` skill is not installed for you, ask a maintainer for
access rather than improvising a process.

## What is specific to this repo

The shared skill's `repos.md` has the full profile. The essentials:

- **Version:** CalVer `YY.MM.MICRO`, mandatory
  ([ADR-0002](https://github.com/sbomify/adr/blob/master/0002-adopt-calver-versioning.md)).
- **Release PR** bumps only `pyproject.toml`, `package.json`, the sbomify
  entry in `uv.lock` (`bun.lock` too if `bun install` moves it), and
  `version` and `appVersion` in `charts/sbomify/Chart.yaml`, all to the same
  version. Branch `chore/release-<version>`, title
  `chore(release): <version>`.
- **Tag `v<version>`** on the merge commit, after `master` CI is green. The
  tag push builds and pushes versioned images and publishes production SBOMs
  (`.github/workflows/ci-cd.yml`). The image tag comes from the git tag and
  nothing checks it against the manifests.
- **Migrations** run on deploy via `bin/release.py`, which only logs the
  plan. Call out irreversible or slow migrations in the release PR and under
  Action required in the notes.
- **The chart is part of the release.** A default Helm install pulls
  `v<appVersion>`, so an `appVersion` left behind ships the previous image.
  Before tagging, check that the chart's `appVersion` and `version` match the
  manifests.
