# Roadmap

This page says what the project plans until March 2028, and what it does not plan. It is a direction and not a promise. Plans change, and the linked issues have the details.

## Planned

**TO CONFIRM:** These six epics are the plan, in this order.

1. **Hardware BOMs** ([#1304](https://github.com/sbomify/sbomify/issues/1304)). Recognise a hardware BOM on upload, check it with rules that fit hardware, and show a hardware inventory.
2. **Policy rules** ([#1179](https://github.com/sbomify/sbomify/issues/1179)). A workspace sets its own rules for licences, vulnerabilities and required fields, and sees what breaks them.
3. **Checks in the pull request** ([#1003](https://github.com/sbomify/sbomify/issues/1003)). CI can fail when an SBOM breaks a policy, and the developer sees the reason in the pull request.
4. **Outbound webhooks** ([#1148](https://github.com/sbomify/sbomify/issues/1148)). Send signed events to other systems, for example when an SBOM is uploaded or an assessment is finished.
5. **More facts about packages** ([#1151](https://github.com/sbomify/sbomify/issues/1151)). Show the licence, the publish date and the end of support next to a package. The uploaded file stays as it is.
6. **SPDX 3.0.1** ([#1324](https://github.com/sbomify/sbomify/issues/1324)). Most of this epic is done. The main open part is to validate every SPDX 3 file that [sbomify-action](https://github.com/sbomify/sbomify-action) writes.

Smaller work is in the [open issues](https://github.com/sbomify/sbomify/issues). Security fixes and dependency updates come first at any time. See the [security policy](SECURITY.md).

## Not Planned

**TO CONFIRM:** These limits stay in place for the same time.

- **Changing uploaded files.** sbomify stores every SBOM and document exactly as it was received ([ADR-0004](docs/ADR/0004-immutable-security-artifacts.md)).
- **AI agents that delete data or approve decisions.** The MCP server has no tool for it. A person decides in the app ([ADR-0009](docs/ADR/0009-mcp-server.md)).
- **SPDX 3.1** before its final version is published. sbomify rejects it with a clear message ([#1324](https://github.com/sbomify/sbomify/issues/1324)).
- **SPDX 3 profiles for AI, datasets, builds and hardware, and VEX in SPDX 3** ([#1324](https://github.com/sbomify/sbomify/issues/1324)).
- **Vulnerability matching for hardware parts, and import from hardware design tools** ([#1304](https://github.com/sbomify/sbomify/issues/1304)).
- **Fixes for older releases.** Only the latest release is supported. See [supported versions](SECURITY.md#supported-versions).

## Changes to This Page

We review this page at least once a year. Ideas are welcome as an [issue](https://github.com/sbomify/sbomify/issues).
