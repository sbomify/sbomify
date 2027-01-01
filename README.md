![sbomify logo](sbomify/static/img/sbomify.svg)

[![sbomified](https://sbomify.com/assets/images/logo/badge.svg)](https://app.sbomify.com/public/product/eP_4dk8ixV/)
[![OpenSSF Scorecard](https://api.securityscorecards.dev/projects/github.com/sbomify/sbomify/badge)](https://securityscorecards.dev/viewer/?uri=github.com/sbomify/sbomify&sort_by=check-score&sort_direction=desc)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/10952/badge)](https://www.bestpractices.dev/projects/10952)
[![Slack](https://img.shields.io/badge/Slack-Join%20Community-4A154B?logo=slack)](https://join.slack.com/t/sbomify/shared_invite/zt-3na54pa1f-MXrFWhotmZr0YxXc8sABTw)
[![CI/CD Pipeline](https://github.com/sbomify/sbomify/actions/workflows/ci-cd.yml/badge.svg)](https://github.com/sbomify/sbomify/actions/workflows/ci-cd.yml)
[![OpenGrep](https://github.com/sbomify/sbomify/actions/workflows/opengrep.yaml/badge.svg)](https://github.com/sbomify/sbomify/actions/workflows/opengrep.yaml)

sbomify is a Software Bill of Materials (SBOM) and document management platform that can be self-hosted or accessed through [app.sbomify.com](https://app.sbomify.com). The platform provides a centralized location to upload and manage your SBOMs and related documentation, allowing you to share them with stakeholders or make them publicly accessible.

The sbomify backend integrates with our [github actions module](https://github.com/sbomify/sbomify-action) to automatically generate SBOMs from lock files and docker files.

For more information, see [sbomify.com](https://sbomify.com).

## Features

### SBOM Management

- Support for CycloneDX and SPDX SBOM formats (including SPDX 3.0)
- Upload SBOMs via web interface or API
- Generate aggregated SBOMs for products and releases in multiple formats:
  - CycloneDX 1.6, 1.7
  - SPDX 2.3, 3.0
- Vulnerability scanning integration
- Public and private access controls
- Workspace-based organization

### Compliance Plugins

| Plugin                                  | Type        | Standard                                                                                                                                         |
| --------------------------------------- | ----------- | ------------------------------------------------------------------------------------------------------------------------------------------------ |
| NTIA Minimum Elements (2021)            | Compliance  | [NTIA Minimum Elements for SBOM](https://www.ntia.gov/report/2021/minimum-elements-software-bill-materials-sbom)                                 |
| CISA Minimum Elements (2026)            | Compliance  | [2026 Minimum Elements for an SBOM](https://www.cisa.gov/resources-tools/resources/2026-minimum-elements-software-bill-materials-sbom)           |
| CISA Minimum Elements (2025 Draft)      | Compliance  | [CISA 2025 SBOM Minimum Elements](https://www.cisa.gov/sites/default/files/2025-08/2025_CISA_SBOM_Minimum_Elements.pdf) _(Public Comment Draft)_ |
| BSI TR-03183-2 v2.1 (EU CRA)            | Compliance  | [BSI TR-03183-2: Cyber Resilience Requirements](https://bsi.bund.de/dok/TR-03183-en)                                                             |
| FDA Medical Device Cybersecurity (2025) | Compliance  | [FDA Cybersecurity in Medical Devices](https://www.fda.gov/media/119933/download)                                                                |
| GitHub Artifact Attestation             | Attestation | [GitHub Artifact Attestations](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations)                       |

### Document Management

- Upload and manage document artifacts (specifications, manuals, reports, compliance documents, etc.)
- Associate documents with software components
- Version control for documents
- Secure storage with configurable S3 buckets
- Public and private document sharing

### Organization

- **Components**: Core entities that can contain either SBOMs or documents
- **Products**: Group related components together (and represent what you sell or distribute)
- **Releases**: Versioned snapshots of a product's components
- **Workspaces**: Control access and permissions

### Transparency Exchange API (TEA)

- Implements the [Transparency Exchange API](https://github.com/CycloneDX/transparency-exchange-api/) 1.0.0 at `/tea/v1.0.0/`
- Standardized SBOM discovery via `.well-known/tea` endpoints
- Enables automated discovery and retrieval of SBOMs across the supply chain

### MCP server (AI agents)

- Query your workspace from AI agents over the [Model Context Protocol](https://modelcontextprotocol.io), served at `/mcp`
- Authenticated with scoped personal access tokens: the tools an agent is offered follow its token's scopes
- See [docs/mcp.md](docs/mcp.md) for connecting a client, the settings, and troubleshooting

## Documentation

| I want to | Read |
| --- | --- |
| Run sbomify myself | [Deployment guide](docs/deployment.md), or the [Helm chart](charts/sbomify/README.md) for Kubernetes |
| Use the API | [API](docs/api.md) and [access tokens](docs/access-tokens.md) |
| Connect an AI agent | [MCP server](docs/mcp.md) |
| Connect Dependency Track or another service | [Dependency Track](docs/dependency-track.md) and [integrations](docs/integrations.md) |
| Work on the code | [Development setup](docs/development/setup.md) and [testing](docs/development/testing.md) |

The [documentation index](docs/README.md) lists everything.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to
[report a bug](CONTRIBUTING.md#reporting-bugs) and what a
[pull request needs](CONTRIBUTING.md#requirements-for-a-pull-request). Report
vulnerabilities as described in [SECURITY.md](SECURITY.md).

### Repositories

These repositories are part of sbomify. All of them are in active development.

| Repository | Purpose | Part of an sbomify release |
| --- | --- | --- |
| [sbomify](https://github.com/sbomify/sbomify) | This repository: the web application, the API and the Helm chart | Yes |
| [py-libtea](https://github.com/sbomify/py-libtea) | Python library for the Transparency Exchange API (TEA) | Yes, as the `libtea` package |
| [sbom-tools](https://github.com/sbomify/sbom-tools) | Builds the vulnerability scanner that sbomify runs, and the tools that sbomify-action runs | Yes, the `osv-scanner` binary |
| [sbomify-action](https://github.com/sbomify/sbomify-action) | GitHub Action that generates SBOMs and uploads them to sbomify | No, it has its own releases |

The other repositories are on the [organisation page](https://github.com/sbomify).

## Architecture Decision Records (ADRs)

We use Architecture Decision Records (ADRs) to document significant architectural decisions made in this project. ADRs provide context and rationale for decisions, helping current and future contributors understand why certain approaches were chosen.

For all ADRs, see the [docs/ADR](docs/ADR) folder.

## Deployment

[docs/deployment.md](docs/deployment.md) explains how to run sbomify with Docker
Compose: the services you need, the settings, updates and backups.

To check the signature of a release, see [Verify a release](docs/verifying-releases.md).

### Kubernetes

A Helm chart lives in [`charts/sbomify`](charts/sbomify/README.md). It deploys
the application only. You provide PostgreSQL, Redis, S3-compatible storage and
an identity provider: Keycloak, or another OIDC provider such as Okta, Auth0 or
Entra ID.

To try the whole stack on a local [kind](https://kind.sigs.k8s.io/) cluster
(which also provisions throwaway versions of those four):

```bash
./bin/kind-up.sh          # create the cluster and deploy
./bin/kind-up.sh --down   # tear it down
```

## Local Development

Add `127.0.0.1   keycloak` to `/etc/hosts`, then start everything in Docker:

```bash
./bin/developer_mode.sh build
./bin/developer_mode.sh start
```

Open `http://localhost:8000`. The [development setup](docs/development/setup.md)
has the test users, the settings and the frontend tools.

## License

sbomify is licensed under the Apache License 2.0 with the Commons Clause, which
does not allow selling the software. See [LICENSE](LICENSE) for the exact terms.
