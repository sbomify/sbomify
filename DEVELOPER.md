# Developer Documentation

## Overview

This document provides an introduction to the basic principles and technologies used in this project. It will guide you through the stack, tools, and setup required to get started with development.

## Running Containers

We use **Docker Compose** and **Docker** for running our containers. This simplifies managing the local environment and dependencies.

**Important: Add to `/etc/hosts`**

Before starting the development environment, you must add the following entry to your `/etc/hosts` file for Keycloak authentication to work:

```bash
127.0.0.1   keycloak
```

To set up your local environment, simply run:

```bash
./bin/developer_mode.sh build
./bin/developer_mode.sh start
```

This command will handle starting all required services for development.

### Environment Variables

When using `docker-compose.dev.yml`, the following development-specific environment variables are automatically configured:

- `LOCAL_DEV=True`: Enables local development mode, which allows Django to accept requests from any hostname (wildcards in `ALLOWED_HOSTS`). This is separate from `DEBUG` for security reasons - `LOCAL_DEV` should only be enabled on your local development machine, never in staging or production, even if `DEBUG` is temporarily enabled for troubleshooting.
- `DEBUG=True`: Enables Django debug mode
- `USE_VITE_DEV_SERVER=True`: Enables hot module reloading for frontend development

These variables are set in the `x-dev-env` anchor in `docker-compose.dev.yml` and are automatically applied to relevant services.

## Stack Overview

### Backend

- **Language/Framework**: The backend is written in **Python** using the **Django** framework.
- **Package Manager**: We use **uv** to manage Python packages.

### Dependencies

The Python backend relies on the following services:

1. **PostgreSQL**: Used as the database.
2. **Blob Storage**: We use **SeaweedFS**, an S3-compatible storage server.

These services can either be run inside Docker Compose or directly on your local machine. Even when running the Python backend locally, it's recommended to use Docker Compose for spinning up the supporting services (e.g., PostgreSQL and SeaweedFS). Ensure your environment file is properly configured when doing so.

### Frontend

- **Language/Framework**: The frontend is written in **TypeScript**, with Tailwind for CSS.
- **Runtime**: We use **Bun** to manage the JavaScript environment.

To start the development server:

```bash
bun run dev
```

Ensure that Bun is installed before proceeding.

### UI Components

Pages are built from the shared component library. See
[Frontend (UI)](AGENTS.md#frontend-ui) in AGENTS.md. A running development
server shows every component at `/design-system/`.

## Third-Party Dependencies

### How a dependency is chosen

A library must be available from a package manager: uv for Python, Bun for
JavaScript, see [ADR-0002](docs/ADR/0002-languages-and-frameworks.md). A new
dependency is added in a pull request, like any other change.

### How dependencies are obtained

- **Python**: from PyPI with uv. `pyproject.toml` has the version ranges and
  `uv.lock` the exact versions and hashes. CI and the Docker image install with
  `uv sync --locked`.
- **JavaScript**: from npm with Bun. `package.json` has the version ranges and
  `bun.lock` the exact versions and hashes. The Docker image installs with
  `bun install --frozen-lockfile`. The Keycloak theme has its own `package.json`
  and `bun.lock` in `keycloak/`.
- **Docker base images**: set in the `Dockerfile`. The Python and Bun images are
  pinned by digest. The Alpine image, used only during the build, is set by
  version tag. The Chainguard images follow `latest`, because they are rebuilt
  daily with security fixes.
- **System packages**: from the Debian, Alpine and Wolfi package repositories
  when the image is built, in the version that is current then. The libraries and
  fonts for PDF files in the production image come from Wolfi.
- **Service images**: PostgreSQL, Valkey and Caddy are set by version tag in
  `docker-compose.yml`.
- **Binaries in the image**: cosign and osv-scanner are downloaded at a fixed
  version. The build checks the checksum of cosign and the build provenance of
  osv-scanner.
- **GitHub Actions**: third-party actions are pinned to a commit hash.

Never edit a lock file by hand. Use `uv` or `bun`.

### How dependencies are tracked

- Dependabot looks for new versions every day. It opens pull requests for the
  packages in `uv.lock` and in the root `bun.lock`, the GitHub Actions, and the
  Bun and Alpine base images. The settings are in `.github/dependabot.yml`. The
  Python base image, cosign and osv-scanner are updated by hand.
- Dependabot alerts tell the maintainers about known vulnerabilities in the
  packages of `uv.lock` and `package.json`.
- CI generates SBOMs of `uv.lock`, `bun.lock` and the container image for each
  release, in CycloneDX and SPDX. They are published on the
  [sbomify trust center](https://trust.sbomify.com/product/sbomify/).

## Development Standards

### Python Backend

1. **Linting**: All Python code must pass linting.
2. **Testing**: Unit tests and integration tests are mandatory for all Python code. See the [test policy](CONTRIBUTING.md#tests).

### JavaScript Development

1. **TypeScript**: All frontend code must be written in TypeScript to catch issues early.
2. **Linting**: Frontend code is linted using Bun.

## Error Tracking

We use **Sentry** to catch and track bugs in both the backend and frontend. Ensure that your code references Sentry correctly to capture errors.

## Getting Started

1. Run `./bin/developer_mode.sh start` to start all necessary services.
2. Configure your environment file as needed.
3. Install dependencies for:
   - Python: Use `uv sync`.
   - JavaScript: Install Bun and run `bun install`.
4. Run the backend or frontend as needed, ensuring proper linting and tests are in place.

Follow these principles and standards to ensure smooth development and maintain high code quality.

### Tests & Code Quality

#### Python

- Linting: `uv run ruff check && uv run ruff format`
- Tests: `uv run pytest`

#### TypeScript

- Linting: `bun run lint`
- Tests: `bun test`
