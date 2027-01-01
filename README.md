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

For detailed information about the deployment process, including:

- CI/CD workflow
- Environment setup
- Storage configuration

See [docs/deployment.md](docs/deployment.md).

For full production deployment instructions, see [the deployment guide](docs/deployment.md).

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

### Authentication During Development

For local development, authentication is handled through Django's admin interface:

```bash
# Create a superuser for local development
docker compose \
    -f docker-compose.yml \
    -f docker-compose.dev.yml exec \
    sbomify-backend \
    uv run python manage.py createsuperuser
```

Then access the admin interface at `http://localhost:8000/admin` to log in.

> **Note**: Production environments use different authentication methods. See [docs/deployment.md](docs/deployment.md) for production authentication setup.

### Development Prerequisites

- Python 3.13+
- uv (Python package manager)
- Docker (for running PostgreSQL and SeaweedFS)
- Bun (for JavaScript development)

#### Installing uv

- Install uv using the official installer:

```bash
curl -LsSf https://astral.sh/uv/install.sh | sh
```

- Verify the installation:

```bash
uv --version
```

#### Installing Dependencies

- Install Python dependencies using uv:

```bash
# Install all dependencies including development dependencies
uv sync

# Run commands using uv
uv run python manage.py --help
```

- Install JavaScript dependencies using Bun:

```bash
bun install
```

### API Documentation

The API documentation is available at:

- Interactive API docs (Swagger UI): `http://localhost:8000/api/v2/docs`
- OpenAPI specification: `http://localhost:8000/api/v2/openapi.json`

#### API versions

v2 serves the v1 operations in the product's own words, apart from the
internal routes the app uses for itself, which stay on v1 only. If you call v1
from a script, SDK or CI job, nothing breaks: v1 stays byte for byte as it is,
and its docs are still at `/api/v1/docs`. The main changes when you move to v2
are below; the v2 OpenAPI document at `/api/v2/openapi.json` is the full list.

- **Paths:** the `/sboms` prefix becomes `/artifacts`, and the `/sbom/` and
  `/artifact/` segments under it drop away. An artifact's releases move from
  `/sboms/{sbom_id}/releases` to `/artifacts/{artifact_id}/releases`, and the
  access request routes move from `/teams/{team_key}/access-request` to
  `/workspaces/{workspace_key}/access-request`, with their `/nda` and
  `/sign-nda` children.
- **Path parameters:** `team_key` becomes `workspace_key` and `sbom_id` becomes
  `artifact_id`. A hand-written URL keeps the same shape; a generated client's
  argument names change.
- **Request and response fields:** `team_id`, `team_key`, `team_name` and
  `is_default_team` become `workspace_id`, `workspace_key`, `workspace_name` and
  `is_default_workspace`, in both directions. v1 already sends
  `is_default_workspace` beside `is_default_team`.
- **Error codes:** `NO_CURRENT_TEAM`, `TEAM_NOT_FOUND` and `TEAM_MISMATCH`
  become `NO_CURRENT_WORKSPACE`, `WORKSPACE_NOT_FOUND` and `WORKSPACE_MISMATCH`.
- **Schema names:** every schema with `Team` in its name says `Workspace`
  instead, for example `TeamSchema` becomes `WorkspaceSchema` and
  `TeamPatchSchema` becomes `WorkspacePatchSchema`.

Every v1 response carries a `Deprecation` header and a `Link` to the v2 docs.
No date for retiring v1 has been set yet. When there is one, v1 responses will
carry a `Sunset` header with it.

The API provides endpoints for managing:

- **SBOMs**: Upload, retrieve, and manage Software Bill of Materials
- **Documents**: Upload, retrieve, and manage document artifacts
- **Components**: Manage components that contain SBOMs or documents
- **Products**: Organize and group components
- **Workspaces**: User management and access control

#### Aggregated SBOM Downloads

Download aggregated SBOMs for products and releases with format selection:

```bash
# Download release SBOM in CycloneDX 1.6 (default)
curl "https://app.sbomify.com/api/v1/releases/{release_id}/download"

# Download release SBOM in SPDX 2.3
curl "https://app.sbomify.com/api/v1/releases/{release_id}/download?format=spdx"

# Download release SBOM in SPDX 3.0
curl "https://app.sbomify.com/api/v1/releases/{release_id}/download?format=spdx&version=3.0"

# Download release SBOM in CycloneDX 1.7
curl "https://app.sbomify.com/api/v1/releases/{release_id}/download?format=cyclonedx&version=1.7"

# Download product SBOM in SPDX 2.3
curl "https://app.sbomify.com/api/v1/products/{product_id}/download?format=spdx&version=2.3"
```

**Supported formats and versions:**

| Format    | Versions | Default |
| --------- | -------- | ------- |
| CycloneDX | 1.6, 1.7 | 1.6     |
| SPDX      | 2.3, 3.0 | 2.3     |

These endpoints are available when running the development server.

### Setup

Configure environment variables by setting them in your shell or using Docker Compose override files.

**Important: Add to `/etc/hosts`**

For the development environment to work properly with Keycloak authentication, you must add the following entry to your `/etc/hosts` file:

```bash
127.0.0.1   keycloak
```

Start the development environment (recommended method):

```bash
./bin/developer_mode.sh build
./bin/developer_mode.sh start
```

Create a local admin account:

```bash
docker compose \
    -f docker-compose.yml \
    -f docker-compose.dev.yml exec \
    -e DJANGO_SUPERUSER_USERNAME=sbomifyadmin \
    -e DJANGO_SUPERUSER_PASSWORD=sbomifyadmin \
    -e DJANGO_SUPERUSER_EMAIL=admin@sbomify.com \
    sbomify-backend \
    uv run python manage.py createsuperuser --noinput
```

Access the application:

- Admin interface: `http://localhost:8000/admin`
- Main application: `http://localhost:8000`

> **Note**: For production deployment information, see [docs/deployment.md](docs/deployment.md).

#### Alternative: Running Locally (without Docker for Django)

- Start required services in Docker:

```bash
# Start both PostgreSQL and SeaweedFS
docker compose -f docker-compose.yml -f docker-compose.dev.yml up sbomify-db sbomify-s3 -d
```

- Install dependencies:

```bash
uv sync
bun install  # for JavaScript dependencies
```

- Run migrations:

```bash
uv run python manage.py migrate
```

- Start the development servers:

```bash
# In one terminal, start Django
uv run python manage.py runserver

# In another terminal, start Vite
bun run dev
```

### Configuration

#### Development Server Settings

The application uses Vite for JavaScript development. The following environment
variables control the development servers:

```bash
# Vite development settings
DJANGO_VITE_DEV_MODE=True
DJANGO_VITE_DEV_SERVER_PORT=5170
DJANGO_VITE_DEV_SERVER_HOST=http://localhost

# Static and development server settings
STATIC_URL=/static/
DEV_JS_SERVER=http://127.0.0.1:5170
WEBSITE_BASE_URL=http://127.0.0.1:8000
VITE_API_BASE_URL=http://127.0.0.1:8000
VITE_WEBSITE_BASE_URL=http://127.0.0.1:8000
```

These settings can be configured using environment variables.

#### Keycloak Authentication Setup

Keycloak is now managed as part of the Docker Compose environment. You do not need to run Keycloak manually.

Persistent storage for Keycloak is managed by Docker using a named volume (`keycloak_data`).

##### Keycloak Bootstrapping

Keycloak is automatically bootstrapped using the script at `bin/keycloak-bootstrap.sh` when you start the development environment with Docker Compose. This script uses environment variables (such as `KEYCLOAK_REALM`, `KEYCLOAK_CLIENT_ID`, `KEYCLOAK_ADMIN_USERNAME`, `KEYCLOAK_ADMIN_PASSWORD`, `KEYCLOAK_CLIENT_SECRET`, etc.) to configure the realm, client, and credentials. **You do not need to edit the script itself**. Just set the appropriate environment variables in your Docker Compose configuration to control the bootstrap process.

When running in development mode (using `docker-compose.dev.yml`), the bootstrap script automatically:

- **Disables SSL requirements** for easier local development
- **Creates test users** for authentication testing:
  - **John Doe** - Username: `jdoe`, Password: `foobar123`, Email: `jdoe@example.com`
  - **Steve Smith** - Username: `ssmith`, Password: `foobar123`, Email: `ssmith@example.com`

These development-specific configurations are controlled by the `KEYCLOAK_DEV_MODE` environment variable and are only applied when running the development Docker Compose stack.

To start Keycloak (and all other services) in development, simply run:

```bash
docker compose -f docker-compose.yml -f docker-compose.dev.yml up
```

Keycloak will be available at <http://keycloak:8080/>.

#### S3 Storage

The application uses S3-compatible storage for storing files and assets. In
development, we use SeaweedFS as a local S3 replacement.

- When running with Docker Compose, everything is configured automatically
- When running locally (Django outside Docker):
  - Make sure SeaweedFS is running via Docker:
    `docker compose -f docker-compose.yml -f docker-compose.dev.yml up sbomify-s3 -d`
  - Set `AWS_ENDPOINT_URL_S3=http://localhost:9000` in your environment variables
  - The buckets are created on startup: `sbomify-media`, `sbomify-sboms`, and
    `AWS_DOCUMENTS_STORAGE_BUCKET_NAME` if you set one

##### Storage Buckets

The application uses separate S3 buckets for different types of content:

- **Media Bucket**: User avatars, workspace logos, and other media assets
- **SBOMs Bucket**: Software Bill of Materials files
- **Documents Bucket**: Document artifacts (specifications, manuals, reports, compliance documents, etc.)
  - If not configured separately, documents will use the SBOMs bucket automatically
  - For production, it's recommended to use a separate bucket for better organization and access control

You can access the SeaweedFS admin UI at:

- `http://localhost:23646`
- No login required. Do not expose this port outside your machine.

The S3 credentials for development are `minioadmin`/`minioadmin`, set in
`bin/seaweedfs-s3.json`. If you change the bucket names, update the anonymous
read scope in that file to match.

##### Production Storage Configuration

For production deployments, you can configure separate S3 buckets for documents:

```bash
# Optional: Configure dedicated documents bucket (recommended for production)
export AWS_DOCUMENTS_ACCESS_KEY_ID="your-documents-access-key"
export AWS_DOCUMENTS_SECRET_ACCESS_KEY="your-documents-secret-key"
export AWS_DOCUMENTS_STORAGE_BUCKET_NAME="your-documents-bucket"
export AWS_DOCUMENTS_STORAGE_BUCKET_URL="https://your-documents-bucket.s3.region.amazonaws.com"

# If not configured, documents will automatically use the SBOMs bucket
export AWS_SBOMS_ACCESS_KEY_ID="your-sboms-access-key"
export AWS_SBOMS_SECRET_ACCESS_KEY="your-sboms-secret-key"
export AWS_SBOMS_STORAGE_BUCKET_NAME="your-sboms-bucket"
export AWS_SBOMS_STORAGE_BUCKET_URL="https://your-sboms-bucket.s3.region.amazonaws.com"
```

Benefits of separate buckets:

- **Security**: Different access policies for SBOMs vs documents
- **Organization**: Clear separation of content types
- **Backup**: Independent backup strategies for different data types

#### Dependency Track Integration

sbomify supports integration with [Dependency Track](https://dependencytrack.org/) for advanced vulnerability management and analysis. Dependency Track integration is available for Business and Enterprise plans.

**Note:** Dependency Track only supports CycloneDX format SBOMs. SPDX SBOMs will automatically use OSV scanning regardless of workspace configuration.

##### Environment-Based Project Naming

When using a shared Dependency Track instance across multiple environments (development, staging, production), sbomify automatically prefixes project names with the environment to help differentiate them:

**Examples:**

- **Production** (`https://app.sbomify.com`): `prod-sbomify-{component-id}`
- **Staging** (`https://staging.sbomify.com`): `staging-sbomify-{component-id}`
- **Development** (`https://dev.sbomify.com`): `dev-sbomify-{component-id}`
- **Local** (`http://localhost:8000`): `local-sbomify-{component-id}`

**Custom Environment Prefix:**
You can override the automatic detection by setting the `DT_ENVIRONMENT_PREFIX` environment variable:

```bash
export DT_ENVIRONMENT_PREFIX="my-custom-env"
# Results in: my-custom-env-sbomify-{component-id}
```

This makes it easy to identify which environment a project belongs to when viewing your Dependency Track dashboard.

##### Required Permissions

To integrate with Dependency Track, you need to create an API token with the following permissions:

- `BOM_UPLOAD`
- `PROJECT_CREATION_UPLOAD`
- `VIEW_PORTFOLIO`
- `VIEW_VULNERABILITY`
- `PORTFOLIO_MANAGEMENT`, so sbomify can group projects into collections and retire the versions it no longer tracks. Without it scans still work, and projects stay flat and active.

You can create a token under **Administration → Access Management** in your Dependency Track instance (use the workspace management interface there).

##### Project Layout and Tracked Versions

Each SBOM sbomify sends to Dependency Track is a project version named `{prefix}-sbomify-{component-id}`, with the SBOM's ID as the version. sbomify groups them as a tree:

- `{prefix}-sbomify-workspace-{workspace-key}`: a collection for the workspace, holding
- `{prefix}-sbomify-component-{component-id}`: a collection for each component, holding that component's SBOM versions.

Collections carry no BOM; Dependency Track sums their children.

sbomify tracks the newest SBOM of each format for a component and every SBOM a release it still monitors ships, including the releases those link to. A release stops counting once it is withdrawn, archived, replaced by a release on the same line, or past its end of support or end of life. Tracked versions stay active, and the newest of them is marked latest. Every other version is set inactive, never deleted: Dependency Track stops analysing it and keeps its findings and audit history. A version comes back when a release that sbomify monitors ships it again. The scheduled scans cover the same SBOMs.

Each change to a release, its links or its artifacts queues an update of the component versions it touches. If Dependency Track is unreachable, sbomify retries for about four hours. After a longer outage, run the backfill below.

New uploads land in the tree as they arrive. To bring projects uploaded before this in line, run the backfill, first as a dry run:

```bash
python manage.py dt_tracked_scope --dry-run
python manage.py dt_tracked_scope
```

`--server=<name>` and `--workspace=<key>` limit it. It is safe to run again.

##### DT Configuration

1. **Add Dependency Track Server** via Django admin:
   - Navigate to `/admin/vulnerability_scanning/dependencytrackserver/`
   - Click "Add Dependency Track Server"
   - Fill in the server details:
     - **Name**: Friendly name for the server
     - **URL**: Base URL of your Dependency Track instance
     - **API Key**: Token with required permissions
     - **Priority**: Lower numbers = higher priority for load balancing
     - **Max Concurrent Scans**: Maximum number of simultaneous SBOM uploads

2. **Configure Workspace Settings**:
   - Business/Enterprise workspaces can choose Dependency Track in **Settings → Integrations**
   - Enterprise workspaces can optionally configure custom Dependency Track instances
   - Business workspaces use the shared server pool

##### DT Features

- **Automatic Vulnerability Scanning**:
  - Community workspaces: Weekly vulnerability scans using OSV
  - Business/Enterprise workspaces: Vulnerability updates every 12 hours using Dependency Track
- **Load Balancing**: Distribute scans across multiple Dependency Track servers
- **Health Monitoring**: Automatic server health checks and capacity management
- **Historical Tracking**: Complete scan result history for trend analysis
- **Unified Results**: Consistent vulnerability data format across OSV and Dependency Track

### Running test cases

The tests run in Docker. Start the test services first:

```bash
docker compose -f docker-compose.tests.yml up -d
```

Then run the tests in the `tests` container:

```bash
# Run all tests with coverage
docker compose -f docker-compose.tests.yml exec tests uv run coverage run -m pytest

# Run specific test groups
docker compose -f docker-compose.tests.yml exec tests uv run pytest sbomify/apps/core/tests/
docker compose -f docker-compose.tests.yml exec tests uv run pytest sbomify/apps/sboms/tests/
docker compose -f docker-compose.tests.yml exec tests uv run pytest sbomify/apps/teams/tests/

# Run with debugger on failure
docker compose -f docker-compose.tests.yml exec tests uv run pytest --pdb -x -s

# Generate coverage report
docker compose -f docker-compose.tests.yml exec tests uv run coverage report
```

CI runs the tests on every pull request. The coverage target is 80%:
`coverage report` fails below it.

### E2E Snapshot (Screenshot) Tests

The project includes end-to-end snapshot tests that capture screenshots of the UI and compare them against baseline images. This helps ensure visual consistency across different screen sizes and after code changes.

#### Prerequisites for E2E Tests

Before running e2e snapshot tests, you need to:

**Build JavaScript assets:**

```bash
bun run build
```

This ensures that all static assets (JavaScript, CSS) are up-to-date before taking screenshots.

#### Writing Snapshot Tests

Here's an abstract example of how to write a snapshot test:

```python
@pytest.mark.django_db
@pytest.mark.parametrize("width", [1920, 992, 576, 375])
class TestYourPageSnapshot:
    def test_your_page_snapshot(
        self,
        authenticated_page,
        your_test_fixtures,  # noqa: F811
        snapshot,
        width: int,
    ) -> None:
        # Navigate to the page you want to test
        authenticated_page.goto("/your-page")
        authenticated_page.wait_for_load_state("networkidle")

        # Get or create baseline screenshot (stored in __snapshots__)
        baseline = snapshot.get_or_create_baseline_screenshot(authenticated_page, width=width)

        # Take current screenshot
        current = snapshot.take_screenshot(authenticated_page, width=width)

        # Compare screenshots
        snapshot.assert_screenshot(baseline.as_posix(), current.as_posix())
```

**Key components:**

- Use `@pytest.mark.django_db` to enable database access
- Use `@pytest.mark.parametrize("width", [...])` to test multiple screen sizes
- Inject the `authenticated_page` fixture for browser automation
- Inject the `snapshot` fixture for screenshot management
- Use `get_or_create_baseline_screenshot()` to get the baseline (creates it if missing)
- Use `take_screenshot()` to capture the current state
- Use `assert_screenshot()` to compare them

#### Running E2E Snapshot Tests

After building assets, you can use the dedicated E2E docker-compose stack to run snapshot tests:

```bash
# Start the test stack (database, chromium, and tests container)
docker compose -f docker-compose.tests.yml up -d

# Run all E2E snapshot tests inside the tests container
docker compose -f docker-compose.tests.yml exec tests uv run pytest sbomify/apps/<APP>/tests/e2e/

# Run a single E2E snapshot test (example)
docker compose -f docker-compose.tests.yml exec tests uv run pytest \
  sbomify/apps/<APP>/tests/e2e/test_your_page.py::TestYourPageSnapshot::test_your_page_snapshot[1920]
```

#### Working with Snapshot Tests

**New Tests**
When you write a new snapshot test, it will automatically create baseline screenshots in the `__snapshots__` directory (located at `sbomify/apps/<APP_NAME>/tests/e2e/__snapshots__/`). Simply run the test and verify that the generated screenshots look correct.

**Existing Tests - Passing**
If the test already exists and passes, everything is working as expected. No action needed.

**Existing Tests - Failing**
If a test fails, check the `__diffs__` directory (located at `sbomify/apps/<APP_NAME>/tests/e2e/__diffs__/`) to see what changed. The diff images show the differences between the baseline and current screenshots.

**Updating Outdated Snapshots**
If the diff screenshot in `__diffs__` shows that the new visual state is correct (i.e., the baseline snapshot is outdated), you need to update the baseline:

1. Delete the outdated snapshot file from `__snapshots__`
2. Re-run the test - it will automatically recreate the baseline screenshot with the current state

**Example:**

```bash
# Delete outdated snapshot
rm sbomify/apps/<APP_NAME>/tests/e2e/__snapshots__/test_your_page_snapshot[1920].jpg

# Re-run the test to create new baseline
uv run pytest sbomify/apps/<APP_NAME>/tests/e2e/test_your_page.py::TestYourPageSnapshot::test_your_page_snapshot
```

For a real-world example, see `sbomify/apps/core/tests/e2e/test_dashboard.py`.

### Test Data Management

The application includes management commands to help set up and manage test data in your development environment:

```bash
# Create a test environment with sample SBOM data
# If no workspace is specified, the first workspace in the database is used
# (the management command retains the legacy --team-id flag name for compatibility)
python manage.py create_test_sbom_environment

# Create test environment for a specific workspace (still uses the legacy --team-id flag)
python manage.py create_test_sbom_environment --team-id=your_team_id

# Clean up existing test data and create fresh environment
python manage.py create_test_sbom_environment --clean

# Clean up all test data across all workspaces
python manage.py cleanup_test_sbom_environment

# Clean up test data for a specific workspace (still uses the legacy --team-id flag)
python manage.py cleanup_test_sbom_environment --team-id=your_team_id

# Preview what would be deleted (dry run)
python manage.py cleanup_test_sbom_environment --dry-run
```

These commands will:

1. Create test products and components
2. Load real SBOM data from test files (both SPDX and CycloneDX formats)
3. Set up proper relationships between all entities
4. Allow you to clean up test data when needed

The test data is grouped by source (e.g., hello-world and sbomify) rather than by format, so each component will have both SPDX and CycloneDX SBOMs attached to it.

Note: You must have at least one workspace in the database to use these commands without specifying the legacy `--team-id` flag.

### JS build tooling

For frontend JS work, setting up JS tooling is required.

#### Bun

```bash
curl -fsSL https://bun.sh/install | bash
```

In the project folder at the same level as `package.json`:

```bash
bun install
```

#### Linting

For JavaScript/TypeScript linting:

```bash
# Check for linting issues (used in CI and can be run locally)
bun lint

# Fix linting issues automatically (local development only)
bun lint-fix
```

#### Run vite dev server

```bash
bun run dev
```

### Pre-commit Checks

The project uses pre-commit hooks to ensure code quality and consistency. The hooks check for:

- Code formatting (ruff-format)
- Python linting (ruff)
- Security issues (bandit)
- Markdown formatting
- TypeScript type checking
- JavaScript/TypeScript linting
- Merge conflicts
- Debug statements

To set up pre-commit:

- Install pre-commit hooks:

```bash
uv run pre-commit install
```

- Run pre-commit checks manually:

```bash
# Check all files
uv run pre-commit run --all-files

# Check staged files only
uv run pre-commit run
```

## Production Deployment

### Production Prerequisites

- Docker and Docker Compose
- S3-compatible storage (like Amazon S3 or Google Cloud Storage)
- PostgreSQL database
- Reverse proxy (e.g., Nginx) for production deployments

### Docker Compose Configuration

Use `docker-compose.yml` with `bin/deploy.sh`. The [deployment guide](docs/deployment.md)
has the steps, the environment variables and the secrets you need to set.
