# Dependency Track

sbomify supports integration with [Dependency Track](https://dependencytrack.org/) for advanced vulnerability management and analysis. Dependency Track integration is available for Business and Enterprise plans.

**Note:** Dependency Track only supports CycloneDX format SBOMs. SPDX SBOMs will automatically use OSV scanning regardless of workspace configuration.

## Environment-Based Project Naming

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

## Required Permissions

To integrate with Dependency Track, you need to create an API token with the following permissions:

- `BOM_UPLOAD`
- `PROJECT_CREATION_UPLOAD`
- `VIEW_PORTFOLIO`
- `VIEW_VULNERABILITY`
- `PORTFOLIO_MANAGEMENT`, so sbomify can group projects into collections and retire the versions it no longer tracks. Without it scans still work, and projects stay flat and active.

You can create a token under **Administration → Access Management** in your Dependency Track instance (use the workspace management interface there).

## Project Layout and Tracked Versions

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

## Configuration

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

## Features

- **Automatic Vulnerability Scanning**:
  - Community workspaces: Weekly vulnerability scans using OSV
  - Business/Enterprise workspaces: Vulnerability updates every 12 hours using Dependency Track
- **Load Balancing**: Distribute scans across multiple Dependency Track servers
- **Health Monitoring**: Automatic server health checks and capacity management
- **Historical Tracking**: Complete scan result history for trend analysis
- **Unified Results**: Consistent vulnerability data format across OSV and Dependency Track
