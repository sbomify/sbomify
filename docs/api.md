# API

The API documentation is part of every sbomify installation. On
[app.sbomify.com](https://app.sbomify.com/api/v2/docs) and on your own, it is at:

- Interactive API docs (Swagger UI): `/api/v2/docs`
- OpenAPI specification: `/api/v2/openapi.json`

## API versions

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

## Aggregated SBOM Downloads

Download aggregated SBOMs for products and releases with format selection:

```bash
# Download release SBOM in CycloneDX 1.6 (default)
curl "https://app.sbomify.com/api/v2/releases/{release_id}/download"

# Download release SBOM in SPDX 2.3
curl "https://app.sbomify.com/api/v2/releases/{release_id}/download?format=spdx"

# Download release SBOM in SPDX 3.0
curl "https://app.sbomify.com/api/v2/releases/{release_id}/download?format=spdx&version=3.0"

# Download release SBOM in CycloneDX 1.7
curl "https://app.sbomify.com/api/v2/releases/{release_id}/download?format=cyclonedx&version=1.7"

# Download product SBOM in SPDX 2.3
curl "https://app.sbomify.com/api/v2/products/{product_id}/download?format=spdx&version=2.3"
```

**Supported formats and versions:**

| Format    | Versions | Default |
| --------- | -------- | ------- |
| CycloneDX | 1.6, 1.7 | 1.6     |
| SPDX      | 2.3, 3.0 | 2.3     |
