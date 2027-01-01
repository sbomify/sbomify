# Documentation

## Use sbomify

- [API](api.md): the API documentation, the move from v1 to v2, and SBOM downloads
- [API access tokens](access-tokens.md): create tokens, limit what they can do, replace them
- [MCP server](mcp.md): let AI agents read and publish in a workspace
- [Integrations](integrations.md): show a compliance programme from another tool in the Trust Center
- [Audit log](audit-log.md): who did what in a workspace

## Run sbomify

- [Deployment](deployment.md): run it with Docker Compose
- [Helm chart](../charts/sbomify/README.md): run it on Kubernetes
- [Verify a release](verifying-releases.md): check that a release comes from this project
- [Dependency Track](dependency-track.md): connect a server and give it the right permissions

## Work on sbomify

- [Contributing](../CONTRIBUTING.md): report a bug, and what a pull request needs
- [Development setup](development/setup.md): from a clone to a running sbomify
- [Testing](development/testing.md): run the tests, screenshot tests and test data
- [Developer guide](../DEVELOPER.md): the stack, and how dependencies are handled
- [AGENTS.md](../AGENTS.md): the architecture and the conventions of the code
- [UI changes](ui-change-considerations.md): what to check when you change a page or a component
- [Billing](billing.md), [notifications](notifications.md) and [emails](email-triggers.md): how these parts work

## Decisions and records

- [Architecture Decision Records](ADR): why sbomify is built the way it is
- Reports of the UI migrations: [components](component-library-audit.md),
  [actions](ui-action-audit.md), [branch review](ui-branch-audit.md),
  [prototype](prototype-ui-migration.md) and [Vue to Django](vue-to-django-migration.md)
