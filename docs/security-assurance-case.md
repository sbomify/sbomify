# Security assurance case

This page argues that sbomify meets its
[security requirements](security-requirements.md). It names the threats, the trust
boundaries, the design principles and the common weaknesses, and it links to the
code that answers each one. The parts of the system are in
[architecture.md](architecture.md).

The argument comes from the source code and its tests. This page is not the report
of a penetration test or of an outside audit. What sbomify does not protect against
is listed under
[What you cannot expect](security-requirements.md#what-you-cannot-expect).

## What we protect

- Private and gated artifacts, advisories that are not published, and workspace
  settings.
- The bytes of each artifact. Customers compare them with a signature or a hash.
- Sessions, tokens, download links and the credentials of connected services.
- The audit log.
- The separation between workspaces.

## Threat model

| Threat | Answer | Code |
| --- | --- | --- |
| A member of one workspace reads or changes another one | The role is looked up for the workspace that owns the object, not for the one in the session. A workspace token is refused outside its workspace. | [authz.py](../sbomify/apps/core/authz.py), [tests](../sbomify/apps/teams/tests/test_cross_workspace_authz.py) |
| A visitor or guest reaches a private or gated component | One function decides about visibility, access request and NDA. Guests hold no role right at all. | [access_control.py](../sbomify/apps/core/services/access_control.py) |
| A member gives themselves more rights | Each action has a fixed list of roles. An admin cannot invite an owner, or change or remove one. | [authz.py](../sbomify/apps/core/authz.py), [permissions.py](../sbomify/apps/teams/permissions.py) |
| Someone takes over an account with a false email address | Only an address confirmed by the provider can join an existing account, and only if that account owns the address. Deleted accounts stay closed. | [adapters.py](../sbomify/apps/core/adapters.py) |
| A token leaks | Tokens have scopes, a workspace and an expiry. The database has only hashes. Deleting a token ends it. | [models.py](../sbomify/apps/access_tokens/models.py), [utils.py](../sbomify/apps/access_tokens/utils.py) |
| A foreign CI job publishes to a component | The GitHub token must have the right signature, issuer and audience, and match a repository that an admin bound to the component. | [oidc/utils.py](../sbomify/apps/oidc/utils.py), [oidc/permissions.py](../sbomify/apps/oidc/permissions.py) |
| Text in an artifact steers an AI agent | Tools for deleting, administering and approving cannot be registered. Long text from artifacts is cut, and the agent is told to treat it as data. With the AI agent scope, a person approves what the agent proposes. | [registry.py](../sbomify/apps/mcp/registry.py), [tests](../sbomify/apps/mcp/tests/test_security.py) |
| A hostile file attacks the parser or the reader | Size limits, schema checks and a safe XML parser. Only a short list of file types opens in the browser. | [vex_formats.py](../sbomify/apps/vulnerability_scanning/vex_formats.py), [content_safety.py](../sbomify/apps/documents/content_safety.py) |
| A user makes sbomify call an internal address | Hosts chosen by users must resolve to public addresses. Custom domain checks follow no redirects. | [net.py](../sbomify/apps/core/net.py), [remote.py](../sbomify/apps/tea/services/remote.py), [teams/tasks](../sbomify/apps/teams/tasks/__init__.py) |
| Someone asks for certificates for foreign host names | Caddy asks the app first. The app knows only its own names and the custom domains of workspaces. | [Caddyfile](../Caddyfile), [middleware.py](../sbomify/apps/core/middleware.py) |
| Someone sends a false billing event | The webhook needs a valid Stripe signature. Without a configured secret it refuses everything. | [billing/views.py](../sbomify/apps/billing/views.py) |
| Someone changes the audit log to hide an act | Database triggers refuse changes, and each entry has a hash over the one before it. | [audit/db.py](../sbomify/apps/audit/db.py), [tests](../sbomify/apps/audit/tests/test_db_guards.py) |
| A caller uses up the server | Rate limits for each token and address. Limits on size, time and parallel MCP requests. | [throttling.py](../sbomify/apps/access_tokens/throttling.py), [asgi.py](../sbomify/asgi.py) |
| A build step or a dependency is replaced | Lock files, pinned actions and a signed build record for each published image. | [ci-cd.yml](../.github/workflows/ci-cd.yml), [dependabot.yml](../.github/dependabot.yml) |

## Attack surface

| Entry point | Who can reach it | First check |
| --- | --- | --- |
| Public pages, `/.well-known/`, TEA and CSAF | Everyone | The host name must be known. Only public data is listed. |
| Workspace pages | Signed-in people | Session cookie, CSRF token and role. |
| `/api/v1/` and `/api/v2/` | Everyone, more with a token or session | Rate limit, then token or session, then role. A wrong token gets 401, also on public routes. |
| GitHub token exchange | Everyone | Signature, issuer, audience and expiry of the GitHub token. |
| `/mcp` | Holders of a token | Token and rate limit, before the body is read. |
| `/ws/` | Signed-in people | Session at connect, and the workspace role for workspace updates. Clients cannot send commands. |
| Signed download links | Whoever has the link | Signature, age, and whether the person it was made for still has access. |
| Billing webhook | Everyone | Stripe signature. |
| `/admin/` and `/ops/` | Staff accounts | Staff flag. `/ops/` answers 404 to others. |
| `/api/v1/internal/` | Private addresses | Caddy answers 403 to others. |
| Uploaded files, read later by the worker | People and CI jobs with the publish right | Size and format at upload. Scanners run as child processes with a time limit. |
| Answers of outside services | The service | A time limit. The host is fixed in the code, set by staff, or must be a public address. |

## Trust boundaries

1. **Internet to Caddy.** Nothing from outside is trusted. Caddy ends TLS and
   replaces the client address header.
2. **Caddy to the web process.** The app accepts forwarding headers only from the
   addresses in `TRUSTED_PROXIES`. It checks the host name again itself
   ([middleware.py](../sbomify/apps/core/middleware.py)).
3. **Signed in to allowed.** A valid session or token says who you are. It gives no
   right. Each action is checked against a role in the workspace.
4. **Workspace to workspace.** All workspaces share one database. The application
   keeps them apart.
5. **Application to data stores.** Only the application should reach PostgreSQL,
   Valkey and the private buckets. Whoever gets past this boundary can read all
   workspaces, so these stores stay on a private network.
6. **Application to outside services.** Answers are data. They can add
   vulnerabilities to a report, but they cannot give rights.
7. **Uploaded content to everything else.** An artifact can come from a third party.
   It is stored as it is, and read with limits.
8. **Workspace to installation staff.** Staff can see all workspaces. Workspace
   roles never give staff rights.

## Secure design principles

The first eight are the principles of Saltzer and Schroeder.

| Principle | How sbomify applies it |
| --- | --- |
| Economy of mechanism | One application, one list of actions and roles, one function for component visibility. The linter refuses new code that goes around them ([pyproject.toml](../pyproject.toml), rule TID251). |
| Fail-safe defaults | No membership means no access. An unknown action raises an error. A component row is private unless code says otherwise. `DEBUG` is off by default. The API refuses calls when the rate limit store is down. A production start with a published sample secret is refused. |
| Complete mediation | The role is read from the database for each check ([utils.py](../sbomify/apps/core/utils.py), `verify_item_access`). Signed links check the access of the user again. An open WebSocket closes when the access ends ([consumers.py](../sbomify/apps/core/consumers.py)). |
| Open design | The code, the roles and this page are public. Security depends on keys and tokens that each installation sets itself. |
| Separation of privilege | A gated component needs an approval and, if there is an NDA, a signature. With the AI agent scope, an agent proposes and a person approves. Inviting an owner needs an owner. |
| Least privilege | Five roles and a separate CI identity. Tokens with scopes. An OAuth agent only reads. The containers run without root, and the chart drops all capabilities and mounts the root file system read only ([values.yaml](../charts/sbomify/values.yaml)). |
| Least common mechanism | Cache, job queue and live updates use separate Valkey databases. Each agent and CI job can have its own token and limit. A Trust Center session on a custom domain reaches only that workspace ([trust_center_session.py](../sbomify/apps/core/services/trust_center_session.py)). |
| Psychological acceptability | Sign-in uses the provider people already have. Token forms offer presets and a 90 day expiry. GitHub Actions can publish with no secret to store. |
| Limited attack surface | The production image has no shell and no package manager ([Dockerfile](../Dockerfile)). Compose publishes only Caddy. Dangerous tools do not exist at `/mcp`. |
| Input validation with allow lists | Known schemas for SBOMs, known host names, known file types for the browser, known roles by database constraint, known token scopes. |

## OWASP Top 10

The names are those of the [2025 edition](https://top10.owasp.org/2025).

| Weakness | How it is countered |
| --- | --- |
| A01 Broken access control | Central actions and roles, the visibility function, CSRF tokens and SameSite cookies. Requests to hosts chosen by users go to public addresses only. |
| A02 Security misconfiguration | Production settings are the default: secure cookies, HTTPS redirect, HSTS, `nosniff` and frame protection ([settings.py](../sbomify/settings.py)). The chart refuses to install without its secrets ([_validation.tpl](../charts/sbomify/templates/_validation.tpl)). |
| A03 Software supply chain failures | Lock files for Python and JavaScript. Daily update checks. Actions pinned to a commit, except our own. SBOMs and signed build records for the images. |
| A04 Cryptographic failures | HTTPS at the edge. Tokens stored as SHA-256 hashes. Credentials of connected services are encrypted with a key that is kept outside the database. An external database must show a valid certificate by default. The installation sets the algorithm of a token, never the token itself. |
| A05 Injection | The Django ORM, and parameters in hand-written SQL. Templates escape output. Markdown is escaped before it is turned into HTML ([_public_helpers.py](../sbomify/apps/compliance/views/_public_helpers.py)). Programs start without a shell. CSV exports disarm formulas ([csv_exports.py](../sbomify/apps/core/services/csv_exports.py)). |
| A06 Insecure design | This threat model, the [decision records](ADR), and limits on rate, size and time. |
| A07 Authentication failures | Sign-in is left to an OIDC provider, where a second factor and lockout belong. Tokens expire. A refused token is logged. |
| A08 Software or data integrity failures | Artifacts are never changed and have a SHA-256 hash. Signatures and attestations can be checked ([verification.py](../sbomify/apps/plugins/builtins/verification.py)). Webhooks and links are signed. |
| A09 Security logging and alerting failures | Audit log, token log and MCP log. Secrets are removed from access logs and error reports ([logging_filters.py](../sbomify/logging_filters.py), [sentry_config.py](../sbomify/sentry_config.py)). Alerts are set up by the operator. |
| A10 Mishandling of exceptional conditions | An outage of the database gives 503, not an open door ([backend_unavailable.py](../sbomify/apps/core/backend_unavailable.py)). Calls to outside services have time limits. Error pages in production show no stack trace. |

## How this is checked

- [CI](../.github/workflows/ci-cd.yml) runs the test suite, strict type checks, the
  linter and bandit on each pull request. The suite has tests for
  [roles and scopes](../sbomify/apps/core/tests/test_authz.py), for the
  [separation of workspaces](../sbomify/apps/teams/tests/test_cross_workspace_authz.py),
  for [`/mcp`](../sbomify/apps/mcp/tests/test_security.py) and for the
  [audit log triggers](../sbomify/apps/audit/tests/test_db_guards.py).
- [CodeQL](../.github/workflows/codeql.yml) and
  [OpenGrep](../.github/workflows/opengrep.yaml) scan the code on pull requests and
  each week. [Scorecard](../.github/workflows/scorecards.yml) checks the repository
  each week.

## Keeping this page true

Change this page in the same pull request when you add an entry point, an outside
service, a stored secret, a role or a new kind of uploaded file.
