# Architecture

This page shows every actor, process, data store and outside service of sbomify,
what each one can do, and how it signs in. What you can expect from sbomify is in
[security-requirements.md](security-requirements.md). Why the design holds is in
[security-assurance-case.md](security-assurance-case.md).

sbomify is one Django application that runs as several processes
([ADR-001](ADR/0001-django-monolith.md)). You can run it with
[Docker Compose](../docker-compose.yml) or with the
[Helm chart](../charts/sbomify/README.md). The chart does not include the
database, Valkey, the object storage or the identity provider. Compose includes
the database and Valkey.

## Diagram

An arrow shows who starts the connection. An arrow to a box means that the process
uses the parts in it. The table says what each part does.

```mermaid
flowchart LR
  subgraph internet["Internet, not trusted"]
    visitor["Visitor"]
    member["Member or guest"]
    staff["Installation staff"]
    client["API client or CI pipeline"]
    agent["AI agent"]
  end

  subgraph build["Build"]
    release["Release pipeline"]
    registry["Container registries"]
  end

  caddy["Caddy"]

  subgraph app["Application"]
    web["Web process: pages, API, MCP, WebSocket"]
    worker["Worker"]
    scheduler["Scheduler"]
    migrations["Migrations job"]
  end

  subgraph data["Data stores, private network"]
    db[("PostgreSQL")]
    valkey[("Valkey or Redis")]
    bucket[("Object storage")]
  end

  subgraph shared["Services used by web and worker"]
    idp["Identity provider"]
    smtp["Mail server"]
    github["GitHub"]
    stripe["Stripe"]
    tools["Slack, Vanta"]
    tea["Remote TEA servers"]
    misc["Sentry, PostHog, telemetry, Turnstile"]
  end

  subgraph scan["Services used by the worker"]
    dt["Dependency-Track"]
    sigstore["Sigstore"]
    feeds["OSV, CISA KEV, ENISA EUVD"]
  end

  acme["Certificate authority"]
  fonts["Google Fonts"]

  internet --> caddy
  internet -- web font --> fonts
  member -- sign in --> idp
  agent -- sign in --> idp
  stripe -- webhook --> caddy
  caddy --> web
  caddy --> acme
  web --> data
  worker --> data
  scheduler --> db
  scheduler --> valkey
  migrations --> db
  web --> shared
  worker --> shared
  worker --> scan
  release --> registry
  app -. pulls image .-> registry
```

## Actors, processes, data stores and services

| Name | Kind | What it can do | How it signs in |
| --- | --- | --- | --- |
| Visitor | Actor | Reads public Trust Center pages, public components, published advisories, and the public API, TEA and CSAF routes. Creates an account. Sends the public contact form. | No sign-in. The API is rate limited by address. |
| Guest | Actor | Reads what a visitor reads, and the gated components of a workspace that approved the access request. Signs the NDA if the workspace has one. | Identity provider, then a session cookie. |
| Member | Actor | Acts inside a workspace by role: operator, member, admin or owner. Each role adds to the one before it ([authz.py](../sbomify/apps/core/authz.py)). | Identity provider, then a session cookie. |
| Installation staff | Actor | Uses `/admin/` and `/ops/`. This covers all workspaces. Sets the Dependency-Track servers. | A session of an account with the staff flag. The first one is made on the server with `createsuperuser` and has a password. |
| API client | Actor | Calls the REST API with the role of the person who made the token. Scopes and the token's workspace can only reduce that. | Personal access token ([access-tokens.md](access-tokens.md)). |
| CI pipeline | Actor | Uploads artifacts to one component. Creates and tags releases. | A GitHub Actions identity token, exchanged for a sbomify token that lives 15 minutes, or a personal access token. |
| AI agent | Actor | Calls the tools at `/mcp`. Tools that delete, administer, publish an advisory or approve something do not exist there ([registry.py](../sbomify/apps/mcp/registry.py)). | Personal access token, or an OAuth token of the Keycloak realm, which can only read ([mcp.md](mcp.md)). |
| Release pipeline | Actor | Builds the container image on GitHub Actions, pushes it to two registries and attests its build ([ci-cd.yml](../.github/workflows/ci-cd.yml)). The workflow does not deploy to an installation. | The GitHub identity of the workflow run, and a registry token for Docker Hub. |
| Container registries | Service | Keep the published images on GitHub and Docker Hub. An installation pulls its image from there. | None to pull. |
| Caddy | Process | Ends TLS, gets certificates, redirects HTTP to HTTPS, sets security headers and passes requests on ([Caddyfile](../Caddyfile)). Asks the app before it gets a certificate for a new host name. | None towards the app. The app accepts its forwarding headers by network address (`TRUSTED_PROXIES`). |
| Web process | Process | Serves the pages, the REST API, TEA, CSAF, `/mcp` and the WebSocket. Makes all access decisions. | Database user, Valkey address, storage key or cloud identity. |
| Worker | Process | Runs the queued jobs: scans, checks, mail, syncs and domain checks. Starts `osv-scanner` and `cosign` as child processes. | The same as the web process. |
| Scheduler | Process | Puts the timed jobs on the queue. | The same as the web process. |
| Migrations job | Process | Changes the database schema before a new version starts. Then it stops. | The same database user. |
| PostgreSQL | Data store | Holds accounts, sessions, workspaces, roles, token hashes, component and release data, results, the audit log and the credentials of connected services, encrypted once `CREDENTIAL_ENCRYPTION_KEY` is set. | User and password. For a database on another host, TLS checks the server certificate by default. |
| Valkey or Redis | Data store | Holds the cache, the rate limit counters, the job queue and the live update channel. Whoever can write to it can start jobs, so it must stay private. | Address, with a password and TLS if you set them. The one in Compose has no password and no published port. |
| Object storage | Data store | Holds SBOMs, documents, signatures and large results in private buckets, and logos in a public media bucket. S3 or Google Cloud Storage ([object_store.py](../sbomify/apps/core/object_store.py)). | Access key for each bucket, or a cloud workload identity. |
| Identity provider | Service | Signs people in and confirms their email address. Keycloak, or another OIDC provider. With Keycloak, sbomify also disables and deletes the user of a deleted account. | OIDC client secret. A Keycloak admin account for the second part. |
| Mail server | Service | Delivers invitations and notices. | SMTP user and password. |
| Dependency-Track | Service | Gets SBOMs and returns findings, when a workspace uses it. | API key, set by installation staff. |
| OSV | Service | Gets the package list of an SBOM from `osv-scanner` and returns known vulnerabilities. | None. |
| CISA KEV, ENISA EUVD | Service | Give lists of exploited vulnerabilities. sbomify only reads them. | None. |
| GitHub | Service | Gives the keys that sign CI identity tokens, repository ids and attestations. | None, or an optional token for a higher rate limit. |
| Sigstore | Service | Gives the public log entries that prove a signature ([verification.py](../sbomify/apps/plugins/builtins/verification.py)). | None. |
| Stripe | Service | Takes payments and sends billing events, if billing is on. | API key out. Signed webhook in. |
| Slack | Service | Gets the messages a workspace routes to a channel ([integrations.md](integrations.md)). | OAuth, one bot token for each workspace. |
| Vanta | Service | Gives the controls of a workspace. sbomify only reads. | OAuth client id and secret of the workspace. |
| Remote TEA servers | Service | Give product and artifact data to a workspace that subscribes to them. | None. HTTPS and a public address are required. |
| Certificate authority | Service | Issues TLS certificates to Caddy. Let's Encrypt by default. | ACME account. |
| Cloudflare Turnstile | Service | Checks the contact forms for bots, if it is set up. | Secret key. |
| Google Fonts | Service | Gives the web font to the browser or mail program of the reader. The reader's device asks for it, not sbomify. | None. |
| Sentry | Service | Gets error reports with secrets removed, if it is set up ([sentry_config.py](../sbomify/sentry_config.py)). | DSN. |
| PostHog | Service | Gets product analytics, if it is set up. | Project key. |
| sbomify telemetry | Service | Gets the sbomify version, a random id of the installation and the number of users, workspaces, products and components. On by default. `TELEMETRY_ENABLED=False` turns it off. | Public project key. |

These services work without setup: the container registries, the public
vulnerability feeds, GitHub, Sigstore, Google Fonts, telemetry and the certificate
authority of Caddy. The others are used only after you or a workspace set them up.
