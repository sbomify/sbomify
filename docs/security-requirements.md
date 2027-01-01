# Security requirements

This page says what you can expect from sbomify, what you cannot expect, and what
you must do if you run it yourself. How the parts fit together is in
[architecture.md](architecture.md). The reasons are in
[security-assurance-case.md](security-assurance-case.md). To report a
vulnerability, see [SECURITY.md](../SECURITY.md).

## What you can expect

### Access

- New components are private, except on the Community plan, where components are
  always public. Only members of the workspace can open a private component.
- For people outside the workspace, a gated component opens only after they signed
  in and their access request was approved. If the workspace has an NDA, they must
  also have signed its current version. Members of the workspace need neither.
- A role is valid in one workspace. It gives nothing in another workspace.
- sbomify reads your role from the database when it checks an action. A changed or
  removed role counts from the next request, also for tokens and download links.
- Only owners and admins can change who sees a component, publish an advisory,
  manage members or read the audit log. Only an owner can delete the workspace, invite
  another owner or change how long the audit log is kept.

### Sign-in and tokens

- People sign in through the identity provider of the installation. sbomify does
  not see that password.
- An address that the provider did not confirm is not used to join an existing
  account, unless the operator told sbomify to trust the addresses of that provider.
- A personal access token is shown once. sbomify stores only a SHA-256 hash of it.
- A new token expires after 90 days unless you choose something else. You can
  limit it to single actions. A token never allows more than its owner may do.
- A GitHub Actions workflow can publish without a stored secret. Its token lives
  15 minutes and works for one component.
- An AI agent that signs in with OAuth can only read. No agent can delete,
  administer or approve through `/mcp`.

### Data

- sbomify never changes an uploaded artifact. You download the bytes that you
  uploaded ([ADR-004](ADR/0004-immutable-security-artifacts.md)).
- In production, browser traffic uses HTTPS only.
- The credentials of connected services, such as Slack, Vanta and Dependency-Track,
  are encrypted in the database once the operator has set the encryption key.
- The connection to a database on another host checks the server certificate by
  default.
- A signed download link for a private artifact ends after 7 days. It ends sooner
  if the person it was made for loses access.
- An uploaded document opens in the browser only if it is a PDF, a common image or
  plain text. Everything else is a download.
- Deleting your account closes it at once and ends its sessions and tokens. The
  account is removed after 14 days. What you added to a shared workspace stays. Audit
  log entries about what you did also stay, with your email address and network
  address, until the retention period ends.

### Records

- On the Enterprise plan, and on an installation without billing, each workspace
  has an audit log. The database refuses to change its entries, and refuses to
  delete them before the retention period ends ([audit-log.md](audit-log.md)).
- The access log of the app and its error reports leave out tokens and links that
  give access.

## What you cannot expect

- **No proof that your product is safe.** sbomify reports known vulnerabilities
  from public databases and checks documents against rules. An empty result means
  that nothing was found, not that nothing is there.
- **No check that an artifact is true.** sbomify checks the format of an SBOM. It
  cannot know if the SBOM lists everything. Use signatures or attestations to
  prove where a file comes from.
- **No malware scan.** sbomify does not scan uploaded documents. Open files from
  others with the usual care.
- **No way to take back public data.** When you publish something, others can copy
  it. Making it private again stops new downloads only.
- **No secrecy from the operator.** sbomify needs to read SBOMs to work with them,
  so it does not encrypt them end to end. Staff accounts of the installation, and
  anyone with access to its database or storage, can read all workspaces. Logos
  are in a public bucket.
- **No second factor in sbomify itself.** Turn it on at the identity provider.
- **No remote sign-out from the identity provider.** If you disable a person
  there, also remove the person from the workspace. A session that is already open
  does not end by itself at that moment.
- **No protection of a lost token or download link.** Whoever has a token can use it
  until you delete it or it expires. There is no limit by network address. A signed
  download link needs no sign-in. A combined SBOM can contain such links to private
  artifacts, so share it only with people who may read those artifacts.
- **No audit log on other plans,** and no record of pages that a person only read.
- **No defence against large network floods.** The API has rate limits. Flood
  protection is the work of the network in front of it.
- **No control over outside services.** Data that you send to Slack or to
  Dependency-Track follows the rules of that service.

## What an operator must do

Settings are described in [deployment.md](deployment.md) and, for Kubernetes, in
the [chart README](../charts/sbomify/README.md).

### Before the first start

1. Set your own `SECRET_KEY`, `SIGNED_URL_SALT`, database password and OIDC client
   secret. They must be random. A production start from `docker-compose.yml` is
   refused with the sample values from the repository. The chart refuses to install
   without them.
2. Set `APP_BASE_URL` to the public HTTPS address. Keep `DEBUG` and `LOCAL_DEV`
   off.
3. Set `CREDENTIAL_ENCRYPTION_KEY`. Without it, sbomify stores the credentials of
   connected services unencrypted. If you set it later, also run
   `python manage.py encrypt_credentials` for the values that are already stored.
4. Keep PostgreSQL and Valkey on a private network. Do not publish their ports.
   Give Valkey a password and TLS if it runs on another host.
5. Keep the check of the database certificate on. If your database uses a private
   certificate authority, name its certificate in `DATABASE_SSLROOTCERT`
   (`database.sslRootCert` in the chart). Do not set a weaker `DATABASE_SSLMODE`.
6. Create one private bucket for SBOMs and documents. Only the media bucket may be
   public. Turn on encryption at rest for the database and the buckets.
7. Let traffic reach the app only through Caddy or your own proxy. Set
   `TRUSTED_PROXIES` if that proxy does not use a private address. Your proxy must
   do what the [Caddyfile](../Caddyfile) does: end TLS, block
   `/api/v1/internal/` from outside and set the client address itself.
8. Set up the identity provider: confirmed email addresses, a second factor and
   protection against password guessing. Do not set `OIDC_TRUST_EMAIL` unless the
   provider owns every address in those domains.
9. Use TLS for a mail server on another host: set `EMAIL_USE_TLS=True`. Use an
   `https` address for a Dependency-Track server.

### While it runs

1. Install new versions soon. Fixes ship in a new container image, as described in
   [SECURITY.md](../SECURITY.md).
2. [Verify the image](deployment.md#manual-deployment) before you deploy it. Each
   published image has a signed build record.
3. Give the staff flag to few people. Use a long random password for an account
   made with `createsuperuser`.
4. Back up the database and the buckets. A database backup holds personal data, so
   protect it like the database.
5. Store the secrets outside the backup, and keep a copy of the encryption key.
   Change them if they leak. A new `SECRET_KEY` ends all sessions and personal
   access tokens. A new `SIGNED_URL_SALT` ends all download links.
6. Watch the logs. sbomify records refused tokens under
   `sbomify.audit.token_auth`.
7. To make the audit log stronger, run the app with a database user that does not
   own the audit table ([ADR-010](ADR/0010-append-only-audit-log.md)).

### Extra protection that you can switch on

- `CSP_ENFORCE=True` makes browsers enforce the Content Security Policy. By default
  they only report. Set `CSP_REPORT_URI` first and read the reports.
- `networkPolicy.enabled=true` in the chart lets only Caddy and pods of the release
  reach the web pods.
- `TELEMETRY_ENABLED=False` stops the usage report. It holds the version, a random
  id of the installation and counts.
