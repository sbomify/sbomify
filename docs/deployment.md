# Deployment

Deploy sbomify using Docker Compose with cryptographic image verification.

## Prerequisites

**Tools:**

- Docker & Docker Compose
- cosign v2.0.0+ ([install guide](https://docs.sigstore.dev/cosign/installation/))

**External Services:**

- **Identity provider** (required) - Keycloak, or another OIDC provider such as Okta, Auth0 or Entra ID (see [Using another OIDC provider](#using-another-oidc-provider)). Configure it before deploying.
- **S3 Storage** (required) - AWS S3, MinIO, or compatible service with 2 buckets. On Google Cloud, set `STORAGE_BACKEND=gcs` to use Cloud Storage natively through Application Default Credentials (see `charts/sbomify/README.md`, *Keyless object storage*)

**Included Services:**

- PostgreSQL 17 - Production-ready database
- Valkey 9 - Cache and message broker

> Use external database/Valkey only if you need HA or managed services.
> sbomify speaks the Redis protocol, so Redis 7+ and managed services built on
> either (ElastiCache, Memorystore, Upstash) work too. To run Redis in the
> bundled service instead, set `REDIS_IMAGE=redis:8-alpine`.

### Upgrading from Redis

Earlier releases bundled Redis 8 with its data in the `sbomify_redis_data`
volume. Valkey cannot read the files Redis 8 writes and exits at startup, so
the bundled service now keeps its data in a new `sbomify_valkey_data` volume and
starts empty. Nothing in it needs to survive: it holds the cache and the task
queue. Let the workers drain the queue before upgrading, or any task still
waiting in it is dropped.

Once the new version is running, remove the old volume:

```bash
docker volume rm <project>_sbomify_redis_data
```

The same applies when switching the bundled service between Valkey and Redis
later with `REDIS_IMAGE`: neither reads the other's data files, so stop the
stack and remove `<project>_sbomify_valkey_data` first, or the new server exits
at startup.

### Upgrading from published database ports

Earlier versions of `docker-compose.yml` published PostgreSQL (5432) and Valkey
(6379) on every interface of the host. Docker opens published ports ahead of
host firewalls such as ufw, so they were reachable from the network unless
something in front of the host blocked them.

Download the new `docker-compose.yml` and deploy. Both containers are recreated
without a published port and keep their volumes. `POSTGRES_PORT` and
`REDIS_PORT` no longer have an effect outside development.

To reach the database from the host, run the client in the container:

```bash
docker compose exec sbomify-db psql -U sbomify sbomify
```

If a tool on the host needs the port, publish it on loopback in a
`docker-compose.override.yml`, which Compose reads when no `-f` is given:

```yaml
services:
  sbomify-db:
    ports:
      - "127.0.0.1:5432:5432"
```

### Upgrading from default secrets

`docker-compose.yml` has development values for four secrets. They are public,
so sbomify no longer starts on them in production. The log names each one it
found. An install that sets all four needs no change.

| Variable | New value | What changes |
| --- | --- | --- |
| `SECRET_KEY` | `openssl rand -base64 32` | Everyone signs in again. Personal access tokens have to be created again. |
| `SIGNED_URL_SALT` | `openssl rand -base64 32` | Download links already handed out stop working. |
| `KEYCLOAK_CLIENT_SECRET` or `OIDC_CLIENT_SECRET` | The client secret at your identity provider | If the client there uses `dev-client-secret`, generate a new one there first. |
| `DATABASE_PASSWORD` | `openssl rand -hex 32` | See below. |

Put the new values in the file that has your other settings. The commands in
this guide and `deploy.sh` read `override.env`. If your settings are in `.env`,
add the values there and leave `--env-file ./override.env` out of the commands,
or move everything to `override.env`. **Do not split them over the two files:**
`--env-file` replaces `.env`, so a setting that is only in `.env`, such as the
database name or the storage endpoint, goes back to its default without a
warning.

In a Compose override file, do not set them on `sbomify-backend` alone. The
migrations, the worker and the scheduler check them too.

On a new install whose database has never started, setting `DATABASE_PASSWORD`
is enough. An existing database keeps the password its volume was created with,
which is `sbomify` if you never set one. **Setting only the variable then locks
sbomify out of the database.** Change the password in the database first. This
needs no old password and leaves the data as it is:

```bash
docker compose exec sbomify-db psql -U sbomify -d sbomify -c '\password'
```

Then set `DATABASE_PASSWORD` to the same value and deploy. Do the two together:
until the deploy, the running app cannot open new database connections.

For an external database, change the password there instead.

Download the new `deploy.sh` as well. It checks the configuration before it
replaces anything that runs. To run that check yourself:

```bash
docker compose --env-file ./override.env run --rm --no-deps sbomify-backend python manage.py check
```

## Quick Start

```bash
# 1. Download files
curl -O https://raw.githubusercontent.com/sbomify/sbomify/master/docker-compose.yml
curl -O https://raw.githubusercontent.com/sbomify/sbomify/master/bin/deploy.sh
curl -O https://raw.githubusercontent.com/sbomify/sbomify/master/Caddyfile
chmod +x deploy.sh

# 2. Configure
cat > override.env << 'EOF'
SBOMIFY_TAG=latest
APP_BASE_URL=https://your-domain.com

# Generate secrets (run these commands and paste the output below):
# openssl rand -base64 32
# openssl rand -base64 32
# openssl rand -hex 32
SECRET_KEY=PASTE_GENERATED_SECRET_HERE
SIGNED_URL_SALT=PASTE_GENERATED_SALT_HERE
DATABASE_PASSWORD=PASTE_GENERATED_PASSWORD_HERE

# Keycloak (setup externally first)
KEYCLOAK_SERVER_URL=https://keycloak.example.com/
KEYCLOAK_CLIENT_ID=sbomify
KEYCLOAK_CLIENT_SECRET=your-secret
KEYCLOAK_REALM=sbomify
KC_HOSTNAME_URL=https://keycloak.example.com/
# Optional: browser-facing Keycloak URL, if it differs from KEYCLOAK_SERVER_URL
# (e.g. the app reaches Keycloak at an internal address). Used for logout, and
# as the issuer /mcp expects in OAuth tokens, so it must match KC_HOSTNAME_URL.
# KEYCLOAK_PUBLIC_URL=https://keycloak.example.com/
# Optional: use an OIDC provider other than Keycloak (see "Using another OIDC provider").
# OIDC_DISCOVERY_URL=https://idp.example.com/.well-known/openid-configuration
# OIDC_LOGOUT_URL=https://idp.example.com/oidc/logout  # only if discovery has no end_session_endpoint
# OIDC_CLIENT_ID / OIDC_CLIENT_SECRET may replace the KEYCLOAK_CLIENT_* names above.

# S3 Storage
AWS_ENDPOINT_URL_S3=https://s3.example.com
AWS_REGION=us-east-1
AWS_ACCESS_KEY_ID=key
AWS_SECRET_ACCESS_KEY=secret
AWS_MEDIA_ACCESS_KEY_ID=media-key
AWS_MEDIA_SECRET_ACCESS_KEY=media-secret
AWS_SBOMS_ACCESS_KEY_ID=sboms-key
AWS_SBOMS_SECRET_ACCESS_KEY=sboms-secret
AWS_MEDIA_STORAGE_BUCKET_NAME=sbomify-media
AWS_MEDIA_STORAGE_BUCKET_URL=https://s3.example.com/sbomify-media
AWS_SBOMS_STORAGE_BUCKET_NAME=sbomify-sboms
AWS_SBOMS_STORAGE_BUCKET_URL=https://s3.example.com/sbomify-sboms
EOF

# 3. Deploy
./deploy.sh

# 4. Verify
docker compose ps
```

The deploy script:

1. Pulls and verifies the image signature
2. Checks that the new image starts with your configuration
3. Deploys all services
4. Cleans up unused resources

> **Production:** Use a reverse proxy (nginx/Caddy) for SSL termination. App runs on port 8000.

## Reverse Proxy (Caddy)

The included `Caddyfile` provides automatic HTTPS with Let's Encrypt:

**Features:**

- Automatic TLS certificate provisioning and renewal
- HTTP/2 and HTTP/3 support
- Security headers (HSTS, XSS protection, etc.)
- Health checks and failover
- Cloudflare proxy support
- On-demand TLS for custom domains

**Configuration:**

Add to your `override.env`:

```env
# Caddy Configuration
APP_DOMAIN=sbomify.example.com
ACME_EMAIL=admin@example.com
ACME_CA=https://acme-v02.api.letsencrypt.org/directory  # Production
# ACME_CA=https://acme-staging-v02.api.letsencrypt.org/directory  # Staging/testing
LOG_LEVEL=INFO
```

The Caddyfile will:

- Serve your app on port 80/443
- Automatically obtain and renew SSL certificates
- Redirect HTTP to HTTPS
- Proxy requests to the Django backend
- Block external access to internal API endpoints

> **Note:** Ensure ports 80 and 443 are open in your firewall for ACME challenges.

## Environment Variables

### Required

```env
# Application
APP_BASE_URL=https://your-domain.com
# Generate with: openssl rand -base64 32
SECRET_KEY=your-generated-secret-key
# Generate with: openssl rand -base64 32
SIGNED_URL_SALT=your-generated-salt
# Generate with: openssl rand -hex 32. The bundled database takes it when it is
# first created. To change it later, see "Upgrading from default secrets".
DATABASE_PASSWORD=your-generated-password

# Keycloak
KEYCLOAK_SERVER_URL=https://keycloak.example.com/
KEYCLOAK_CLIENT_ID=sbomify
KEYCLOAK_CLIENT_SECRET=secret
KEYCLOAK_REALM=sbomify
KC_HOSTNAME_URL=https://keycloak.example.com/
# Optional: browser-facing Keycloak URL, if it differs from KEYCLOAK_SERVER_URL
# (e.g. the app reaches Keycloak at an internal address). Used for logout, and
# as the issuer /mcp expects in OAuth tokens, so it must match KC_HOSTNAME_URL.
# KEYCLOAK_PUBLIC_URL=https://keycloak.example.com/
# Optional: use an OIDC provider other than Keycloak (see "Using another OIDC provider").
# OIDC_DISCOVERY_URL=https://idp.example.com/.well-known/openid-configuration
# OIDC_LOGOUT_URL=https://idp.example.com/oidc/logout  # only if discovery has no end_session_endpoint
# OIDC_CLIENT_ID / OIDC_CLIENT_SECRET may replace the KEYCLOAK_CLIENT_* names above.

# S3
AWS_ENDPOINT_URL_S3=https://s3.example.com
AWS_REGION=us-east-1
AWS_ACCESS_KEY_ID=key
AWS_SECRET_ACCESS_KEY=secret
AWS_MEDIA_ACCESS_KEY_ID=key
AWS_MEDIA_SECRET_ACCESS_KEY=secret
AWS_SBOMS_ACCESS_KEY_ID=key
AWS_SBOMS_SECRET_ACCESS_KEY=secret
AWS_MEDIA_STORAGE_BUCKET_NAME=bucket
AWS_MEDIA_STORAGE_BUCKET_URL=https://s3.example.com/bucket
AWS_SBOMS_STORAGE_BUCKET_NAME=bucket
AWS_SBOMS_STORAGE_BUCKET_URL=https://s3.example.com/bucket
```

### Optional

```env
# Version
SBOMIFY_TAG=latest  # or v1.2.3

# External database (default: uses included PostgreSQL)
DATABASE_HOST=postgres.example.com
DATABASE_NAME=sbomify
DATABASE_USER=sbomify
DATABASE_PASSWORD=password
# DATABASE_SSLMODE=require          # or verify-ca, verify-full
# DATABASE_SSLROOTCERT=/path/to/ca.crt

# External Valkey or Redis (default: uses included Valkey)
REDIS_URL=redis://redis.example.com:6379
# REDIS_URL=rediss://:password@redis.example.com:6379  # With password + TLS
# REDIS_CA_CERTS=/path/to/ca.crt    # Custom CA for Redis TLS

# Features
BILLING=False

# GitHub token for SBOM attestation lookups (see below)
# GITHUB_API_TOKEN=github_pat_your_token

# Anonymous usage telemetry: the number of users, workspaces, products and
# components, and the sbomify version. On by default, off when CI is set.
# TELEMETRY_ENABLED=False
```

### GitHub token for attestation checks

The SBOM Verification plugin fetches each SBOM's attestation from the GitHub
API. Without a token, every lookup shares GitHub's unauthenticated limit of 60
requests an hour for your server's IP. A release that uploads several SBOMs can
use that up, and the checks then wait and retry until the limit resets.

Set `GITHUB_API_TOKEN` to raise the limit to 5,000 requests an hour. Create a
[fine-grained personal access token](https://github.com/settings/personal-access-tokens/new)
with **Public repositories (read-only)** access and no permissions. The
attestations it reads belong to public repositories, so it needs nothing more.
The worker is the service that uses it.

## Common Tasks

### Update Version

```bash
DOCKER_TAG=v1.3.0 ./deploy.sh
```

### Rollback

```bash
DOCKER_TAG=v1.2.0 ./deploy.sh
```

### View Logs

```bash
docker compose logs -f
docker compose logs -f sbomify-backend
```

### Scale Services

```bash
docker compose --env-file ./override.env up -d --scale sbomify-backend=3 --scale sbomify-worker=2
```

### Database Operations

```bash
docker compose exec sbomify-backend python manage.py migrate
docker compose exec sbomify-backend python manage.py createsuperuser
```

### Backup Database

```bash
docker compose exec sbomify-db pg_dump -U sbomify sbomify > backup.sql
```

## TLS and Authentication

### PostgreSQL TLS

When using individual `DATABASE_*` environment variables:

```env
DATABASE_SSLMODE=verify-full
DATABASE_SSLROOTCERT=/etc/ssl/certs/ca-bundle.crt
```

When using `DATABASE_URL`, append the SSL mode as a query parameter:

```env
DATABASE_URL=postgres://user:pass@host:5432/dbname?sslmode=verify-full
```

For `verify-full` with `DATABASE_URL`, set `PGSSLROOTCERT` as well (libpq reads it natively).

### Redis TLS and Password

Configure via `REDIS_URL`:

```env
# Plain
REDIS_URL=redis://redis.internal:6379

# With password
REDIS_URL=redis://:yourpassword@redis.internal:6379

# With password + TLS
REDIS_URL=rediss://:yourpassword@redis.internal:6379
```

> **Note:** Do not include a database number (e.g., `/0`) in `REDIS_URL`. The application appends database numbers automatically (0 for cache, 1 for workers, 2 for channels).

The `rediss://` scheme (note double `s`) enables TLS.

## Private PKI / Custom CA Certificates

If you run your own PKI — for example using [Smallstep](https://smallstep.com/docs/step-ca/) — to issue TLS certificates for internal services like PostgreSQL, Redis, or Keycloak, you need to configure each service to trust your private CA root certificate.

Each service has its own CA configuration that adds to (not replaces) its default trust store, so you only need to provide your private CA root certificate — no bundle required.

### Configure PostgreSQL

Set `DATABASE_SSLROOTCERT` (or `PGSSLROOTCERT` for the `DATABASE_URL` path) to your CA root certificate:

```env
DATABASE_SSLMODE=verify-full
DATABASE_SSLROOTCERT=/certs/root_ca.crt
```

`libpq` uses this certificate to verify the server — it does not affect the system trust store.

### Configure Redis

Set `REDIS_CA_CERTS` to your CA root certificate. This is passed to all Redis consumers (cache, channels, dramatiq) and adds to the default SSL trust store:

```env
REDIS_CA_CERTS=/certs/root_ca.crt
```

### Configure Keycloak

The `ca-cert` init container copies your private CA certificate into a shared volume. Enable it by setting:

```bash
CA_CERT_PATH=./certs/root_ca.crt docker compose --profile pki up ca-cert
```

Then configure Keycloak to mount the volume and trust the CA:

```yaml
services:
  keycloak:
    volumes:
      - ca_certs:/opt/keycloak/certs:ro
    environment:
      KC_TRUSTSTORE_PATHS: /opt/keycloak/certs/private-ca.crt
```

Keycloak merges custom certificates with its default Java truststore. See the [Keycloak truststore documentation](https://www.keycloak.org/server/keycloak-truststore) for details.

### Example compose override

Create a `docker-compose.pki.yml` to mount the CA cert into Python services:

```yaml
x-ca-volume: &ca-volume ./certs/root_ca.crt:/certs/root_ca.crt:ro

services:
  sbomify-backend:
    volumes:
      - *ca-volume
    environment:
      DATABASE_SSLROOTCERT: /certs/root_ca.crt
      REDIS_CA_CERTS: /certs/root_ca.crt

  sbomify-worker:
    volumes:
      - *ca-volume
    environment:
      REDIS_CA_CERTS: /certs/root_ca.crt

  sbomify-scheduler:
    volumes:
      - *ca-volume
    environment:
      REDIS_CA_CERTS: /certs/root_ca.crt

  sbomify-migrations:
    volumes:
      - *ca-volume
    environment:
      DATABASE_SSLROOTCERT: /certs/root_ca.crt
```

> **Important:** Every service that talks to Redis must mount the CA volume,
> not just have `REDIS_CA_CERTS` set in its environment. The `sbomify-scheduler`
> service in particular fires Dramatiq actor sends from APScheduler — if its
> container can read the env var but cannot read the file at that path, the
> first scheduled job crashes the scheduler with `FileNotFoundError` from
> `ssl.load_verify_locations`.

Deploy with:

```bash
# First, provision the CA cert into the shared volume
CA_CERT_PATH=./certs/root_ca.crt docker compose --profile pki up ca-cert

# Then start services with the PKI override
docker compose -f docker-compose.yml -f docker-compose.pki.yml --env-file override.env up -d
```

## Troubleshooting

### Signature Verification Fails

```bash
# Check cosign version (need v2.0.0+)
cosign version

# Test network access
curl -I https://rekor.sigstore.dev
```

Common causes: outdated cosign, network issues, unsigned image (only master/tags are signed).

### Container Won't Start

```bash
docker compose logs sbomify-backend
docker compose config  # Check env vars
```

### Keycloak Issues

```bash
docker compose exec sbomify-backend env | grep KEYCLOAK
docker compose exec sbomify-backend curl -f $KEYCLOAK_SERVER_URL/realms/$KEYCLOAK_REALM
```

### S3 Issues

```bash
docker compose exec sbomify-backend env | grep AWS
```

## Keycloak Setup

Configure before deploying sbomify:

1. **Create Realm**: Name `sbomify`
2. **Create Client**:
   - Client ID: `sbomify`
   - Client type: OpenID Connect
   - Client authentication: Enabled
   - Valid redirect URIs: `https://your-domain.com/*`
   - Valid web origins: `https://your-domain.com`
3. **Get Client Secret**: From admin console → Clients → sbomify → Credentials

## Using another OIDC provider

sbomify signs in through a generic OpenID Connect client, so it can use a provider other
than Keycloak, such as Auth0, Entra ID, Okta, Authentik or Zitadel. Leave `USE_KEYCLOAK`
unset and point sbomify at the provider:

```bash
OIDC_CLIENT_ID=<client id at the provider>
OIDC_CLIENT_SECRET=<client secret at the provider>
OIDC_DISCOVERY_URL=https://idp.example.com/.well-known/openid-configuration
# Only when the discovery document has no end_session_endpoint:
# OIDC_LOGOUT_URL=https://idp.example.com/oidc/logout
# Only when the provider sends no email_verified claim (Entra ID), see below:
# OIDC_TRUST_EMAIL=example.com
```

`OIDC_CLIENT_ID` and `OIDC_CLIENT_SECRET` are the provider-neutral names for
`KEYCLOAK_CLIENT_ID` and `KEYCLOAK_CLIENT_SECRET`. Either pair works for any provider;
when both are set, the `OIDC_*` value wins.

- `OIDC_DISCOVERY_URL` is the provider's discovery document. When unset, sbomify uses
  `{KEYCLOAK_SERVER_URL}realms/{KEYCLOAK_REALM}/.well-known/openid-configuration`.
- `OIDC_LOGOUT_URL` is the browser-facing logout endpoint. When unset, sbomify uses the
  discovery document's `end_session_endpoint`. If the provider has none, signing out ends
  the sbomify session only. sbomify adds `client_id`, `post_logout_redirect_uri` and
  `id_token_hint` to it, and keeps any query you put on it.

At the provider, register `https://your-domain.com/accounts/oidc/keycloak/login/callback/`
as a callback URL and `https://your-domain.com/accounts/oidc/keycloak/login/` as an allowed
logout redirect. sbomify asks for the `openid email profile` scopes and needs the `email`
claim. Without an `email_verified` claim set to true, the address counts as unconfirmed:
the account cannot accept workspace invitations or document access sent to that address,
and is not linked to an existing account with the same address.

### Provider notes

| Provider | Discovery URL | Logout |
| --- | --- | --- |
| Okta | `https://<org>.okta.com/oauth2/default/.well-known/openid-configuration`, or `https://<org>.okta.com/.well-known/openid-configuration` for the org server | Discovered. Okta needs `id_token_hint`, which sbomify sends. |
| Auth0 | `https://<tenant>.auth0.com/.well-known/openid-configuration` | Turn on RP-Initiated Logout in the tenant settings, or set `OIDC_LOGOUT_URL=https://<tenant>.auth0.com/oidc/logout`. |
| Entra ID | `https://login.microsoftonline.com/<tenant-id>/v2.0/.well-known/openid-configuration`. Use the tenant ID: the `common` and `organizations` documents carry a placeholder issuer that fails ID token validation. | Discovered. |
| Google | `https://accounts.google.com/.well-known/openid-configuration` | None. Signing out ends the sbomify session only. |

Entra ID does not send `email_verified`, so its users count as unconfirmed (see above)
unless you set `OIDC_TRUST_EMAIL`. It also leaves out `given_name` and `family_name` unless
you add them as optional claims; without them the name fields stay empty.

### Trusting the provider's email addresses

`OIDC_TRUST_EMAIL` treats the addresses a provider issues as confirmed even without an
`email_verified` claim, like **Trust Email** on a Keycloak identity provider. It is off by
default.

- `OIDC_TRUST_EMAIL=example.com,example.org` trusts addresses in those domains only.
  Prefer this.
- `OIDC_TRUST_EMAIL=true` trusts every address.

A confirmed address signs in to an existing sbomify account with the same address, and
claims invitations sent to it. Only trust a provider that controls the addresses it
issues: with Entra ID, use your tenant-specific discovery URL and list only domains
verified in that tenant, because an Entra user's `email` attribute is otherwise free text.

Two features need Keycloak's Admin API and stay off with another provider:

- Profile and email changes made at the provider are not synced. The claims are read when
  the account is created, and `email_verified` is refreshed on each sign in.
- Deleting an account in sbomify does not delete the user at the provider.

## S3 Storage Setup

Create two buckets before deploying:

1. **Media bucket** (`sbomify-media`): Public read access
2. **SBOM bucket** (`sbomify-sboms`): Private access

Example bucket policy for media:

```json
{
  "Version": "2012-10-17",
  "Statement": [{
    "Effect": "Allow",
    "Principal": "*",
    "Action": "s3:GetObject",
    "Resource": "arn:aws:s3:::sbomify-media/*"
  }]
}
```

## Manual Deployment

If you prefer not to use the deploy script:

```bash
docker pull ghcr.io/sbomify/sbomify:latest
DIGEST=$(docker inspect --format='{{index .RepoDigests 0}}' ghcr.io/sbomify/sbomify:latest | cut -d'@' -f2)

# Verify (optional)
cosign verify-attestation \
  --type https://slsa.dev/provenance/v1 \
  --certificate-identity-regexp "^https://github.com/sbomify/sbomify/.*" \
  --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
  "ghcr.io/sbomify/sbomify@${DIGEST}"

# Or with the GitHub CLI
gh attestation verify "oci://ghcr.io/sbomify/sbomify@${DIGEST}" --repo sbomify/sbomify

# Deploy
docker compose --env-file ./override.env up -d --force-recreate --remove-orphans
docker system prune -f
```
