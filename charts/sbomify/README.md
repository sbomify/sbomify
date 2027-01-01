# sbomify Helm chart

Deploys [sbomify](https://sbomify.com) on Kubernetes: SBOM and compliance
document management.

The chart deploys **the application only**: Caddy at the edge, a
gunicorn/uvicorn web tier, a pool of Dramatiq workers, a singleton cron
scheduler, and a migration step that runs before any of them serve traffic.
Static assets are served by WhiteNoise from inside the app, so there is no
separate static tier.

It does **not** deploy PostgreSQL, Valkey (or Redis), object storage or an identity provider. You point
it at ones you provide, and it refuses to render if you have not. See
*Backing services* below.

There is also **no Ingress and no ingress controller**. See *Why Caddy and not
an Ingress*.

## Quick start (local kind cluster)

```bash
./bin/kind-up.sh
```

That creates a three-node [kind](https://kind.sigs.k8s.io/) cluster, applies
[`deploy/local/dependencies.yaml`](../../deploy/local/dependencies.yaml),
throwaway PostgreSQL, Valkey, SeaweedFS and Keycloak for the laptop, and then
installs this chart with `values-local.yaml` pointed at them. Caddy issues its
own certificates from its internal CA, so there is nothing to pre-generate.

Note the local setup provisions the datastores *outside* the chart, exactly as
production does. There is no separate "all-in-one" code path to drift.

```text
sbomify   https://sbomify.localtest.me      (Caddy internal CA, so the browser warns)
Keycloak  http://keycloak.localtest.me      (admin / admin)
Logins    jdoe / foobar123, ssmith / foobar123
```

Tear it down with `./bin/kind-up.sh --down`.

## Production install

Provide the backing services first (see below), then:

```bash
helm install sbomify ./charts/sbomify \
  --namespace sbomify --create-namespace \
  --set app.baseUrl=https://sbom.example.com \
  --set database.host=pg.internal \
  --set database.password=... \
  --set redis.host=redis.internal \
  --set objectStorage.endpointUrl=https://fly.storage.tigris.dev \
  --set objectStorage.sboms.accessKeyId=... \
  --set objectStorage.sboms.secretAccessKey=... \
  --set objectStorage.media.accessKeyId=... \
  --set objectStorage.media.secretAccessKey=... \
  --set auth.keycloak.serverUrl=https://sso.example.com/ \
  --set auth.keycloak.clientSecret=... \
  --set secrets.secretKey="$(openssl rand -base64 48)" \
  --set secrets.signedUrlSalt="$(openssl rand -base64 32)" \
  --set caddy.acme.email=ops@example.com
```

On AWS you can drop the four storage credentials by setting
`objectStorage.useWorkloadIdentity=true`. On Google Cloud set
`objectStorage.backend=gcs` instead, which needs no endpoint and no keys. See
*Keyless object storage* below.

`secretKey` and `signedUrlSalt` are required. The chart will not invent them.
Losing them logs out every user and invalidates every signed URL, so generate
once and store them like any other credential (see *External secret managers*).

Then point DNS for your domain, and every workspace custom domain, at the
`-caddy` Service's external address.

In practice, put credentials in a Secret you manage (External Secrets, SOPS,
Vault) and reference it:

```yaml
secrets:
  existingSecret: sbomify-credentials
```

That Secret must provide `SECRET_KEY`, `SIGNED_URL_SALT`, `DATABASE_URL`,
`REDIS_URL`, `KEYCLOAK_CLIENT_SECRET`, and the four `AWS_{MEDIA,SBOMS}_*` keys.

## What the chart deploys

| Component | Kind | Notes |
| --- | --- | --- |
| `-web` | Deployment | gunicorn + uvicorn workers, behind Caddy |
| `-worker` | Deployment | `manage.py rundramatiq` |
| `-scheduler` | Deployment | `manage.py crontab`, pinned to 1 replica |
| `-migrations` | Job | `bin/release.py`. See *Migrations* below |
| `-caddy` | Deployment + Service | TLS termination, routing, on-demand certificates |

## Backing services

The chart requires four things to already exist. It does not stand them up:
stateful services have their own operational lifecycle (backups, restores,
failover, version upgrades, storage tuning), and coupling that to an application
release means every `helm upgrade` of the app is also a change window for the
database. Owning them separately also keeps the blast radius of a bad app
release away from your data.

| Service | Value | Suggested |
| --- | --- | --- |
| PostgreSQL 17 | `database.*` | A managed service (RDS, Cloud SQL, Neon), or the [CloudNativePG](https://cloudnative-pg.io/) operator in-cluster |
| Valkey or Redis | `redis.*` | A managed service (ElastiCache, Memorystore, Upstash), or an operator |
| Object storage | `objectStorage.*` | S3, Cloudflare R2, Tigris, a MinIO you operate, or Google Cloud Storage (`backend: gcs`) |
| Keycloak, or another OIDC provider | `auth.keycloak.*`, `auth.oidc.*` | The [Keycloak Operator](https://www.keycloak.org/guides), or the provider you already run |

On Keycloak: the project **deliberately does not publish an official Helm
chart**. The Operator is its official Kubernetes path. Community charts exist
(codecentric, Bitnami and others) if you prefer Helm, but they are not
maintained by the Keycloak project.

To sign in through another OIDC provider (Okta, Auth0, Entra ID, Authentik,
Zitadel), set `auth.oidc.discoveryUrl` instead of `auth.keycloak.serverUrl`, and
the provider's client ID and secret in `auth.oidc.clientId` and
`auth.oidc.clientSecret`. These override `auth.keycloak.clientId` and
`auth.keycloak.clientSecret` and are stored under the same Secret key, so an
`existingSecret` keeps providing `KEYCLOAK_CLIENT_SECRET`. For a provider that
sends no `email_verified` claim (Entra ID), see `auth.oidc.trustEmail`.
Per-provider notes, and what works only with Keycloak, are in
[docs/deployment.md](../../docs/deployment.md#using-another-oidc-provider).

Two constraints worth knowing:

- **PostgreSQL and Redis must be reachable before `helm install`.** The
  migration hook runs before any ordinary resource in the release, so it cannot
  wait for something the same release would create. Every workload also has an
  init container that blocks until both answer, so a slow-starting service
  delays the rollout rather than crash-looping it.
- **`redis.host` must point at the server, not a database.** sbomify uses DB 0
  for cache, 1 for the task queue and 2 for websocket channels, and derives all
  three from this one endpoint.

## External secret managers

The chart never needs to own your secrets. Point it at a Secret something else
materialises: External Secrets Operator (Google Secret Manager, AWS Secrets
Manager, Azure Key Vault), the Vault Agent injector, vault-secrets-operator,
Sealed Secrets, or your platform's own tooling:

```yaml
secrets:
  existingSecret: sbomify-credentials
```

The chart only *reads* that Secret. It does not create, mutate or delete it, so
rotation stays entirely in your system's hands.

### Required keys

`SECRET_KEY`, `SIGNED_URL_SALT`, `DATABASE_URL`, `REDIS_URL` and
`KEYCLOAK_CLIENT_SECRET`, plus `AWS_MEDIA_ACCESS_KEY_ID`,
`AWS_MEDIA_SECRET_ACCESS_KEY`, `AWS_SBOMS_ACCESS_KEY_ID` and
`AWS_SBOMS_SECRET_ACCESS_KEY` unless `objectStorage.useWorkloadIdentity` is
set or `objectStorage.backend` is `gcs`, in which case the chart neither reads
nor injects them.

`GITHUB_API_TOKEN` is optional. Supply it to give the SBOM Verification plugin
an authenticated GitHub rate limit; leave it out and the pods start without it.

External stores rarely let you pick key names freely, so you do not have to
match these. Remap only what differs:

```yaml
secrets:
  existingSecret: sbomify-credentials
  keys:
    DATABASE_URL: db-connection-string
    SECRET_KEY: django-secret
```

### External Secrets Operator (Google Secret Manager)

```yaml
apiVersion: external-secrets.io/v1
kind: ExternalSecret
metadata:
  name: sbomify-credentials
spec:
  refreshInterval: 1h
  secretStoreRef: {name: gcp-secret-manager, kind: ClusterSecretStore}
  target:
    name: sbomify-credentials      # -> secrets.existingSecret
  data:
    - secretKey: DATABASE_URL
      remoteRef: {key: sbomify-db-url}
    - secretKey: SECRET_KEY
      remoteRef: {key: sbomify-django-secret}
    # ...one entry per required key
```

### Vault Agent injector

The injector writes rendered files into the pod, so give the workloads the
annotations and let the app read the file:

```yaml
web:
  podAnnotations:
    vault.hashicorp.com/agent-inject: "true"
    vault.hashicorp.com/role: sbomify
    vault.hashicorp.com/agent-inject-secret-env: secret/data/sbomify
```

Note the migration Job needs the same annotations via `migrations.podAnnotations`.
It runs as a Helm hook, separately from the Deployments.

### Secrets Store CSI driver

Mount the provider volume on every workload; `web`, `worker`, `scheduler` and
`migrations` all take `extraVolumes` / `extraVolumeMounts`:

```yaml
web:
  extraVolumes:
    - name: secrets-store
      csi:
        driver: secrets-store.csi.k8s.io
        readOnly: true
        volumeAttributes: {secretProviderClass: sbomify}
  extraVolumeMounts:
    - {name: secrets-store, mountPath: /mnt/secrets, readOnly: true}
```

A `SecretProviderClass` with `secretObjects` also synthesises a normal Secret,
which you can then name in `secrets.existingSecret`.

### Workload identity (IRSA / GKE Workload Identity)

Annotate a ServiceAccount and stop the chart creating its own:

```yaml
serviceAccount:
  create: false
  name: sbomify            # you manage this, annotated for IRSA / WI
  automountServiceAccountToken: true
```

This matters for the migration Job specifically. It runs as a `pre-install`
hook, before Helm creates any ordinary resource, so a chart-created
ServiceAccount does not exist yet and the Job falls back to `default`. A
ServiceAccount you manage already exists, so the Job uses it and keeps its cloud
identity. `migrations.serviceAccountName` overrides it independently if you want
a separate, more privileged identity for schema changes.

### Keyless object storage

Static storage keys can be dropped entirely where the platform can vouch for
the workload.

The chart itself is cloud-agnostic: the same templates run on any Kubernetes,
and the cloud only decides which storage backend and which identity the pods
use. Two clouds are supported without keys:

| | AWS (EKS) | Google Cloud (GKE) |
| --- | --- | --- |
| Backend | `s3` with `useWorkloadIdentity: true` | `gcs` |
| Identity | IRSA or EKS Pod Identity | GKE Workload Identity |
| ServiceAccount | annotate with `eks.amazonaws.com/role-arn` (IRSA), or add a Pod Identity association | annotate with `iam.gke.io/gcp-service-account` |
| Signed download URLs | signed with the role's temporary credentials | signed through IAM signBlob |

Everywhere else (on-premises, other clouds, R2, MinIO) use `s3` with access keys.

**AWS (EKS, IRSA or Pod Identity):**

```yaml
objectStorage:
  backend: s3
  useWorkloadIdentity: true
  endpointUrl: https://s3.eu-west-1.amazonaws.com
  region: eu-west-1              # required: "auto" is rejected
  media:
    bucket: acme-sbomify-media   # public read: browsers load logos from it
  sboms:
    bucket: acme-sbomify-sboms   # private
serviceAccount:
  annotations:                   # IRSA; omit for Pod Identity
    eks.amazonaws.com/role-arn: arn:aws:iam::123456789012:role/sbomify
```

The chart then omits every `AWS_*_ACCESS_KEY_ID` / `SECRET_ACCESS_KEY`
variable, which is what lets boto3 reach its default credential chain. Omitting
them is the whole point: setting them to empty strings leaves boto3 holding
blank credentials instead. Bucket names and the endpoint are still configured
normally, only the credentials become implicit.

The role needs this on both buckets:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"],
      "Resource": ["arn:aws:s3:::acme-sbomify-media/*", "arn:aws:s3:::acme-sbomify-sboms/*"]
    },
    {
      "Effect": "Allow",
      "Action": ["s3:ListBucket"],
      "Resource": ["arn:aws:s3:::acme-sbomify-media", "arn:aws:s3:::acme-sbomify-sboms"]
    }
  ]
}
```

Its trust policy names the chart's ServiceAccount (`system:serviceaccount:sbomify:sbomify`
for a release called `sbomify` in namespace `sbomify`), or, with Pod Identity,
create the association for that namespace and ServiceAccount. Both the IRSA
webhook and the Pod Identity agent inject their own projected token, so
`serviceAccount.automountServiceAccountToken` can stay `false`. The media
bucket needs a bucket policy allowing public `s3:GetObject`, with Block Public
Access turned off for that bucket only.

**Google Cloud (GKE Workload Identity):** use the native GCS backend. It talks
to Cloud Storage through Application Default Credentials, so there is no
endpoint, no region and no key to set:

```yaml
objectStorage:
  backend: gcs
  media:
    bucket: acme-sbomify-media   # public read: browsers load logos from it
  sboms:
    bucket: acme-sbomify-sboms   # private
serviceAccount:
  annotations:
    iam.gke.io/gcp-service-account: sbomify@PROJECT.iam.gserviceaccount.com
```

Bucket URLs default to `https://storage.googleapis.com/<bucket>`. The Google
service account needs:

```bash
GSA=sbomify@PROJECT.iam.gserviceaccount.com
# Read and write both buckets
gcloud storage buckets add-iam-policy-binding gs://acme-sbomify-sboms \
  --member=serviceAccount:$GSA --role=roles/storage.objectUser
gcloud storage buckets add-iam-policy-binding gs://acme-sbomify-media \
  --member=serviceAccount:$GSA --role=roles/storage.objectUser
# Media is served to browsers directly
gcloud storage buckets add-iam-policy-binding gs://acme-sbomify-media \
  --member=allUsers --role=roles/storage.objectViewer
# Sign download URLs (CRA export bundles) through IAM signBlob: Workload
# Identity credentials hold no private key to sign with locally
gcloud iam service-accounts add-iam-policy-binding $GSA \
  --member=serviceAccount:$GSA --role=roles/iam.serviceAccountTokenCreator
# Let the Kubernetes ServiceAccount act as it (namespace/name of the KSA)
gcloud iam service-accounts add-iam-policy-binding $GSA \
  --member="serviceAccount:PROJECT.svc.id.goog[sbomify/sbomify]" \
  --role=roles/iam.workloadIdentityUser
```

The cluster (or node pool) needs Workload Identity enabled
(`--workload-pool=PROJECT.svc.id.goog`). The chart-created ServiceAccount works
as-is: GKE serves the identity through its metadata server, so
`automountServiceAccountToken` can stay `false`. The migration Job does not
touch object storage, so it does not need the identity.

`objectStorage.gcs.signingServiceAccount` names a different account to sign
URLs as; leave it empty to sign as the workload's own.

### The Caddy load balancer on each cloud

Caddy terminates TLS itself, so the cloud load balancer must pass TCP through
(layer 4) and keep the client's address, which the internal-API guard and rate
limiting depend on. `caddy.service.externalTrafficPolicy: Local` does that on
both clouds.

- **GKE:** the default `LoadBalancer` is a passthrough network load balancer.
  Reserve a regional static IP and set `caddy.service.loadBalancerIP`.
- **EKS:** use a Network Load Balancer, not the classic ELB. With the AWS Load
  Balancer Controller:

  ```yaml
  caddy:
    service:
      annotations:
        service.beta.kubernetes.io/aws-load-balancer-type: external
        service.beta.kubernetes.io/aws-load-balancer-nlb-target-type: instance
        service.beta.kubernetes.io/aws-load-balancer-scheme: internet-facing
  ```

  For fixed addresses, add `service.beta.kubernetes.io/aws-load-balancer-eip-allocations`.

### PostgreSQL TLS

The connection uses `sslmode=verify-full` by default: the server must present a
certificate for `database.host` from a CA the pods trust. With
`database.sslRootCert` empty these are the public CAs in the image. Many managed
services and operators sign with a CA of their own. Mount that CA into every
workload and name the file:

```yaml
database:
  host: pg.internal
  sslRootCert: /etc/postgres-ca/ca.crt
web: &postgresCa
  extraVolumes:
    - {name: postgres-ca, configMap: {name: postgres-ca}}
  extraVolumeMounts:
    - {name: postgres-ca, mountPath: /etc/postgres-ca, readOnly: true}
worker: *postgresCa
scheduler: *postgresCa
migrations: *postgresCa
```

The ConfigMap must exist before `helm install`, because the migration Job mounts
it. `sslRootCert` also applies when `DATABASE_URL` comes from
`secrets.existingSecret`. `sslMode` does not: put `?sslmode=...` in that URL if
you need another mode.

If the certificate is not issued for `database.host`, set `sslMode: verify-ca`
together with `sslRootCert`. For a server without TLS set `sslMode: disable`.

**Upgrading.** The default was `require`, which encrypts but does not check the
certificate. If your database uses a private CA, set `database.sslRootCert`
before you upgrade. To keep the old behaviour set `database.sslMode: require`.
A `sslMode` you already set is kept, except an empty one: it used to connect in
plain text when the server had no TLS, and now means `verify-full`.
`helm upgrade --reuse-values` also keeps the old default, so set
`database.sslMode: verify-full` yourself if you upgrade that way. Images up to
v26.12.1 know neither `database.sslRootCert` nor the public CAs, so with one of
them set `database.sslMode: require`. If the connection is refused, the
migration Job fails and names the setting to change, and the running pods stay
as they are.

### Redis or Valkey with a private CA

Managed Redis with in-transit encryption (Memorystore, ElastiCache) presents a
certificate from its own CA. Mount the CA into every workload and point
`REDIS_CA_CERTS` at it:

```yaml
redis:
  tls: true
app:
  extraEnv:
    - {name: REDIS_CA_CERTS, value: /etc/redis-ca/ca.pem}
web: &redisCa
  extraVolumes:
    - {name: redis-ca, configMap: {name: redis-ca}}
  extraVolumeMounts:
    - {name: redis-ca, mountPath: /etc/redis-ca, readOnly: true}
worker: *redisCa
scheduler: *redisCa
migrations: *redisCa
```

### Supplemental variables

Anything the chart does not model (Stripe, Sentry) goes through `extraEnvFrom`,
which is applied to every workload:

```yaml
app:
  extraEnvFrom:
    - secretRef: {name: sbomify-stripe}
```

## Why Caddy and not an Ingress

A workspace can bring its own domain (`Team.custom_domain`), so **the set of TLS
hostnames is unbounded and changes at runtime**. Ingress and Gateway API both
require hostnames to be declared ahead of time, in an object someone has to
apply. Neither can serve a domain a customer added a minute ago.

Caddy's on-demand TLS can: on the first TLS handshake for an unknown hostname it
calls `/api/v1/internal/domains?domain=…`, and the app answers `200` for domains
it recognises (main domain, trust-center subdomains, and custom domains on
Business/Enterprise plans) or `404` otherwise. A certificate appears without a
redeploy, and an unrecognised domain gets nothing, which is what stops the
endpoint from becoming a way to burn ACME rate limits.

Two secondary benefits: it is the same proxy and the same `Caddyfile` semantics
as `docker-compose.yml`, so local, compose and Kubernetes behave alike; and it
avoids [ingress-nginx](https://www.kubernetes.io/blog/2026/01/29/ingress-nginx-statement/),
which reached end of life in March 2026 and no longer receives security patches.

Worth knowing before you scale it:

- **The ask is proxied through a loopback listener.** The app validates `Host`
  against a fixed set of names, so a request addressed to the web Service comes
  back `400` and every certificate is refused. Caddy therefore asks
  `127.0.0.1:9080`, a listener bound inside the pod that forwards only the ask
  path and rewrites `Host` to `localhost`. Nothing outside the pod can reach it.
- **More than one Caddy replica needs shared certificate storage.** With the
  default `file` storage each replica keeps its own certificates and runs its own
  ACME issuance for the same domains. Set `caddy.storage.module` (e.g. `redis`)
  and point `caddy.image` at a Caddy build that includes that plugin. The
  upstream image has none. The chart refuses `replicaCount > 1` otherwise.
- **The certificate PVC is marked `helm.sh/resource-policy: keep`**, so
  `helm uninstall` leaves it. Re-issuing every certificate from scratch is a fast
  route into Let's Encrypt rate limits.
- **`externalTrafficPolicy: Local`** on the LoadBalancer preserves the client IP,
  which the app's rate limiting and logging depend on.
- **`caddy.trustUpstreamTls` is off by default.** Turn it on only when something
  in front genuinely terminates TLS (a Cloudflare Tunnel, a cloud LB): it makes
  Caddy serve plain-HTTP requests carrying `X-Forwarded-Proto: https` instead of
  redirecting them. That header is client-settable, so leaving it on
  unconditionally would let any caller skip the HTTPS redirect, which is why it
  is paired with `fromCidrs`, restricting the behaviour to the proxy that
  actually does the termination.

## Design notes

**Migrations gate the rollout.** The Job is a `pre-install,pre-upgrade` hook: it
runs to completion before any new pod starts, so new code never serves traffic
against an un-migrated schema, and a failed migration fails the release.

Helm runs *all* pre-install hooks before it creates *any* ordinary resource, so
the Job cannot mount the release's own ConfigMap/Secret. They do not exist yet.
It gets short-lived hook copies instead (`-migrations-config` /
`-migrations-secrets`, weight `-10`) that delete themselves once the hook
succeeds. Annotating the real ones as hooks would also work, but hook resources
are untracked: `helm uninstall` would strip the release and leave them behind,
and the next install would fail with *invalid ownership metadata*.

This same ordering rule is why the database has to exist before install. See
*Backing services*.

**Only one runner can migrate at a time.** Django does not serialise `migrate`,
and a Kubernetes Job is *at least once*. A node partition can leave the original
pod running while a replacement starts, and two concurrent runs deadlock or
double-apply. `bin/release.py` therefore wraps the whole step in a PostgreSQL
session-level advisory lock, and the Job sets `podReplacementPolicy: Failed` so a
replacement pod waits for its predecessor to terminate. The lock is session
scoped, so a killed pod releases it automatically rather than wedging future
deploys. Covered by `sbomify/apps/core/tests/test_release_script.py`.

**Set `migrations.lockTimeout` in production.** A migration needing
`ACCESS EXCLUSIVE` queues behind in-flight queries, and once queued it blocks
every query arriving after it. One slow reader turns a millisecond
`ALTER TABLE` into a site-wide stall. With `lock_timeout` the migration fails
fast, the Job retries, and traffic is never held hostage.

**Migrations are forward-only.** `helm rollback` reverts manifests, not schema.
Deploying a rollback against a migrated database only works if the previous
release tolerates the new schema, which is the usual argument for
expand/contract: add columns nullable, backfill, switch reads, drop later, so
old and new code overlap safely. The chart cannot enforce this; `release.py`
logs `migrate --plan` before applying so a destructive step is visible in the
deploy log.

**`activeDeadlineSeconds` is unset by default.** When it fires Kubernetes kills
the pod mid-statement; atomic migrations roll back cleanly, but a non-atomic one
(this repo has two) can leave partial state. Helm's own `--timeout` already
bounds the release.

**The dependency-wait init container reuses the application image.** Every
workload blocks until PostgreSQL and Redis accept connections, but doing that
with a postgres image would mean shipping and pulling ~120MB on every node just
to run `pg_isready` once. The application image is already on the node, so the
check is free. It is a TCP reachability check rather than a driver-level one on
purpose: connecting for real would need credentials in the init container and
would fail closed on TLS details (a private CA, `sslmode=verify-full`) it has no
business knowing about.

**Probes send an explicit `Host` header.** `DynamicHostValidationMiddleware`
rejects requests whose `Host` it does not recognise, and kubelet probes default
to the pod IP, which would return `400`, not `200`. Every probe therefore sets
`Host: localhost`, one of the app's statically allowed hosts.

**The scheduler is a singleton with a `Recreate` strategy.** `dramatiq-crontab`
takes a Redis lock and a second instance exits immediately. A rolling update
would surge a second pod that CrashLoops until the old one finally exited.

**Workers get a long grace period.** 300s by default, because a Dramatiq worker
stops consuming on `SIGTERM` and then drains in-flight messages, and a
vulnerability scan can run for minutes. Killing it early just means the task is
redelivered and redone.

**The web tier drains before it dies.** `maxUnavailable: 0` plus a `preStop`
sleep gives Caddy time to drop the pod from its endpoint list before gunicorn
stops accepting, so a rollout does not drop in-flight requests.

**Caddy does no active health checking of the web tier.** The compose Caddyfile
does, because Docker offers nothing better. Here the upstream is a Service, and
kubelet readiness probes already remove unhealthy pods from the endpoint list.
Worse, an active probe carries the upstream's own name in `Host`, which the
app's host validation answers with `400`, so every backend would be marked
permanently down.

**Pods are hardened.** The upstream image is distroless and runs as UID 65532,
so the chart asserts `runAsNonRoot`, `readOnlyRootFilesystem`, `drop: [ALL]` and
`seccompProfile: RuntimeDefault`. Two `emptyDir`s cover the only paths the app
writes to: `/tmp` (its `HOME`) and `/var/lib/dramatiq-prometheus`. The app never
calls the Kubernetes API, so its ServiceAccount token is not mounted.

**`/api/v1/internal/*` is blocked at the edge**, by a flat deny rather than a
private-CIDR allow list. Behind a NodePort, or any load balancer that does not
preserve the source IP, every request arrives wearing a private node address,
so an allow list of RFC1918 ranges would wave the whole internet through. Add
CIDRs to `caddy.internalApiAllowedCidrs` only after confirming they arrive
un-translated. Blocking this path does not affect on-demand TLS: Caddy reaches
the ask endpoint over the Service, not back through the listener.

**`SECRET_KEY` and `SIGNED_URL_SALT` are required, not generated.** Generating
them was wrong three ways: the Secret template renders more than once per release
(the Secret itself, the migration hook's copy, and the `checksum/secret`
annotation), and `randAlphaNum` runs afresh each time, so the three disagreed;
`helm template` became non-deterministic, making diffs unreadable; and a value
only Helm knows is one `helm uninstall` away from logging out every user and
invalidating every signed URL. They are credentials: keep them where the
database password lives.

## Configuration

See [`values.yaml`](values.yaml). Every key is commented. The most important:

| Key | Default | Purpose |
| --- | --- | --- |
| `app.baseUrl` | `https://sbomify.example.com` | Public URL; validated against the `Host` header |
| `image.tag` / `image.digest` | `v<appVersion>` | Defaults to a real release, not `latest`; pin a digest in production |
| `web.replicaCount` / `web.autoscaling` | `2` / off | Web tier sizing |
| `worker.replicaCount` / `worker.autoscaling` | `2` / off | Worker pool sizing |
| `caddy.acme.email` | `admin@example.com` | Must be a real address; the chart refuses the placeholder |
| `caddy.onDemandTLS.enabled` | `true` | Certificates for workspace custom domains |
| `caddy.storage.module` | `file` | Set to a shared module to run more than one Caddy replica |
| `migrations.lockTimeout` | `""` | PostgreSQL `lock_timeout` for migrations, set this in production |
| `networkPolicy.enabled` | `false` | Needs a CNI that enforces policies |
| `database.*` / `redis.*` | required | Backing services you provide |
| `database.sslMode` / `database.sslRootCert` | `verify-full` / `""` | How the database certificate is checked. See *PostgreSQL TLS* |
| `objectStorage.*` | required | Backing services you provide |
| `auth.keycloak.serverUrl` or `auth.oidc.discoveryUrl` | required | The identity provider you provide |
| `auth.oidc.logoutUrl` | `""` | Logout endpoint, when the discovery document has none |
| `auth.oidc.clientId` / `auth.oidc.clientSecret` | `""` | Override `auth.keycloak.clientId` / `auth.keycloak.clientSecret` |
| `auth.oidc.trustEmail` | `""` | `true` or a list of domains: treat the provider's addresses as confirmed |
| `secrets.githubApiToken` | `""` | GitHub token for attestation lookups; raises the rate limit from 60 to 5,000 requests an hour |

## Verifying a release

```bash
helm test sbomify -n sbomify
```

Runs two Pods: one calls the app's health endpoint through the Service, the
other exercises the Caddy edge (edge health, the app health path proxied
through it, the internal-API block, and the HTTPS redirect) and fails on any
unexpected status. The Pod is deliberately kept after a successful run so
that `helm test --logs` has something to read. The next run replaces it. One
consequence: `helm uninstall` leaves that one Completed Pod behind.

## Caveats

- `deploy/local/dependencies.yaml` is laptop scaffolding: single replica, no
  backups, no TLS, credentials committed to the repo. Never point a real
  deployment at it.
- kind's default CNI (kindnet) does not enforce NetworkPolicy, so
  `networkPolicy.enabled` is off in `values-local.yaml` rather than providing
  isolation that is not actually there.
- Caddy runs a single replica by default. Raising it requires shared certificate
  storage and a custom Caddy image. See *Why Caddy and not an Ingress*.
- The application exposes no Prometheus `/metrics` endpoint today, so the chart
  ships no ServiceMonitor.
- Keycloak's issuer URL has to resolve identically for the browser and for the
  app pods. `bin/kind-up.sh` handles that locally with a CoreDNS rewrite; in a
  real cluster it is simply a public DNS name.
- If the app pods reach Keycloak at an address the browser cannot (an
  in-cluster Service name, say), set `auth.keycloak.publicUrl` to the public
  Keycloak URL. Logout redirects the browser there; without it, logout uses
  `auth.keycloak.serverUrl`.

## CI

`.github/workflows/helm.yml` runs on any change under `charts/`: `helm lint`
against both value sets, `kubeconform` over the rendered manifests, and
`caddy validate` on the generated Caddyfile in four configurations.

CI renders the chart, it does not install it. Nothing there proves the chart
runs, so `helm test` and the kind stack in `deploy/local/` are worth running by
hand when you change anything the render cannot see: the migration hook, the
Caddy edge, or the on-demand TLS ask. See "Quick start" above.
