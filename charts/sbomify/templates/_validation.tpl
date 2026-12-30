{{/*
Fail fast on misconfiguration, at template time, with a message that says what
to set, rather than letting the pods come up and crash-loop on a missing
connection string. Included from configmap.yaml so it always runs.
*/}}
{{- define "sbomify.validateValues" -}}

{{- if not .Values.app.baseUrl }}
{{- fail "sbomify: app.baseUrl is required. The app validates the Host header against it and builds absolute URLs from it" }}
{{- end }}

{{- if not (regexMatch "^https?://" .Values.app.baseUrl) }}
{{- fail (printf "sbomify: app.baseUrl must include a scheme (http:// or https://), got %q" .Values.app.baseUrl) }}
{{- end }}

{{/*
The backing services are deliberately not bundled. See values.yaml. Each of
these is a hard requirement, so say plainly what is missing.
*/}}
{{- if not .Values.database.host }}
{{- fail "sbomify: database.host is required. This chart does not run PostgreSQL for you: point it at a managed instance or one provisioned separately (e.g. the CloudNativePG operator). See charts/sbomify/README.md." }}
{{- end }}

{{/*
Only when the chart builds DATABASE_URL itself. With secrets.existingSecret the
whole connection string comes from outside. An external secret manager is
exactly where a database password should live, so requiring it here too would
block the configuration this chart is meant to encourage. database.host stays
required either way: the dependency-wait init container needs an address, and it
never sees the Secret.
*/}}
{{- if and (not .Values.secrets.existingSecret) (not .Values.database.password) }}
{{- fail "sbomify: database.password is required (or supply DATABASE_URL via secrets.existingSecret)" }}
{{- end }}

{{- if not .Values.redis.host }}
{{- fail "sbomify: redis.host is required. This chart does not run Redis for you: point it at a managed instance or one provisioned separately. See charts/sbomify/README.md." }}
{{- end }}

{{- $backend := include "sbomify.storageBackend" . }}
{{- if not (has $backend (list "s3" "gcs")) }}
{{- fail (printf "sbomify: objectStorage.backend must be \"s3\" or \"gcs\", got %q" .Values.objectStorage.backend) }}
{{- end }}
{{- if and (eq $backend "s3") (not .Values.objectStorage.endpointUrl) }}
{{- fail "sbomify: objectStorage.endpointUrl is required: S3, R2, Tigris, or a MinIO you operate. On Google Cloud set objectStorage.backend=gcs instead." }}
{{- end }}
{{/*
Keyless S3 means an AWS role (IRSA, EKS Pod Identity), and boto3 exchanges it
for credentials at STS in AWS_REGION. "auto" is Cloudflare R2's region, which
only ever works with static keys, so with workload identity it fails at the
first upload rather than at install time.
*/}}
{{- if and (eq $backend "s3") .Values.objectStorage.useWorkloadIdentity (has (.Values.objectStorage.region | default "" | lower) (list "" "auto")) }}
{{- fail "sbomify: objectStorage.useWorkloadIdentity needs a real AWS region in objectStorage.region (for example eu-west-1), not \"auto\". The role is exchanged for credentials at STS in that region." }}
{{- end }}

{{- if and (not .Values.auth.keycloak.serverUrl) (not .Values.auth.oidc.discoveryUrl) }}
{{- fail "sbomify: auth.keycloak.serverUrl or auth.oidc.discoveryUrl is required. This chart does not run an identity provider for you: deploy Keycloak with the Keycloak Operator (the project's official Kubernetes path), or point auth.oidc.discoveryUrl at another OIDC provider. See charts/sbomify/README.md." }}
{{- end }}

{{- if and (not .Values.secrets.existingSecret) (not .Values.secrets.secretKey) }}
{{- fail "sbomify: secrets.secretKey is required (or supply SECRET_KEY via secrets.existingSecret). Generate one with: openssl rand -base64 48. Keep it, because losing it invalidates every session and every signed URL." }}
{{- end }}

{{- if and (not .Values.secrets.existingSecret) (not .Values.secrets.signedUrlSalt) }}
{{- fail "sbomify: secrets.signedUrlSalt is required (or supply SIGNED_URL_SALT via secrets.existingSecret). Generate one with: openssl rand -base64 32. Rotating it invalidates outstanding download links." }}
{{- end }}

{{- if and .Values.caddy.trustUpstreamTls.enabled (not .Values.caddy.trustUpstreamTls.fromCidrs) }}
{{- fail "sbomify: caddy.trustUpstreamTls.enabled requires caddy.trustUpstreamTls.fromCidrs. X-Forwarded-Proto is client-settable, so with no source restriction ANY caller can have the app served over plain HTTP, and Django's SECURE_PROXY_SSL_HEADER would believe the connection was secure, so its own HTTPS redirect would not fire either. List the CIDRs of the proxy that terminates TLS. If you genuinely need to accept it from anywhere (the listener is unreachable except through that proxy), say so explicitly with fromCidrs: [\"0.0.0.0/0\", \"::/0\"]." }}
{{- end }}

{{/*
Previously these could be left blank and the chart would happily inject empty
AWS_* variables, which fails at runtime in a way that points nowhere near the
configuration. Either supply keys, or say you are using the workload's own
identity.
*/}}
{{- if and (not .Values.secrets.existingSecret) (not (include "sbomify.storageKeyless" .)) }}
{{- if or (not .Values.objectStorage.sboms.accessKeyId) (not .Values.objectStorage.sboms.secretAccessKey) }}
{{- fail "sbomify: objectStorage.sboms.accessKeyId and secretAccessKey are required, or supply them via secrets.existingSecret. Set objectStorage.useWorkloadIdentity=true to skip them and use the workload's own cloud identity instead." }}
{{- end }}
{{- if or (not .Values.objectStorage.media.accessKeyId) (not .Values.objectStorage.media.secretAccessKey) }}
{{- fail "sbomify: objectStorage.media.accessKeyId and secretAccessKey are required, or supply them via secrets.existingSecret. Set objectStorage.useWorkloadIdentity=true to skip them and use the workload's own cloud identity instead." }}
{{- end }}
{{- end }}

{{/*
The health path reaches the app as HEALTH_CHECK_PATH, and the Caddyfile, the
probes and the edge test use it verbatim. The app refuses anything that is not
one plain path segment between slashes, so refuse it here too rather than ship
pods that crash at startup.
*/}}
{{- if not (regexMatch "^/[A-Za-z0-9_-]+/$" .Values.caddy.healthPath) }}
{{- fail (printf "sbomify: caddy.healthPath must look like /some-segment/ (letters, digits, '-' or '_'), got %q" .Values.caddy.healthPath) }}
{{- end }}

{{- if and (not .Values.secrets.existingSecret) (not .Values.auth.keycloak.clientSecret) (not .Values.auth.oidc.clientSecret) }}
{{- fail "sbomify: set auth.oidc.clientSecret or auth.keycloak.clientSecret (the OIDC client secret), or supply it via secrets.existingSecret" }}
{{- end }}

{{- if and .Values.app.billing (not .Values.app.extraEnvFrom) (not .Values.app.extraEnv) }}
{{- fail "sbomify: app.billing=true needs the STRIPE_* variables: supply them via app.extraEnvFrom (a Secret ref) or app.extraEnv" }}
{{- end }}

{{- if and (gt (int .Values.caddy.replicaCount) 1) (eq .Values.caddy.storage.module "file") }}
{{- fail "sbomify: caddy.replicaCount > 1 needs shared certificate storage. With the default `file` storage each replica keeps its own certificates and runs its own ACME issuance for the same domains, which duplicates certificates and burns rate limits. Set caddy.storage.module (e.g. redis) and point caddy.image at a Caddy build that includes that storage plugin, or keep replicaCount at 1." }}
{{- end }}

{{/*
An explicit body limit or read timeout goes into the Caddyfile as written, and
one Caddy cannot read means an edge that does not start. The /tmp limit goes
into the pod spec, and one that is not a quantity means a Deployment that is
refused. Empty is fine for each: the limits are derived, the timeout is 30m,
the volume is unbounded.
*/}}
{{- range $name := list "requestBodyMaxSize" "mcpRequestBodyMaxSize" }}
{{- $size := index $.Values.caddy $name | default "" | toString }}
{{- if and $size (not (regexMatch "^[0-9]+(\\.[0-9]+)?[kKmMgGtT]i?[bB]$" $size)) }}
{{- fail (printf "sbomify: caddy.%s must be a size with its unit and no space, such as 110MiB, got %q. Leave it empty to derive it from the app's upload ceiling." $name $size) }}
{{- end }}
{{- end }}
{{- $readBody := .Values.caddy.timeouts.readBody | default "" | toString }}
{{- if and $readBody (not (regexMatch "^([0-9]+(\\.[0-9]+)?(ms|s|m|h|d))+$" $readBody)) }}
{{- fail (printf "sbomify: caddy.timeouts.readBody must be a duration with its unit, such as 30m, got %q. Leave it empty for 30m." $readBody) }}
{{- end }}
{{- $tmp := .Values.web.tmpSizeLimit | default "" | toString }}
{{- if and $tmp (not (regexMatch "^[0-9]+(\\.[0-9]+)?(Ki|Mi|Gi|Ti|k|M|G|T)?$" $tmp)) }}
{{- fail (printf "sbomify: web.tmpSizeLimit must be a Kubernetes quantity, such as 2Gi, got %q. Leave it empty for no limit." $tmp) }}
{{- end }}

{{- if and .Values.caddy.onDemandTLS.enabled (not .Values.caddy.onDemandTLS.ask) }}
{{- fail "sbomify: caddy.onDemandTLS.enabled requires caddy.onDemandTLS.ask. Without the ask endpoint Caddy will attempt issuance for ANY hostname pointed at it, which is an open door to ACME rate-limit exhaustion." }}
{{- end }}

{{/*
Let's Encrypt refuses to register an account whose contact is on a reserved
domain (HTTP 400 invalidContact): the example.com/.net/.org placeholders and the
special-use TLDs. Caddy only finds out at the first TLS handshake, so the chart
renders, every pod goes Ready, and the edge then serves no certificate at all.
ACME is in play whenever certificates are not local: for on-demand TLS, and for
any extraRoutes host served over https.
*/}}
{{- $acmeHosts := .Values.caddy.onDemandTLS.enabled }}
{{- range .Values.caddy.extraRoutes }}
{{- if eq (.scheme | default "https") "https" }}{{- $acmeHosts = true }}{{- end }}
{{- end }}
{{- $email := .Values.caddy.acme.email | default "" }}
{{- if and $acmeHosts (not .Values.caddy.localCerts) (or (not $email) (regexMatch "(?i)@(([a-z0-9-]+\\.)*example\\.(com|net|org)|([a-z0-9-]+\\.)*[a-z0-9-]+\\.(test|invalid|localhost|example|local|internal))$" $email)) }}
{{- fail "sbomify: set caddy.acme.email to a real address. Let's Encrypt rejects example.com/.net/.org and reserved-TLD (.test, .invalid, .local...) contacts, so no certificate would ever be issued. Use caddy.localCerts=true for local clusters that should not touch a public CA." }}
{{- end }}

{{- end -}}
