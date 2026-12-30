#!/bin/bash
set -euo pipefail

ENV_FILE="./override.env"

if [ ! -f "$ENV_FILE" ]; then
    echo "✗ $ENV_FILE not found (see docs/deployment.md)"
    exit 1
fi

# Value of a variable as docker compose will see it: the shell environment wins
# over --env-file, and the last assignment in the file wins.
env_value() {
    local name="$1" line value
    if [ -n "${!name+x}" ]; then
        printf '%s' "${!name}"
        return
    fi
    line=$(grep -E "^[[:space:]]*(export[[:space:]]+)?${name}[[:space:]]*=" "$ENV_FILE" | tail -n 1) || true
    [ -n "$line" ] || return 0
    value="${line#*=}"
    value="${value#"${value%%[![:space:]]*}"}"
    case "$value" in
        \"*) value="${value#\"}"; value="${value%%\"*}" ;;
        \'*) value="${value#\'}"; value="${value%%\'*}" ;;
        *) value="${value%%[[:space:]]#*}"; value="${value%"${value##*[![:space:]]}"}" ;;
    esac
    printf '%s' "$value"
}

# Same image and defaults docker-compose.yml uses, so the image verified below
# is the one that runs.
SBOMIFY_IMAGE="$(env_value SBOMIFY_IMAGE)"
SBOMIFY_IMAGE="${SBOMIFY_IMAGE:-ghcr.io/sbomify/sbomify}"
SBOMIFY_TAG="$(env_value SBOMIFY_TAG)"
SBOMIFY_TAG="${SBOMIFY_TAG:-latest}"

# docker-compose.yml falls back to development values for these so the dev
# overlay works without configuration. A deployment must not.
#
# The values are read from the file as written, while compose expands ${...}
# and $VAR references in it. A reference could resolve to empty, and so to the
# development fallback, after passing the checks here. Generated values never
# contain "$", so require a literal value.
DATABASE_PASSWORD_VALUE="$(env_value DATABASE_PASSWORD)"
case "$DATABASE_PASSWORD_VALUE" in
    "" | sbomify | PASTE_GENERATED_DB_PASSWORD_HERE | your-generated-db-password | *'$'*)
        echo "✗ Set DATABASE_PASSWORD in $ENV_FILE to a generated value (openssl rand -hex 32)."
        echo "  Use the value itself, not a \$ reference to another variable."
        echo "  An existing database keeps the password it was created with: change it first with"
        echo "  docker compose --env-file $ENV_FILE exec sbomify-db psql -U sbomify -c \"ALTER USER sbomify PASSWORD '<new>'\""
        exit 1
        ;;
esac
SECRET_KEY_VALUE="$(env_value SECRET_KEY)"
case "$SECRET_KEY_VALUE" in
    "" | django-insecure-* | PASTE_GENERATED_SECRET_HERE | your-generated-secret-key | change-me-in-production | *'$'*)
        echo "✗ Set SECRET_KEY in $ENV_FILE to a generated value (openssl rand -base64 48)."
        echo "  Use the value itself, not a \$ reference to another variable."
        exit 1
        ;;
esac

echo "=== Deploying sbomify ==="
echo ""

# Pull image
echo "Pulling ${SBOMIFY_IMAGE}:${SBOMIFY_TAG}..."
docker pull -q "${SBOMIFY_IMAGE}:${SBOMIFY_TAG}" > /dev/null

# Get digest
DIGEST=$(docker inspect --format='{{index .RepoDigests 0}}' "${SBOMIFY_IMAGE}:${SBOMIFY_TAG}" | cut -d'@' -f2)
if [ -z "$DIGEST" ]; then
    echo "✗ Could not resolve the digest of ${SBOMIFY_IMAGE}:${SBOMIFY_TAG}"
    exit 1
fi

# Verify with cosign if available
if command -v cosign &> /dev/null; then
    # Check cosign version (need v2.0.0+)
    COSIGN_VERSION=$(cosign version 2>/dev/null | grep 'GitVersion' | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -1)
    MAJOR_VERSION=$(echo "$COSIGN_VERSION" | cut -d'v' -f2 | cut -d'.' -f1)

    if [ -n "$MAJOR_VERSION" ] && [ "$MAJOR_VERSION" -lt 2 ]; then
        echo "✗ cosign version $COSIGN_VERSION is too old (need v2.0.0+)"
        exit 1
    fi

    echo "Verifying image signature..."

    # Try attestation verification with timeout
    if timeout 30 cosign verify-attestation \
        --type slsaprovenance1 \
        --certificate-identity-regexp "^https://github.com/sbomify/sbomify/.*" \
        --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
        "${SBOMIFY_IMAGE}@${DIGEST}" > /dev/null 2>&1; then
        echo "✓ Signature verified"
    else
        echo "✗ Signature verification failed"
        exit 1
    fi
    echo ""
fi

# Run the image pulled and verified above, by digest. Without this, compose
# would resolve the tag again and could start a different image.
export SBOMIFY_IMAGE_REF="${SBOMIFY_IMAGE}@${DIGEST}"
export SBOMIFY_PULL_POLICY=missing

# Deploy - Rolling update strategy for zero-downtime deployments
echo "Deploying ${SBOMIFY_IMAGE_REF}..."

# 1. Ensure infrastructure is running (don't recreate Redis/DB - they're stateful)
#    --no-recreate: Never kill Redis/DB even if their config changed
echo "  Ensuring infrastructure services..."
docker compose --env-file ./override.env up -d --no-recreate sbomify-db sbomify-redis

# 2. Run migrations (blocks until complete)
echo "  Running migrations..."
docker compose --env-file ./override.env up sbomify-migrations

# 3. Update app services (plain `up -d` auto-detects config changes including env vars)
#    With stop_grace_period set, Docker sends SIGTERM and waits before killing
#    --no-deps: Don't restart dependencies (Redis stays running)
echo "  Updating backend services..."
docker compose --env-file ./override.env up -d --no-deps sbomify-backend sbomify-worker

# 4. Update Caddy last (after backends are healthy)
echo "  Updating proxy..."
docker compose --env-file ./override.env up -d --no-deps sbomify-caddy

# 5. Remove orphans (containers from old configs)
docker compose --env-file ./override.env up -d --remove-orphans

# Cleanup
echo "Cleaning up..."
docker system prune -f

echo ""
echo "✓ Deployment complete"
