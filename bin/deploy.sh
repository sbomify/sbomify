#!/bin/bash
set -euo pipefail

echo "=== Deploying sbomify ==="
echo ""

# The images compose would run for sbomify's own services. Compose is asked,
# because the shell, override.env and an override file can each name one.
app_images() {
    docker compose --env-file ./override.env config | awk '
        /^[^ ]/ { section = $1 }
        /^  [^ ]/ { service = $1 }
        section == "services:" && /^    image: / &&
            service ~ /^sbomify-(migrations|backend|worker|scheduler):$/ { print $2 }
    ' | sort -u
}

if [ "${DEPLOY_UNVERIFIED_IMAGE:-}" = "yes" ]; then
    echo "! DEPLOY_UNVERIFIED_IMAGE=yes: deploying without checking the image signature"
else
    if ! command -v cosign > /dev/null 2>&1; then
        echo "✗ cosign is not installed, so the image signature cannot be checked"
        echo "  Install it: https://docs.sigstore.dev/cosign/installation/"
        echo "  To deploy without the check: DEPLOY_UNVERIFIED_IMAGE=yes ./deploy.sh"
        exit 1
    fi

    # Older versions than this do not know the flags below
    COSIGN_VERSION=$(cosign version 2>/dev/null | grep 'GitVersion' | grep -oE 'v[0-9]+\.[0-9]+\.[0-9]+' | head -1 || true)
    MAJOR_VERSION=$(echo "$COSIGN_VERSION" | cut -d'v' -f2 | cut -d'.' -f1)

    if [ -n "$MAJOR_VERSION" ] && [ "$MAJOR_VERSION" -lt 2 ]; then
        echo "✗ cosign version $COSIGN_VERSION is too old (need v2.6.6+)"
        exit 1
    fi

    IMAGE=$(app_images)
    if [ "$(echo "$IMAGE" | wc -l)" -ne 1 ] || [ -z "$IMAGE" ]; then
        echo "✗ Expected one image for all of sbomify's services, compose has:"
        echo "$IMAGE"
        exit 1
    fi

    # The digest the registry has for the tag now. Everything below is about
    # that digest and not the tag, which may be moved at any time.
    echo "Pulling ${IMAGE}..."
    DIGEST=$(docker pull "$IMAGE" | sed -n 's/^Digest: \(sha256:[0-9a-f]\{64\}\)$/\1/p')
    if [ -z "$DIGEST" ]; then
        echo "✗ docker pull reported no digest for ${IMAGE}"
        exit 1
    fi

    NAME="${IMAGE%%@*}"
    TAG="latest"
    case "${NAME##*/}" in
        *:*) TAG="${NAME##*:}"; NAME="${NAME%:*}" ;;
    esac

    echo "Verifying image signature..."

    # Try attestation verification with timeout
    if ! COSIGN_ERROR=$(timeout 30 cosign verify-attestation \
        --type slsaprovenance1 \
        --certificate-identity-regexp "^https://github.com/sbomify/sbomify/.*" \
        --certificate-oidc-issuer "https://token.actions.githubusercontent.com" \
        "${NAME}@${DIGEST}" 2>&1 > /dev/null); then
        echo "✗ Signature verification failed for ${NAME}@${DIGEST}"
        echo "$COSIGN_ERROR"
        echo "  This needs cosign v2.6.6 or newer. You have ${COSIGN_VERSION:-an unknown version}."
        exit 1
    fi

    # From here on compose gets the verified digest. The shell wins over
    # override.env. The image is already here, so nothing is pulled or built.
    export SBOMIFY_IMAGE="$NAME" SBOMIFY_TAG="${TAG}@${DIGEST}" SBOMIFY_PULL_POLICY=missing
    IMAGE=$(app_images)
    if grep -qv "@${DIGEST}\$" <<< "$IMAGE"; then
        echo "✗ Compose would not run the verified image. A compose file sets its own:"
        echo "$IMAGE"
        exit 1
    fi
    echo "✓ Signature verified: ${NAME}:${SBOMIFY_TAG}"
fi
echo ""

# Deploy - Rolling update strategy for zero-downtime deployments
echo "Deploying..."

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
