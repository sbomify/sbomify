#!/bin/sh
set -e

KC_URL="${KEYCLOAK_SERVER_URL}"
REALM="${KEYCLOAK_REALM}"
CLIENT_ID="${KEYCLOAK_CLIENT_ID}"
ADMIN_USER="${KC_BOOTSTRAP_ADMIN_USERNAME}"
ADMIN_PASS="${KC_BOOTSTRAP_ADMIN_PASSWORD}"
CLIENT_SECRET="${KEYCLOAK_CLIENT_SECRET}"
APP_BASE_URL="${APP_BASE_URL:-http://127.0.0.1:8000}"
# The same normalization the backend applies (normalize_base_url): no trailing
# slash, and https for a bare host. The MCP audience below must match the
# backend's URL character for character.
APP_BASE_URL="${APP_BASE_URL%/}"
case "$APP_BASE_URL" in
  http://*|https://*) ;;
  *) APP_BASE_URL="https://$APP_BASE_URL" ;;
esac

# Wait for Keycloak REST API to be ready
until /opt/keycloak/bin/kcadm.sh config credentials --server "$KC_URL" --realm master --user "$ADMIN_USER" --password "$ADMIN_PASS"; do
  echo "Waiting for Keycloak to be ready for admin CLI..."
  sleep 3
done

# Create realm if it doesn't exist
if ! /opt/keycloak/bin/kcadm.sh get "realms/$REALM" > /dev/null 2>&1; then
  /opt/keycloak/bin/kcadm.sh create realms \
    -s "realm=$REALM" \
    -s enabled=true
fi

# Disable SSL requirement for development (only in dev mode)
if [ "$KEYCLOAK_DEV_MODE" = "true" ]; then
  /opt/keycloak/bin/kcadm.sh update "realms/$REALM" -s sslRequired=NONE
  echo "SSL requirement disabled for development"
fi

# Ensure the realm uses the bundled sbomify themes for branding.
/opt/keycloak/bin/kcadm.sh update "realms/$REALM" -s "loginTheme=sbomify" -s "emailTheme=sbomify"

# Create client if it doesn't exist
if ! /opt/keycloak/bin/kcadm.sh get clients -r "$REALM" -q "clientId=$CLIENT_ID" | grep -q '"id"'; then
  # In dev mode, allow all redirect URIs and web origins for flexibility
  if [ "$KEYCLOAK_DEV_MODE" = "true" ]; then
    /opt/keycloak/bin/kcadm.sh create clients -r "$REALM" \
      -s "clientId=$CLIENT_ID" \
      -s enabled=true \
      -s protocol=openid-connect \
      -s publicClient=false \
      -s 'redirectUris=["*"]' \
      -s 'webOrigins=["*"]' \
      -s standardFlowEnabled=true \
      -s directAccessGrantsEnabled=true \
      -s serviceAccountsEnabled=true \
      -s "baseUrl=$APP_BASE_URL" \
      -s "rootUrl=$APP_BASE_URL" \
      -s "secret=$CLIENT_SECRET"
  else
    /opt/keycloak/bin/kcadm.sh create clients -r "$REALM" \
      -s "clientId=$CLIENT_ID" \
      -s enabled=true \
      -s protocol=openid-connect \
      -s publicClient=false \
      -s 'redirectUris=["http://localhost:8000/*","http://127.0.0.1:8000/*"]' \
      -s 'webOrigins=["http://localhost:8000","http://127.0.0.1:8000"]' \
      -s standardFlowEnabled=true \
      -s directAccessGrantsEnabled=true \
      -s serviceAccountsEnabled=true \
      -s "baseUrl=$APP_BASE_URL" \
      -s "rootUrl=$APP_BASE_URL" \
      -s "secret=$CLIENT_SECRET"
  fi
else
  CLIENT_UUID=$(/opt/keycloak/bin/kcadm.sh get clients -r "$REALM" -q clientId="$CLIENT_ID" --fields id --format csv | tail -n1 | tr -d '"')
  /opt/keycloak/bin/kcadm.sh update "clients/$CLIENT_UUID" -r "$REALM" -s secret="$CLIENT_SECRET"

  # In dev mode, also update redirect URIs to allow all
  if [ "$KEYCLOAK_DEV_MODE" = "true" ]; then
    /opt/keycloak/bin/kcadm.sh update "clients/$CLIENT_UUID" -r "$REALM" \
      -s 'redirectUris=["*"]' \
      -s 'webOrigins=["*"]'
  fi
fi

# The app reads who is disabled or deleted here, and removes users who delete
# their account there. It does both as the client's own service account, which
# needs this one role.
/opt/keycloak/bin/kcadm.sh add-roles -r "$REALM" --uusername "service-account-$CLIENT_ID" \
  --cclientid realm-management --rolename manage-users

# Always enable user registration after all other steps.
# resetPasswordAllowed matches what create_realm sets in core/keycloak_utils.py;
# without it the "Forgot password?" link never renders and the reset flow is
# unreachable. verifyEmail comes with open registration: sbomify links an
# account or accepts an invitation by email only when the token says the
# address was confirmed.
/opt/keycloak/bin/kcadm.sh update "realms/$REALM" -s registrationAllowed=true -s resetPasswordAllowed=true -s verifyEmail=true

# In development the confirmation mail goes to Mailpit, http://localhost:8025.
if [ "$KEYCLOAK_DEV_MODE" = "true" ]; then
  /opt/keycloak/bin/kcadm.sh update "realms/$REALM" \
    -s 'smtpServer.host=mailpit' \
    -s 'smtpServer.port=1025' \
    -s 'smtpServer.from=keycloak@example.com'
fi

# Email action links must survive real-world mailbox delays: verification
# links live 3 days, credential resets 1 hour (the Keycloak default of
# 5 minutes locks out anyone behind a slow corporate mail gateway).
/opt/keycloak/bin/kcadm.sh update "realms/$REALM" \
  -s 'attributes."actionTokenGeneratedByUserLifespan.verify-email"=259200' \
  -s 'attributes."actionTokenGeneratedByUserLifespan.reset-credentials"=3600'

# The password is collected on the registration form, so never force a
# second "set new password" step after email verification.
/opt/keycloak/bin/kcadm.sh update "authentication/required-actions/UPDATE_PASSWORD" -r "$REALM" -s defaultAction=false

# Create test users for development (only in dev mode)
if [ "$KEYCLOAK_DEV_MODE" = "true" ]; then
  # Create test user if it doesn't exist
  if ! /opt/keycloak/bin/kcadm.sh get users -r "$REALM" -q username=jdoe | grep -q '"id"'; then
    /opt/keycloak/bin/kcadm.sh create users -r "$REALM" \
      -s username=jdoe \
      -s firstName=John \
      -s lastName=Doe \
      -s email=jdoe@example.com \
      -s enabled=true
    echo "Created test user: jdoe"
  fi

  # Set password for test user
  /opt/keycloak/bin/kcadm.sh set-password -r "$REALM" --username jdoe --new-password foobar123

  # Create second test user if it doesn't exist
  if ! /opt/keycloak/bin/kcadm.sh get users -r "$REALM" -q username=ssmith | grep -q '"id"'; then
    /opt/keycloak/bin/kcadm.sh create users -r "$REALM" \
      -s username=ssmith \
      -s firstName=Steve \
      -s lastName=Smith \
      -s email=ssmith@example.com \
      -s enabled=true
    echo "Created test user: ssmith"
  fi

  # Set password for second test user
  /opt/keycloak/bin/kcadm.sh set-password -r "$REALM" --username ssmith --new-password foobar123

  # The test users stand for people who confirmed their address at sign-up,
  # in realms an earlier version of this script created too.
  for DEV_USER in jdoe ssmith; do
    DEV_USER_ID=$(/opt/keycloak/bin/kcadm.sh get users -r "$REALM" -q "username=$DEV_USER" --fields id --format csv --noquotes | head -n1)
    /opt/keycloak/bin/kcadm.sh update "users/$DEV_USER_ID" -r "$REALM" -s emailVerified=true
  done
fi

# MCP clients sign in with OAuth (sbomify/apps/mcp/oauth.py). The realm setup lives in
# its own script so an operator can run the same steps on any realm (docs/mcp.md). It
# reuses the kcadm login above. Development only: a production realm's registration
# policy is an operator's decision.
if [ "$KEYCLOAK_DEV_MODE" = "true" ]; then
  KEYCLOAK_REALM="$REALM" APP_BASE_URL="$APP_BASE_URL" KC_ADMIN_USERNAME="" /bin/sh /keycloak-mcp-realm.sh
fi

echo "Keycloak client secret for $CLIENT_ID: $CLIENT_SECRET"

if [ "$KEYCLOAK_DEV_MODE" = "true" ]; then
  echo "Development test users created:"
  echo "  - jdoe / foobar123 (John Doe)"
  echo "  - ssmith / foobar123 (Steve Smith)"
fi
