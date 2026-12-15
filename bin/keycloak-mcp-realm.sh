#!/bin/sh
# Set up a Keycloak realm for MCP OAuth sign-in (sbomify/apps/mcp/oauth.py, docs/mcp.md).
#
# It does three things, and running it again changes nothing that is already right:
#
# 1. A client scope "mcp" whose audience mapper puts <APP_BASE_URL>/mcp in the access
#    token. /mcp accepts only a token whose aud names it.
# 2. "mcp" as a realm optional client scope, so a client that registers itself may ask
#    for it. The realm's "Allowed Client Scopes" registration policy admits optional scopes.
# 3. The "Trusted Hosts" registration policy admits the redirect hosts in
#    MCP_TRUSTED_HOSTS, from any sending host. Claude Code registers with an
#    http://localhost:<port>/callback redirect.
#
# The development bootstrap runs it. On any other realm an operator runs it, with kcadm
# from the Keycloak image, for example on the host running Keycloak:
#
#   docker exec -i \
#     -e KEYCLOAK_REALM=sbomify \
#     -e APP_BASE_URL=https://app.example.com \
#     -e KC_ADMIN_USERNAME=admin -e KC_ADMIN_PASSWORD='...' \
#     <keycloak container> sh -s < bin/keycloak-mcp-realm.sh
#
# Settings:
#   KEYCLOAK_REALM          the realm sbomify signs people in with (required)
#   APP_BASE_URL            sbomify's APP_BASE_URL, exactly as the backend has it (required)
#   KEYCLOAK_SERVER_URL     where kcadm reaches Keycloak (default http://localhost:8080)
#   KC_ADMIN_USERNAME, KC_ADMIN_PASSWORD
#                           a master realm admin; leave unset when kcadm is already logged in
#   MCP_TRUSTED_HOSTS       comma-separated redirect hosts allowed to register
#                           (default localhost,127.0.0.1)
set -e

KCADM=/opt/keycloak/bin/kcadm.sh
REALM="${KEYCLOAK_REALM:?KEYCLOAK_REALM is required}"
APP_BASE_URL="${APP_BASE_URL:?APP_BASE_URL is required}"
KC_URL="${KEYCLOAK_SERVER_URL:-http://localhost:8080}"
TRUSTED_HOSTS="${MCP_TRUSTED_HOSTS:-localhost,127.0.0.1}"

# The same normalization the backend applies (normalize_base_url): no trailing
# slash, and https for a bare host. The audience must match the backend's URL
# character for character.
APP_BASE_URL="${APP_BASE_URL%/}"
case "$APP_BASE_URL" in
  http://*|https://*) ;;
  *) APP_BASE_URL="https://$APP_BASE_URL" ;;
esac
MCP_RESOURCE="$APP_BASE_URL/mcp"

if [ -n "$KC_ADMIN_USERNAME" ]; then
  "$KCADM" config credentials --server "$KC_URL" --realm master --user "$KC_ADMIN_USERNAME" --password "$KC_ADMIN_PASSWORD"
fi

if ! "$KCADM" get client-scopes -r "$REALM" --fields name --format csv --noquotes | grep -qx mcp; then
  "$KCADM" create client-scopes -r "$REALM" \
    -s name=mcp \
    -s protocol=openid-connect \
    -s 'attributes."include.in.token.scope"=true' \
    -s 'attributes."display.on.consent.screen"=true' \
    -s 'attributes."consent.screen.text"=Read your sbomify workspace from an AI assistant'
fi
MCP_SCOPE_ID=$("$KCADM" get client-scopes -r "$REALM" --fields id,name --format csv --noquotes | grep ',mcp$' | cut -d, -f1)

# Updated on every run, not only created: the audience follows APP_BASE_URL.
MCP_MAPPER_ID=$("$KCADM" get "client-scopes/$MCP_SCOPE_ID/protocol-mappers/models" -r "$REALM" --fields id,name --format csv --noquotes | grep ',mcp-audience$' | cut -d, -f1)
if [ -z "$MCP_MAPPER_ID" ]; then
  "$KCADM" create "client-scopes/$MCP_SCOPE_ID/protocol-mappers/models" -r "$REALM" \
    -s name=mcp-audience \
    -s protocol=openid-connect \
    -s protocolMapper=oidc-audience-mapper \
    -s "config.\"included.custom.audience\"=$MCP_RESOURCE" \
    -s 'config."access.token.claim"=true' \
    -s 'config."id.token.claim"=false'
else
  "$KCADM" update "client-scopes/$MCP_SCOPE_ID/protocol-mappers/models/$MCP_MAPPER_ID" -r "$REALM" \
    -s "config.\"included.custom.audience\"=$MCP_RESOURCE"
fi

if ! "$KCADM" get "realms/$REALM/default-optional-client-scopes" --fields name --format csv --noquotes | grep -qx mcp; then
  "$KCADM" update "realms/$REALM/default-optional-client-scopes/$MCP_SCOPE_ID"
fi

# kcadm does not filter components by providerId, so pick the policy out of the listing.
TRUSTED_HOSTS_ID=$("$KCADM" get components -r "$REALM" --fields id,providerId --format csv --noquotes | grep ',trusted-hosts$' | cut -d, -f1)
TRUSTED_HOSTS_JSON="[\"$(echo "$TRUSTED_HOSTS" | sed 's/ //g; s/,/","/g')\"]"
"$KCADM" update "components/$TRUSTED_HOSTS_ID" -r "$REALM" \
  -s "config.\"trusted-hosts\"=$TRUSTED_HOSTS_JSON" \
  -s 'config."host-sending-registration-request-must-match"=["false"]' \
  -s 'config."client-uris-must-match"=["true"]'

echo "MCP OAuth: realm $REALM grants audience $MCP_RESOURCE; registration admits redirects to $TRUSTED_HOSTS"
