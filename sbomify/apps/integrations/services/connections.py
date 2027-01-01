"""Connect, disconnect, and keep a connection's credential usable.

Views call into here; nothing in this module knows about HTTP responses.
"""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from django.db import transaction
from django.db.models import Count
from django.utils import timezone
from django.utils.module_loading import import_string

from sbomify.apps.core.credentials import UnreadableCredential
from sbomify.apps.core.domain.exceptions import ExternalServiceError
from sbomify.apps.core.services.results import ServiceResult
from sbomify.apps.integrations import oauth
from sbomify.apps.integrations.exceptions import ProviderAuthError, ProviderScopeRefused, ProviderUnavailable
from sbomify.apps.integrations.models import Integration
from sbomify.apps.integrations.providers import PROVIDERS, ProviderSpec, get_provider
from sbomify.apps.integrations.services import notifications
from sbomify.apps.integrations.services.sync import SYNC_QUEUE_GRACE, SYNC_STALE
from sbomify.logging import getLogger

if TYPE_CHECKING:
    from sbomify.apps.core.models import User
    from sbomify.apps.teams.models import Workspace

logger = getLogger(__name__)


def get_integration(team: Workspace, provider_key: str) -> Integration | None:
    """This workspace's connection to ``provider_key``, if it has one."""
    return Integration.objects.filter(team=team, provider=provider_key).first()


def save_connection(
    team: Workspace,
    provider: ProviderSpec,
    token_set: oauth.TokenSet,
    user: User | None,
    client_id: str | None = None,
    client_secret: str | None = None,
) -> Integration:
    """Store a freshly authorized connection, replacing any earlier one.

    Reconnecting is an update rather than a second row: a workspace has one
    connection per provider, and the sync state from the previous credential
    is still true about the data on the trust center.

    A run still in flight is the exception. It is reading the credential this
    call has just replaced, so the reconnect ends it: the claim comes off, and
    the run the callback queues can take the connection straight away instead
    of waiting out a lease it would otherwise have just renewed.

    A reconnect to a different account at the provider also drops the
    notification routes. A Slack channel id names a channel in one Slack
    workspace only, so every route kept from the old one would fail to post.
    """
    previous_account = (
        Integration.objects.filter(team=team, provider=provider.key).values_list("account", flat=True).first()
    )
    integration, created = Integration.objects.update_or_create(
        team=team,
        provider=provider.key,
        defaults={
            "status": Integration.Status.CONNECTED,
            # None, not "", as the default: bandit reads an empty string
            # defaulted onto a parameter called a secret as a hardcoded one.
            "client_id": client_id or "",
            "client_secret": client_secret or "",
            "access_token": token_set.access_token,
            "refresh_token": token_set.refresh_token,
            "token_expires_at": token_set.expires_at,
            "scopes": list(token_set.scopes),
            "account": token_set.account or {},
            "connected_by": user,
            "connected_at": timezone.now(),
        },
    )

    if not created and (previous_account or {}).get("id") != (token_set.account or {}).get("id"):
        integration.routes.all().delete()

    if integration.last_sync_status == Integration.SyncStatus.RUNNING:
        integration.last_sync_status = Integration.SyncStatus.FAILED
        integration.last_sync_error = "A reconnect replaced the credential this sync started with."
        integration.save(update_fields=["last_sync_status", "last_sync_error", "updated_at"])

    return integration


# The longest client id or secret worth sending. Vanta's are a few dozen
# characters; this only stops a pasted page of text reaching the provider.
_MAX_CREDENTIAL_LENGTH = 255


def connect_with_client_credentials(
    team: Workspace,
    provider: ProviderSpec,
    client_id: str,
    client_secret: str,
    user: User | None,
) -> ServiceResult[Integration]:
    """Connect with an application the workspace created at the provider.

    A token is minted before anything is stored, so a mistyped secret or an
    application of the wrong type is turned away on the form rather than
    stored and found out by the first sync. The token it mints is kept: the
    provider allows one live token per application, and minting another for
    the first sync would only throw this one away.
    """
    client_id = client_id.strip()
    client_secret = client_secret.strip()
    if not client_id or not client_secret:
        return ServiceResult.failure("Enter both the client ID and the client secret.", status_code=400)
    if len(client_id) > _MAX_CREDENTIAL_LENGTH or len(client_secret) > _MAX_CREDENTIAL_LENGTH:
        return ServiceResult.failure("That does not look like a client ID and secret.", status_code=400)

    try:
        token_set = oauth.client_credentials_grant(provider, client_id, client_secret)
    except ProviderScopeRefused:
        return ServiceResult.failure(
            provider.scope_refused_hint
            or f"{provider.name} accepted that client ID and secret, but not the permissions sbomify needs.",
            status_code=400,
        )
    except ProviderAuthError:
        return ServiceResult.failure(
            f"{provider.name} did not accept that client ID and secret. Copy both again, and check the "
            "secret has not been rotated or the application deleted.",
            status_code=400,
        )
    except ProviderUnavailable as exc:
        return ServiceResult.failure(exc.detail, status_code=502)

    integration = save_connection(team, provider, token_set, user, client_id=client_id, client_secret=client_secret)
    return ServiceResult.success(integration)


def access_token(integration: Integration, provider: ProviderSpec) -> str:
    """A usable access token, replacing and persisting a stale one first.

    Vanta's grant has no refresh token: a token that ran out is replaced by
    minting another from the workspace's client ID and secret. A provider with
    a refresh token spends it, and may rotate it. Either way the new credential
    is saved before the access token is handed out, so if the caller then dies
    mid-sync, the workspace is still connected.

    **The replacement is serialised on the row.** Two callers replacing at once
    lose a connection rather than waste a request. Vanta keeps one active token
    per application, so the second mint revokes the token the first caller is
    using. A rotating refresh token is spent by both callers, and the loser
    gets a 401 that reads as a dead credential and marks a perfectly good
    connection as needing a reconnect. "Sync now" landing on top of the
    scheduled run is exactly that race. Taking the row lock first means the
    second caller waits, then finds the token already fresh and never sends a
    request at all.

    Only a refusal is terminal. An unreachable provider raises
    ``ProviderUnavailable`` and leaves the connection alone, so the next
    scheduled sync can pick it up.
    """
    _require_readable(integration, provider)

    # A token that never expires has nothing to refresh. Slack's bot token is
    # one, and it comes with no refresh token, so the usual path would revoke a
    # working connection on its first use for lacking one.
    if not provider.tokens_expire:
        if not integration.access_token:
            raise ProviderAuthError(f"{provider.name} needs reconnecting.", service=provider.key)
        return integration.access_token

    if not integration.token_is_stale:
        return integration.access_token

    # The marking of a dead credential is deliberately outside this block. A
    # ``_mark_revoked`` written inside it would be rolled back by the very
    # exception that caused it, and the connection would come out of a refusal
    # still looking healthy, so the refusal is carried out and applied after
    # the transaction closes.
    refusal: ProviderAuthError | None = None
    revoke_reason = ""

    with transaction.atomic():
        locked = Integration.objects.select_for_update().filter(pk=integration.pk).first()
        if locked is None:
            raise ProviderAuthError(f"{provider.name} is no longer connected.", service=provider.key)
        _require_readable(locked, provider)

        # Re-read under the lock. Whoever held it before us may already have
        # rotated, in which case there is nothing to do.
        if not locked.token_is_stale:
            _copy_credential(locked, integration)
            return locked.access_token

        if provider.asks_for_credentials:
            # No refresh token in this grant. A token that ran out is replaced
            # by minting another from the workspace's own application.
            try:
                token_set = oauth.client_credentials_grant(provider, locked.client_id, locked.client_secret)
            except ProviderAuthError as exc:
                revoke_reason = f"{provider.name} no longer accepts the client ID and secret. Enter new ones."
                refusal = exc
            else:
                _store_rotation(locked, token_set)
        elif not locked.refresh_token:
            revoke_reason = "The connection has no refresh token. Reconnect the workspace."
            refusal = ProviderAuthError(f"{provider.name} needs reconnecting.", service=provider.key)
        else:
            try:
                token_set = oauth.refresh(provider, locked.refresh_token)
            except ProviderAuthError as exc:
                revoke_reason = f"{provider.name} rejected the stored credential."
                refusal = exc
            else:
                _store_rotation(locked, token_set)

    if refusal is not None:
        _mark_revoked(locked, revoke_reason)
        _copy_credential(locked, integration)
        raise refusal

    _copy_credential(locked, integration)
    return locked.access_token


def _require_readable(integration: Integration, provider: ProviderSpec) -> None:
    """Stop before a credential this process cannot decrypt is sent to the provider.

    ``ProviderUnavailable`` and not ``ProviderAuthError``: the provider has not
    refused anything, and the connection works again once the key is right.
    """
    if any(
        isinstance(value, UnreadableCredential)
        for value in (integration.client_secret, integration.access_token, integration.refresh_token)
    ):
        raise ProviderUnavailable(
            f"sbomify cannot decrypt the stored {provider.name} credential. Connect {provider.name} again, or ask "
            "whoever runs this sbomify to check its encryption key.",
            service=provider.key,
        )


def _store_rotation(locked: Integration, token_set: oauth.TokenSet) -> None:
    """Save a newly issued token on the locked row, before anyone uses it."""
    locked.access_token = token_set.access_token
    # An empty rotation means the provider reissued without replacing; keeping
    # the old refresh token is what lets the next refresh work at all.
    locked.refresh_token = token_set.refresh_token or locked.refresh_token
    locked.token_expires_at = token_set.expires_at
    locked.scopes = list(token_set.scopes)
    locked.status = Integration.Status.CONNECTED
    locked.save(
        update_fields=[
            "access_token",
            "refresh_token",
            "token_expires_at",
            "scopes",
            "status",
            "updated_at",
        ]
    )


def _copy_credential(source: Integration, target: Integration) -> None:
    """Bring the caller's in-memory row up to date with the locked copy.

    The caller holds the instance it passed in and goes on using it after this
    returns, so it has to see whatever the locked row decided.
    """
    target.client_id = source.client_id
    target.client_secret = source.client_secret
    target.access_token = source.access_token
    target.refresh_token = source.refresh_token
    target.token_expires_at = source.token_expires_at
    target.scopes = source.scopes
    target.status = source.status
    target.last_sync_status = source.last_sync_status
    target.last_sync_error = source.last_sync_error


def _mark_revoked(integration: Integration, message: str) -> None:
    """Flag a dead credential, unless one has already replaced it.

    This runs after the lock is gone, so a reconnect can land in between, and
    saving the instance we hold would push a stale refusal over a working
    connection. The credential we were refused on, the refresh token or the
    client secret, is what the write is keyed to: if the row still carries it,
    the refusal is still true about what is stored; if it does not, somebody
    has reconnected and being asked to reconnect again is wrong.
    """
    with transaction.atomic():
        # Compared here and not in the query, which only sees encrypted text.
        current = Integration.objects.select_for_update().filter(pk=integration.pk).first()
        refused = current is not None and (current.refresh_token, current.client_secret) == (
            integration.refresh_token,
            integration.client_secret,
        )
        if refused:
            Integration.objects.filter(pk=integration.pk).update(
                status=Integration.Status.REVOKED,
                last_sync_status=Integration.SyncStatus.FAILED,
                last_sync_error=message,
                updated_at=timezone.now(),
            )
    if refused:
        integration.status = Integration.Status.REVOKED
        integration.last_sync_status = Integration.SyncStatus.FAILED
        integration.last_sync_error = message
        return

    # Somebody reconnected while we were being refused. This call still failed,
    # so the caller still gets its error, but the row now describes the new
    # credential and the instance has to say so too.
    if current is not None:
        _copy_credential(current, integration)


def disconnect(team: Workspace, provider_key: str) -> ServiceResult[bool]:
    """Drop the connection and take everything it published off the trust center.

    The synced frameworks and their controls are kept but unpublished. Keeping
    them means a reconnect is not a re-import; unpublishing them means a public
    page never goes on claiming a control is met from a source nobody is
    reading any more.

    The row is locked and read again inside the transaction, keyed to the
    connection looked up here. A reconnect that lands in between has replaced
    the credential, and deleting the row would throw away a connection somebody
    has just authorized, so the disconnect stops and changes nothing.

    A provider with a ``revoke_path`` is then asked to revoke the credential
    the transaction deleted, outside the row lock. The disconnect stands
    whatever the provider answers. The value is True when the provider may
    still accept the credential, because it could not be asked.
    """
    integration = get_integration(team, provider_key)
    if integration is None:
        return ServiceResult.failure("Not connected", status_code=404)

    from sbomify.apps.controls.models import ControlCatalog

    with transaction.atomic():
        locked = (
            Integration.objects.select_for_update()
            .filter(pk=integration.pk, connected_at=integration.connected_at)
            .first()
        )
        if locked is None:
            return ServiceResult.failure(
                "This connection changed while you were disconnecting it. Reload the page to see it.",
                status_code=409,
            )
        ControlCatalog.objects.filter(team=team, source=provider_key, is_published=True).update(
            is_published=False, updated_at=timezone.now()
        )
        deleted_token = locked.access_token
        locked.delete()

    logger.info("Disconnected %s for workspace %s", provider_key, team.key)
    provider = get_provider(provider_key)
    if provider is None or not provider.revoke_path or not deleted_token:
        return ServiceResult.success(False)
    if isinstance(deleted_token, UnreadableCredential):
        logger.warning("Could not decrypt the %s credential of workspace %s to revoke it", provider_key, team.key)
        return ServiceResult.success(True)
    # Two sbomify workspaces that install one Slack app into the same Slack
    # workspace hold the same bot token, so revoking it here would cut the other
    # one off. A reconnect that landed since the delete holds it too.
    # Compared here and not in the query, which only sees encrypted text.
    other_tokens = list(Integration.objects.filter(provider=provider_key).values_list("access_token", flat=True))
    if deleted_token in other_tokens:
        logger.info("Kept the %s credential for workspace %s: another connection uses it", provider_key, team.key)
        return ServiceResult.success(False)
    if any(isinstance(token, UnreadableCredential) for token in other_tokens):
        logger.warning(
            "Kept the %s credential for workspace %s: another connection that cannot be decrypted may use it",
            provider_key,
            team.key,
        )
        return ServiceResult.success(True)
    return ServiceResult.success(not _revoke(provider, deleted_token, team))


def _revoke(provider: ProviderSpec, access_token: str, team: Workspace) -> bool:
    """Whether the provider no longer accepts ``access_token``. Never raises."""
    try:
        import_string(provider.revoke_path)(access_token)
    except ProviderAuthError:
        # The provider already refuses it, which is the state a revoke asks for.
        logger.info("The %s credential for workspace %s was already revoked", provider.key, team.key)
    except ExternalServiceError as exc:
        logger.warning("Could not revoke the %s credential for workspace %s: %s", provider.key, team.key, exc)
        return False
    return True


def provider_cards(team: Workspace) -> list[dict[str, Any]]:
    """One entry per registered provider, for the Integrations tab.

    Neither the connection nor the provider reaches the page as an object. Both
    go in as a mapping of the fields the panel reads, so nothing a template can
    dot its way onto is a credential.

    ``ProviderSpec`` is the reason that matters for the provider half:
    ``client_secret`` and ``client_id`` are properties that read deployment
    settings when they are touched, so ``card.provider.client_secret`` would
    have resolved to the real secret the moment a template asked for it.
    """
    connections = {integration.provider: integration for integration in Integration.objects.filter(team=team)}

    from sbomify.apps.controls.models import ControlCatalog

    cards: list[dict[str, Any]] = []
    for provider in PROVIDERS:
        integration = connections.get(provider.key)
        catalogs = (
            list(
                ControlCatalog.objects.filter(team=team, source=provider.key)
                .annotate(control_count=Count("controls"))
                .order_by("name")
            )
            if integration is not None and provider.kind == "compliance"
            else []
        )
        # Built before anything reads the connection's status: listing the
        # channels is what finds a refused token, and it marks the connection
        # revoked there and then.
        notifications_panel = (
            notifications.routes_panel(integration)
            if integration is not None and provider.kind == "notifications"
            else None
        )
        cards.append(
            {
                "provider": _provider_card(provider),
                "integration": _sync_state(integration),
                "is_connected": integration is not None,
                "needs_reconnect": integration is not None and integration.status == Integration.Status.REVOKED,
                "catalogs": [
                    {
                        "id": catalog.id,
                        "name": catalog.name,
                        "version": catalog.version,
                        # What the Trust Center shows, which needs both flags:
                        # the Controls tab can stop tracking a framework that
                        # is still marked published.
                        "is_published": catalog.is_published and catalog.is_active,
                        "control_count": catalog.control_count,
                        "linked_to": _linked_to(catalog),
                    }
                    for catalog in catalogs
                ],
                "notifications": notifications_panel,
            }
        )
    return cards


def _linked_to(catalog: Any) -> dict[str, Any] | None:
    """Which of the workspace's own frameworks a synced one is linked to, and how far.

    One target per synced framework, by construction of the sync, so the first
    link names it.
    """
    from sbomify.apps.controls.models import Control, ControlMapping

    links = ControlMapping.objects.filter(source_control__catalog=catalog, source=ControlMapping.Source.VANTA)
    first = links.select_related("target_control__catalog").first()
    if first is None:
        return None
    target = first.target_control.catalog
    return {
        "name": target.name,
        "linked": links.values("target_control_id").distinct().count(),
        "total": Control.objects.filter(catalog=target).count(),
    }


def _provider_card(provider: ProviderSpec) -> dict[str, Any]:
    """What the tile says about a provider, and nothing else.

    ``is_configured`` is the one derived field worth carrying: it is the answer
    to "can this deployment reach the provider at all", which the tile needs and
    which is computed from the credentials rather than being one.
    """
    return {
        "key": provider.key,
        "name": provider.name,
        "tagline": provider.tagline,
        "icon": provider.icon,
        "docs_url": provider.docs_url,
        "kind": provider.kind,
        "syncs": provider.syncs,
        "reads_intro": provider.reads_intro,
        "reads": provider.reads,
        "is_configured": provider.is_configured,
        "asks_for_credentials": provider.asks_for_credentials,
        "setup_template": provider.setup_template,
        "client_id_hint": provider.client_id_hint,
        "client_credential_hint": provider.client_credential_hint,
    }


def is_syncing(integration: Integration) -> bool:
    """Whether a sync is queued or running for this connection right now."""
    return sync_activity(integration) == "syncing"


def sync_activity(integration: Integration) -> str:
    """What the connection's sync is doing: ``syncing``, ``not_started``, ``stopped`` or ``idle``.

    A running sync writes a heartbeat (``updated_at``) at least every minute,
    so one that has gone quiet for SYNC_STALE has died, usually because a
    deploy restarted the worker under it. A queued sync that no worker has
    claimed in SYNC_QUEUE_GRACE is not going to start: nothing is consuming
    the queue. Both used to count as syncing for the claim's full 30-minute
    lease, which on a page someone is watching reads as stuck. They are now
    said plainly instead, and the next scheduled sync tries again.

    A connection that needs reconnecting is never syncing: the worker claims
    none of them.
    """
    if integration.status != Integration.Status.CONNECTED:
        return "idle"
    now = timezone.now()
    if integration.last_sync_status == Integration.SyncStatus.RUNNING:
        if integration.updated_at >= now - SYNC_STALE:
            return "syncing"
        # A run that died. A newer queued mark means someone has asked again.
        if integration.sync_queued_at is None or integration.sync_queued_at < integration.updated_at:
            return "stopped"
    if integration.sync_queued_at is not None:
        return "syncing" if integration.sync_queued_at >= now - SYNC_QUEUE_GRACE else "not_started"
    return "idle"


def _sync_state(integration: Integration | None) -> dict[str, Any] | None:
    """What the Integrations tab says about a connection, and nothing else."""
    if integration is None:
        return None
    activity = sync_activity(integration)
    return {
        "is_syncing": activity == "syncing",
        "sync_not_started": activity == "not_started",
        "sync_stopped": activity == "stopped",
        "last_sync_at": integration.last_sync_at,
        "last_sync_status": integration.last_sync_status,
        "last_sync_error": integration.last_sync_error,
        "connected_by": integration.connected_by,
        "account_name": (integration.account or {}).get("name", ""),
    }


def set_catalog_published(team: Workspace, catalog_id: str, published: bool) -> ServiceResult[str]:
    """Show or hide one synced framework on the trust center.

    Publishing is a separate, deliberate act from connecting, for the same
    reason ``product:set_visibility`` is not part of ``MANAGE``: connecting
    reads data, publishing puts a claim on a page the workspace's customers
    read. A first sync therefore lands unpublished and someone chooses.

    Publishing also needs the connection to still be there. ``disconnect``
    keeps the synced frameworks and only unpublishes them, so without this a
    settings tab left open from before the disconnect could put a framework
    nobody is syncing any more back on the trust center. Taking one down is
    always allowed: that is how a stale framework gets removed.

    The Trust Center shows a framework only while it is tracked as well, and
    the Controls tab can stop tracking one that is still marked published.
    Publishing therefore turns tracking back on, or the success it reports
    would put nothing on the page.
    """
    from sbomify.apps.controls.models import ControlCatalog
    from sbomify.apps.controls.services.catalog_service import broadcast_catalogs_changed

    catalog = ControlCatalog.objects.filter(id=catalog_id, team=team).first()
    if catalog is None:
        return ServiceResult.failure("Framework not found", status_code=404)
    if not catalog.is_integration_owned:
        return ServiceResult.failure("That framework is not managed by an integration", status_code=400)
    if (
        published
        and not Integration.objects.filter(
            team=team, provider=catalog.source, status=Integration.Status.CONNECTED
        ).exists()
    ):
        return ServiceResult.failure(
            "Reconnect this provider before putting its frameworks on your Trust Center", status_code=409
        )

    if published and not (catalog.is_published and catalog.is_active):
        catalog.is_published = catalog.is_active = True
        catalog.save(update_fields=["is_published", "is_active", "updated_at"])
        broadcast_catalogs_changed(catalog)
    elif not published and catalog.is_published:
        catalog.is_published = False
        catalog.save(update_fields=["is_published", "updated_at"])

    return ServiceResult.success(catalog.name)
