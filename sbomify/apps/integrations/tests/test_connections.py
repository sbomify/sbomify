"""Connection lifecycle: storing, refreshing, publishing and disconnecting."""

from __future__ import annotations

from datetime import timedelta

import pytest
from django.utils import timezone

from sbomify.apps.controls.models import ControlCatalog
from sbomify.apps.integrations import oauth
from sbomify.apps.integrations.exceptions import ProviderAuthError, ProviderUnavailable
from sbomify.apps.integrations.models import Integration
from sbomify.apps.integrations.providers.vanta import VANTA
from sbomify.apps.integrations.services import connections
from sbomify.apps.integrations.tests._providers import ROTATING
from sbomify.apps.teams.fixtures import sample_team_with_owner_member  # noqa: F401

pytestmark = pytest.mark.django_db


@pytest.fixture(autouse=True)
def _rotating(rotating_credentials):
    return rotating_credentials


@pytest.fixture
def connected_vanta(connected_vanta) -> Integration:
    """A connection that also holds a refresh token, for the refresh path."""
    connected_vanta.refresh_token = "vrt_live"
    connected_vanta.save()
    return connected_vanta


def _token_set(access: str = "vat_new", refresh: str = "vrt_new", *, expires_in: int = 3600) -> oauth.TokenSet:
    return oauth.TokenSet(
        access_token=access,
        refresh_token=refresh,
        expires_at=timezone.now() + timedelta(seconds=expires_in),
        scopes=("vanta-api.all:read",),
    )


class TestSaveConnection:
    def test_stores_the_credential_and_who_connected_it(self, sample_team_with_owner_member) -> None:  # noqa: F811
        integration = connections.save_connection(
            sample_team_with_owner_member.team, VANTA, _token_set(), sample_team_with_owner_member.user
        )

        assert integration.provider == "vanta"
        assert integration.access_token == "vat_new"
        assert integration.connected_by == sample_team_with_owner_member.user
        assert integration.status == Integration.Status.CONNECTED

    def test_reconnecting_replaces_rather_than_duplicates(self, sample_team_with_owner_member) -> None:  # noqa: F811
        team = sample_team_with_owner_member.team
        connections.save_connection(team, VANTA, _token_set("vat_one"), sample_team_with_owner_member.user)
        connections.save_connection(team, VANTA, _token_set("vat_two"), sample_team_with_owner_member.user)

        assert Integration.objects.filter(team=team, provider="vanta").count() == 1
        assert Integration.objects.get(team=team, provider="vanta").access_token == "vat_two"


class TestAccessToken:
    def test_a_fresh_token_is_handed_straight_back(self, connected_vanta, monkeypatch) -> None:
        def fail(*args, **kwargs):
            raise AssertionError("should not have refreshed")

        monkeypatch.setattr(oauth, "refresh", fail)

        assert connections.access_token(connected_vanta, ROTATING) == "vat_live"

    @pytest.mark.parametrize(
        "expires_at",
        [None, timezone.now() - timedelta(minutes=1), timezone.now() + timedelta(minutes=1)],
        ids=["no-expiry", "expired", "inside-the-leeway"],
    )
    def test_a_stale_token_is_rotated_and_persisted(self, connected_vanta, monkeypatch, expires_at) -> None:
        connected_vanta.token_expires_at = expires_at
        connected_vanta.save()
        monkeypatch.setattr(oauth, "refresh", lambda provider, token: _token_set("vat_rotated", "vrt_rotated"))

        assert connections.access_token(connected_vanta, ROTATING) == "vat_rotated"

        connected_vanta.refresh_from_db()
        assert connected_vanta.access_token == "vat_rotated"
        # Vanta rotates the refresh token too, and the new one has to be on
        # disk before the access token is used.
        assert connected_vanta.refresh_token == "vrt_rotated"

    def test_a_reissue_with_no_new_refresh_token_keeps_the_old_one(self, connected_vanta, monkeypatch) -> None:
        connected_vanta.token_expires_at = None
        connected_vanta.save()
        monkeypatch.setattr(oauth, "refresh", lambda provider, token: _token_set("vat_rotated", ""))

        connections.access_token(connected_vanta, ROTATING)

        connected_vanta.refresh_from_db()
        assert connected_vanta.refresh_token == "vrt_live"

    def test_a_refused_refresh_asks_for_a_reconnect(self, connected_vanta, monkeypatch) -> None:
        connected_vanta.token_expires_at = None
        connected_vanta.save()

        def refuse(provider, token):
            raise ProviderAuthError("refused", service="vanta")

        monkeypatch.setattr(oauth, "refresh", refuse)

        with pytest.raises(ProviderAuthError):
            connections.access_token(connected_vanta, ROTATING)

        connected_vanta.refresh_from_db()
        assert connected_vanta.status == Integration.Status.REVOKED

    def test_an_unreachable_provider_leaves_the_connection_alone(self, connected_vanta, monkeypatch) -> None:
        """A 503 at the token endpoint is not a dead credential.

        Marking it revoked would stop the scheduler queueing this workspace at
        all, so one bad minute would silently end syncing until a human redid
        OAuth.
        """
        connected_vanta.token_expires_at = None
        connected_vanta.save()

        def unavailable(provider, token):
            raise ProviderUnavailable("Vanta is not answering.", service="vanta")

        monkeypatch.setattr(oauth, "refresh", unavailable)

        with pytest.raises(ProviderUnavailable):
            connections.access_token(connected_vanta, ROTATING)

        connected_vanta.refresh_from_db()
        assert connected_vanta.status == Integration.Status.CONNECTED
        assert connected_vanta.refresh_token == "vrt_live"

    def test_a_deployment_missing_its_client_secret_keeps_the_connection(
        self, connected_vanta, rotating_credentials, monkeypatch
    ) -> None:
        """Our own missing setting is not the provider refusing the workspace.

        Sent anyway, the refresh is refused, and a refusal revokes the
        connection for good: restoring the setting would leave every workspace
        to reconnect by hand.
        """
        rotating_credentials.ROTATING_CLIENT_SECRET = ""
        connected_vanta.token_expires_at = None
        connected_vanta.save()

        class Refused:
            status_code = 401

        monkeypatch.setattr(oauth, "request_with_retry", lambda *args, **kwargs: Refused())

        with pytest.raises(ProviderUnavailable):
            connections.access_token(connected_vanta, ROTATING)

        connected_vanta.refresh_from_db()
        assert connected_vanta.status == Integration.Status.CONNECTED

    def test_a_connection_with_no_refresh_token_cannot_recover(self, connected_vanta) -> None:
        connected_vanta.refresh_token = ""
        connected_vanta.token_expires_at = None
        connected_vanta.save()

        with pytest.raises(ProviderAuthError):
            connections.access_token(connected_vanta, ROTATING)

        connected_vanta.refresh_from_db()
        assert connected_vanta.status == Integration.Status.REVOKED


class TestConcurrentRefresh:
    def test_a_second_caller_finds_the_token_already_rotated(self, connected_vanta, monkeypatch) -> None:
        """Two callers must not both spend a refresh token the provider rotates.

        "Sync now" landing on top of the scheduled run is the real case: both
        read the same stored token, both send it, and the loser's 401 reads as
        a dead credential and revokes a working connection. The row lock turns
        the second caller into a no-op instead.
        """
        connected_vanta.token_expires_at = None
        connected_vanta.save()

        calls: list[str] = []

        def refresh_once(provider, token):
            calls.append(token)
            return _token_set("vat_rotated", "vrt_rotated")

        monkeypatch.setattr(oauth, "refresh", refresh_once)

        first = connections.access_token(connected_vanta, ROTATING)
        # A second caller holding its own copy of the row, as a separate
        # process would.
        second_view = Integration.objects.get(pk=connected_vanta.pk)
        second = connections.access_token(second_view, ROTATING)

        assert first == second == "vat_rotated"
        assert calls == ["vrt_live"]

    def test_the_callers_own_instance_is_brought_up_to_date(self, connected_vanta, monkeypatch) -> None:
        """The caller goes on using the object it passed in, so it must be current."""
        connected_vanta.token_expires_at = None
        connected_vanta.save()
        monkeypatch.setattr(oauth, "refresh", lambda provider, token: _token_set("vat_rotated", "vrt_rotated"))

        connections.access_token(connected_vanta, ROTATING)

        assert connected_vanta.access_token == "vat_rotated"
        assert connected_vanta.refresh_token == "vrt_rotated"


@pytest.mark.django_db
class TestDisconnect:
    def test_takes_synced_frameworks_off_the_trust_center(self, connected_vanta) -> None:
        catalog = ControlCatalog.objects.create(
            team=connected_vanta.team,
            name="SOC 2 Type II",
            version="",
            source=ControlCatalog.Source.VANTA,
            external_id="fw_soc2",
            is_published=True,
        )

        assert connections.disconnect(connected_vanta.team, "vanta").ok

        catalog.refresh_from_db()
        assert catalog.is_published is False
        assert not Integration.objects.filter(id=connected_vanta.id).exists()

    def test_a_reconnect_landing_mid_disconnect_keeps_the_new_connection(self, connected_vanta, monkeypatch) -> None:
        """The disconnect read the old connection; deleting by that read would throw
        away credentials somebody has just authorized."""
        catalog = ControlCatalog.objects.create(
            team=connected_vanta.team,
            name="SOC 2 Type II",
            version="",
            source=ControlCatalog.Source.VANTA,
            external_id="fw_soc2",
            is_published=True,
        )
        read = connections.get_integration

        def read_then_reconnect(team, provider_key):
            stale = read(team, provider_key)
            connections.save_connection(team, VANTA, _token_set("vat_reconnected", "vrt_reconnected"), None)
            return stale

        monkeypatch.setattr(connections, "get_integration", read_then_reconnect)

        result = connections.disconnect(connected_vanta.team, "vanta")

        assert not result.ok
        assert Integration.objects.get(id=connected_vanta.id).access_token == "vat_reconnected"
        catalog.refresh_from_db()
        assert catalog.is_published is True

    def test_keeps_the_synced_data_so_a_reconnect_is_not_a_reimport(self, connected_vanta) -> None:
        ControlCatalog.objects.create(
            team=connected_vanta.team,
            name="SOC 2 Type II",
            version="",
            source=ControlCatalog.Source.VANTA,
            external_id="fw_soc2",
            is_active=True,
        )

        connections.disconnect(connected_vanta.team, "vanta")

        assert ControlCatalog.objects.filter(team=connected_vanta.team, source="vanta").exists()

    def test_leaves_hand_maintained_frameworks_published(self, connected_vanta) -> None:
        builtin = ControlCatalog.objects.create(
            team=connected_vanta.team,
            name="ISO 27001:2022",
            version="2022",
            source=ControlCatalog.Source.BUILTIN,
            is_published=True,
        )

        connections.disconnect(connected_vanta.team, "vanta")

        builtin.refresh_from_db()
        assert builtin.is_published is True

    def test_disconnecting_what_is_not_connected_is_a_404(self, sample_team_with_owner_member) -> None:  # noqa: F811
        result = connections.disconnect(sample_team_with_owner_member.team, "vanta")
        assert not result.ok
        assert result.status_code == 404


class TestPublishing:
    @pytest.fixture
    def synced_catalog(self, connected_vanta) -> ControlCatalog:
        return ControlCatalog.objects.create(
            team=connected_vanta.team,
            name="SOC 2 Type II",
            version="",
            source=ControlCatalog.Source.VANTA,
            external_id="fw_soc2",
            is_published=False,
        )

    def test_publishing_puts_a_framework_on_the_trust_center(self, connected_vanta, synced_catalog) -> None:
        result = connections.set_catalog_published(connected_vanta.team, synced_catalog.id, True)

        assert result.ok
        assert result.value == "SOC 2 Type II"
        synced_catalog.refresh_from_db()
        assert synced_catalog.is_published is True

    def test_publishing_does_not_touch_whether_it_is_tracked(self, connected_vanta, synced_catalog) -> None:
        connections.set_catalog_published(connected_vanta.team, synced_catalog.id, False)

        synced_catalog.refresh_from_db()
        assert synced_catalog.is_active is True

    def test_unpublishing_takes_it_off_again(self, connected_vanta, synced_catalog) -> None:
        synced_catalog.is_published = True
        synced_catalog.save()

        connections.set_catalog_published(connected_vanta.team, synced_catalog.id, False)

        synced_catalog.refresh_from_db()
        assert synced_catalog.is_published is False

    def test_publishing_a_framework_turned_off_in_controls_shows_it_again(
        self, connected_vanta, synced_catalog
    ) -> None:
        """The Trust Center shows a framework only while it is tracked and published,
        so reporting a publication that leaves it untracked would be a false success."""
        from sbomify.apps.controls.services.catalog_service import deactivate_catalog
        from sbomify.apps.controls.services.public_service import get_public_controls_list

        synced_catalog.is_published = True
        synced_catalog.save()
        connected_vanta.last_sync_at = timezone.now()
        connected_vanta.save()
        deactivate_catalog(synced_catalog.id, connected_vanta.team)

        card = connections.provider_cards(connected_vanta.team)[0]
        assert card["catalogs"][0]["is_published"] is False

        assert connections.set_catalog_published(connected_vanta.team, synced_catalog.id, True).ok

        from sbomify.apps.controls.models import Control, ControlStatus

        control = Control.objects.create(catalog=synced_catalog, control_id="CC1.1", title="Completed control")
        ControlStatus.objects.create(control=control, product=None, status=ControlStatus.Status.COMPLIANT)
        listed = get_public_controls_list(connected_vanta.team).value or []
        assert [entry["catalog"]["name"] for entry in listed] == ["SOC 2 Type II"]

    def test_refuses_a_framework_no_integration_owns(self, connected_vanta) -> None:
        """This endpoint publishes synced data; hand-maintained catalogues are not its business."""
        builtin = ControlCatalog.objects.create(
            team=connected_vanta.team, name="HIPAA", version="2024", source=ControlCatalog.Source.BUILTIN
        )

        result = connections.set_catalog_published(connected_vanta.team, builtin.id, True)

        assert not result.ok
        assert result.status_code == 400

    def test_refuses_a_framework_from_another_workspace(self, connected_vanta, guest_user) -> None:
        from sbomify.apps.teams.models import Workspace

        other_team = Workspace.objects.create(name="Other workspace")
        foreign = ControlCatalog.objects.create(
            team=other_team, name="SOC 2 Type II", version="", source=ControlCatalog.Source.VANTA
        )

        result = connections.set_catalog_published(connected_vanta.team, foreign.id, True)

        assert not result.ok
        assert result.status_code == 404


class TestProviderCards:
    def test_lists_every_provider_even_when_nothing_is_connected(self, sample_team_with_owner_member) -> None:  # noqa: F811
        cards = connections.provider_cards(sample_team_with_owner_member.team)

        assert [card["provider"]["key"] for card in cards] == ["vanta", "slack"]
        assert cards[0]["is_connected"] is False
        assert cards[0]["catalogs"] == []

    def test_a_connected_card_carries_its_synced_frameworks(self, connected_vanta) -> None:
        ControlCatalog.objects.create(
            team=connected_vanta.team,
            name="SOC 2 Type II",
            version="",
            source=ControlCatalog.Source.VANTA,
            external_id="fw_soc2",
            is_published=True,
        )

        card = connections.provider_cards(connected_vanta.team)[0]

        assert card["is_connected"] is True
        assert card["needs_reconnect"] is False
        assert [catalog["name"] for catalog in card["catalogs"]] == ["SOC 2 Type II"]
        assert card["catalogs"][0]["is_published"] is True

    def test_a_revoked_connection_is_flagged_for_a_reconnect(self, connected_vanta) -> None:
        connected_vanta.status = Integration.Status.REVOKED
        connected_vanta.save()

        card = connections.provider_cards(connected_vanta.team)[0]

        assert card["needs_reconnect"] is True


class TestARefusalDoesNotOutliveTheCredentialItRefused:
    def test_a_reconnect_during_the_refusal_is_not_revoked(self, connected_vanta, monkeypatch) -> None:
        """The refusal is applied after the lock, so a reconnect can land first.

        Saving the instance we hold would push "needs reconnecting" over the
        connection somebody has just fixed, and the workspace would be told to
        redo OAuth it had already redone.
        """
        connected_vanta.token_expires_at = None
        connected_vanta.save()

        def refuse_then_reconnect(provider, token):
            connections.save_connection(
                connected_vanta.team, VANTA, _token_set("vat_reconnected", "vrt_reconnected"), None
            )
            raise ProviderAuthError("refused", service="vanta")

        monkeypatch.setattr(oauth, "refresh", refuse_then_reconnect)

        with pytest.raises(ProviderAuthError):
            connections.access_token(connected_vanta, ROTATING)

        stored = Integration.objects.get(pk=connected_vanta.pk)
        assert stored.status == Integration.Status.CONNECTED
        assert stored.refresh_token == "vrt_reconnected"
        # The caller's own instance has to describe the row, not the refusal.
        assert connected_vanta.status == Integration.Status.CONNECTED

    def test_a_refusal_on_the_stored_credential_still_revokes(self, connected_vanta, monkeypatch) -> None:
        connected_vanta.token_expires_at = None
        connected_vanta.save()

        monkeypatch.setattr(
            oauth, "refresh", lambda provider, token: (_ for _ in ()).throw(ProviderAuthError("no", service="vanta"))
        )

        with pytest.raises(ProviderAuthError):
            connections.access_token(connected_vanta, ROTATING)

        assert Integration.objects.get(pk=connected_vanta.pk).status == Integration.Status.REVOKED


class TestNoCredentialReachesATemplate:
    def test_the_card_carries_sync_state_and_not_the_connection(self, connected_vanta) -> None:
        """The panel needs four fields, so four fields is what it is handed.

        Passing the model would put a live access and refresh token one
        ``{{ }}`` away from a public settings page, and would put every field
        added to ``Integration`` later there too.
        """
        card = connections.provider_cards(connected_vanta.team)[0]

        assert not isinstance(card["integration"], Integration)
        assert set(card["integration"]) == {
            "is_syncing",
            "sync_not_started",
            "sync_stopped",
            "last_sync_at",
            "last_sync_status",
            "last_sync_error",
            "connected_by",
            "account_name",
        }
        assert "vat_live" not in str(card)
        assert "vrt_live" not in str(card)


class TestAReconnectSupersedesTheRunItReplaced:
    def test_reconnecting_clears_a_claim_left_by_the_old_credential(self, connected_vanta) -> None:
        """Otherwise the connection is unsyncable for the length of the lease.

        The callback queues a run as soon as the reconnect lands, and the claim
        that run has to take was renewed by the reconnect itself.
        """
        connected_vanta.last_sync_status = Integration.SyncStatus.RUNNING
        connected_vanta.save()

        connections.save_connection(connected_vanta.team, VANTA, _token_set("vat_two", "vrt_two"), None)

        stored = Integration.objects.get(pk=connected_vanta.pk)
        assert stored.last_sync_status == Integration.SyncStatus.FAILED
        assert "reconnect" in stored.last_sync_error

    def test_a_finished_sync_survives_a_reconnect(self, connected_vanta) -> None:
        """Only a run still in flight is superseded; what it synced is still true."""
        synced_at = timezone.now() - timedelta(hours=2)
        Integration.objects.filter(pk=connected_vanta.pk).update(
            last_sync_status=Integration.SyncStatus.OK, last_sync_at=synced_at
        )

        connections.save_connection(connected_vanta.team, VANTA, _token_set("vat_two", "vrt_two"), None)

        stored = Integration.objects.get(pk=connected_vanta.pk)
        assert stored.last_sync_status == Integration.SyncStatus.OK
        assert stored.last_sync_at == synced_at


class TestPublishingNeedsTheConnectionToStillBeThere:
    """`disconnect` keeps the synced frameworks and only unpublishes them.

    Without a check here a settings tab left open from before the disconnect
    could put a framework nobody is syncing any more back on the trust center,
    which is the one thing disconnecting is supposed to guarantee.
    """

    def _vanta_catalog(self, team) -> ControlCatalog:
        return ControlCatalog.objects.create(
            team=team,
            name="SOC 2 Type II",
            version="SOC 2",
            source=ControlCatalog.Source.VANTA,
            external_id="fw_soc2",
            is_published=True,
        )

    def test_publishing_after_a_disconnect_is_refused(self, connected_vanta) -> None:
        team = connected_vanta.team
        catalog = self._vanta_catalog(team)
        connections.set_catalog_published(team, catalog.id, False)
        connected_vanta.delete()

        result = connections.set_catalog_published(team, catalog.id, True)

        assert not result.ok
        assert result.status_code == 409
        catalog.refresh_from_db()
        assert catalog.is_published is False

    def test_publishing_while_a_reconnect_is_pending_is_refused(self, connected_vanta) -> None:
        team = connected_vanta.team
        catalog = self._vanta_catalog(team)
        connections.set_catalog_published(team, catalog.id, False)
        connected_vanta.status = Integration.Status.REVOKED
        connected_vanta.save()

        assert not connections.set_catalog_published(team, catalog.id, True).ok

    def test_unpublishing_is_always_allowed(self, connected_vanta) -> None:
        """Taking a stale framework down is how it gets removed."""
        team = connected_vanta.team
        catalog = self._vanta_catalog(team)
        connected_vanta.delete()

        result = connections.set_catalog_published(team, catalog.id, False)

        assert result.ok
        catalog.refresh_from_db()
        assert catalog.is_published is False

    def test_a_live_connection_still_publishes(self, connected_vanta) -> None:
        team = connected_vanta.team
        catalog = self._vanta_catalog(team)
        connections.set_catalog_published(team, catalog.id, False)

        assert connections.set_catalog_published(team, catalog.id, True).ok


class TestNoProviderCredentialReachesATemplate:
    """`ProviderSpec` resolves its credentials when they are touched.

    `client_id` and `client_secret` are properties reading deployment settings,
    so a spec in a template context is a secret one `{{ }}` away, whatever the
    current markup happens to render. The card carries the seven fields the
    tile reads instead.
    """

    def test_the_card_carries_no_credential(self, vanta_credentials, sample_team_with_owner_member) -> None:  # noqa: F811
        card = connections.provider_cards(sample_team_with_owner_member.team)[0]

        assert not isinstance(card["provider"], type(VANTA))
        assert set(card["provider"]) == {
            "key",
            "name",
            "tagline",
            "icon",
            "docs_url",
            "kind",
            "syncs",
            "reads_intro",
            "reads",
            "is_configured",
            "asks_for_credentials",
            "setup_template",
            "client_id_hint",
            "client_credential_hint",
        }
        assert "vcs_workspace" not in str(card)
        assert "vci_workspace" not in str(card)

    def test_the_tile_still_knows_whether_it_can_connect(
        self, vanta_credentials, sample_team_with_owner_member
    ) -> None:  # noqa: F811
        """is_configured is derived from the credentials, so it has to survive."""
        card = connections.provider_cards(sample_team_with_owner_member.team)[0]

        assert card["provider"]["is_configured"] is True

    def test_a_deployment_without_credentials_says_so(self, settings, sample_team_with_owner_member) -> None:  # noqa: F811
        settings.VANTA_OAUTH_TOKEN_URL = ""

        card = connections.provider_cards(sample_team_with_owner_member.team)[0]

        assert card["provider"]["is_configured"] is False


class TestClientCredentials:
    """Vanta connects with an application the workspace created in Vanta."""

    @pytest.fixture
    def minted(self, monkeypatch) -> list[tuple[str, str]]:
        calls: list[tuple[str, str]] = []

        def mint(provider, client_id, client_secret):
            calls.append((client_id, client_secret))
            return oauth.TokenSet(
                access_token=f"vat_minted_{len(calls)}",
                refresh_token="",
                expires_at=timezone.now() + timedelta(hours=1),
                scopes=("vanta-api.all:read",),
            )

        monkeypatch.setattr(oauth, "client_credentials_grant", mint)
        return calls

    def test_connecting_stores_the_application_and_its_first_token(
        self,
        sample_team_with_owner_member,  # noqa: F811
        minted,
    ) -> None:
        result = connections.connect_with_client_credentials(
            sample_team_with_owner_member.team,
            VANTA,
            "  vci_mine ",
            "vcs_mine\n",
            sample_team_with_owner_member.user,
        )

        assert result.ok
        integration = Integration.objects.get(team=sample_team_with_owner_member.team, provider="vanta")
        assert (integration.client_id, integration.client_secret) == ("vci_mine", "vcs_mine")
        # Kept rather than minted again for the first sync: Vanta allows one
        # live token per application, so a second mint would only waste this.
        assert integration.access_token == "vat_minted_1"
        assert integration.refresh_token == ""
        assert minted == [("vci_mine", "vcs_mine")]

    @pytest.mark.parametrize(("client_id", "client_secret"), [("", "vcs"), ("vci", " "), ("x" * 256, "vcs")])
    def test_a_missing_or_absurd_credential_is_turned_away_unsent(
        self,
        sample_team_with_owner_member,  # noqa: F811
        minted,
        client_id,
        client_secret,
    ) -> None:
        result = connections.connect_with_client_credentials(
            sample_team_with_owner_member.team, VANTA, client_id, client_secret, None
        )

        assert not result.ok
        assert minted == []
        assert not Integration.objects.filter(team=sample_team_with_owner_member.team).exists()

    def test_credentials_vanta_refuses_are_not_stored(self, sample_team_with_owner_member, monkeypatch) -> None:  # noqa: F811
        def refuse(provider, client_id, client_secret):
            raise ProviderAuthError("Vanta refused the connection.", service="vanta")

        monkeypatch.setattr(oauth, "client_credentials_grant", refuse)

        result = connections.connect_with_client_credentials(
            sample_team_with_owner_member.team, VANTA, "vci_wrong", "vcs_wrong", None
        )

        assert not result.ok
        assert result.status_code == 400
        assert "vcs_wrong" not in (result.error or "")
        assert not Integration.objects.filter(team=sample_team_with_owner_member.team).exists()

    def test_an_unreachable_vanta_stores_nothing(self, sample_team_with_owner_member, monkeypatch) -> None:  # noqa: F811
        def unavailable(provider, client_id, client_secret):
            raise ProviderUnavailable("Vanta is not answering.", service="vanta")

        monkeypatch.setattr(oauth, "client_credentials_grant", unavailable)

        result = connections.connect_with_client_credentials(
            sample_team_with_owner_member.team, VANTA, "vci", "vcs", None
        )

        assert not result.ok
        assert result.status_code == 502

    def test_a_fresh_token_is_reused(self, connected_vanta, minted) -> None:
        assert connections.access_token(connected_vanta, VANTA) == "vat_live"
        assert minted == []

    def test_an_expired_token_is_replaced_from_the_stored_application(self, connected_vanta, minted) -> None:
        connected_vanta.token_expires_at = timezone.now() - timedelta(minutes=1)
        connected_vanta.save()

        assert connections.access_token(connected_vanta, VANTA) == "vat_minted_1"

        assert minted == [("vci_workspace", "vcs_workspace")]
        connected_vanta.refresh_from_db()
        assert connected_vanta.access_token == "vat_minted_1"
        assert connected_vanta.status == Integration.Status.CONNECTED

    def test_a_second_caller_does_not_mint_over_the_first(self, connected_vanta, minted) -> None:
        """Minting revokes Vanta's previous token, so two mints would break a running sync."""
        connected_vanta.token_expires_at = None
        connected_vanta.save()

        first = connections.access_token(connected_vanta, VANTA)
        second = connections.access_token(Integration.objects.get(pk=connected_vanta.pk), VANTA)

        assert first == second == "vat_minted_1"
        assert len(minted) == 1

    def test_a_deleted_application_asks_for_new_credentials(self, connected_vanta, monkeypatch) -> None:
        connected_vanta.token_expires_at = None
        connected_vanta.save()

        def refuse(provider, client_id, client_secret):
            raise ProviderAuthError("Vanta refused the connection.", service="vanta")

        monkeypatch.setattr(oauth, "client_credentials_grant", refuse)

        with pytest.raises(ProviderAuthError):
            connections.access_token(connected_vanta, VANTA)

        connected_vanta.refresh_from_db()
        assert connected_vanta.status == Integration.Status.REVOKED
        assert "client ID and secret" in connected_vanta.last_sync_error

    def test_new_credentials_entered_during_a_refusal_are_not_revoked(self, connected_vanta, monkeypatch) -> None:
        connected_vanta.token_expires_at = None
        connected_vanta.save()

        def refuse_then_reconnect(provider, client_id, client_secret):
            connections.save_connection(
                connected_vanta.team,
                VANTA,
                _token_set("vat_new", ""),
                None,
                client_id="vci_new",
                client_secret="vcs_new",
            )
            raise ProviderAuthError("refused", service="vanta")

        monkeypatch.setattr(oauth, "client_credentials_grant", refuse_then_reconnect)

        with pytest.raises(ProviderAuthError):
            connections.access_token(connected_vanta, VANTA)

        stored = Integration.objects.get(pk=connected_vanta.pk)
        assert stored.status == Integration.Status.CONNECTED
        assert stored.client_secret == "vcs_new"

    def test_the_secret_never_reaches_the_card(self, connected_vanta) -> None:
        card = connections.provider_cards(connected_vanta.team)[0]

        assert "vcs_workspace" not in str(card)


class TestWrongKindOfApplication:
    def test_a_scope_refusal_says_which_application_to_create(self, sample_team_with_owner_member, monkeypatch) -> None:  # noqa: F811
        from sbomify.apps.integrations.exceptions import ProviderScopeRefused

        def refuse(provider, client_id, client_secret):
            raise ProviderScopeRefused("Vanta refused the permissions sbomify asks for.", service="vanta")

        monkeypatch.setattr(oauth, "client_credentials_grant", refuse)

        result = connections.connect_with_client_credentials(
            sample_team_with_owner_member.team, VANTA, "vci_mine", "vcs_mine", None
        )

        assert not result.ok
        assert result.error == VANTA.scope_refused_hint
        assert "Manage Vanta" in (result.error or "")
        assert not Integration.objects.filter(team=sample_team_with_owner_member.team).exists()
