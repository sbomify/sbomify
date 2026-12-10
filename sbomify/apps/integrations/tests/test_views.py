"""The Integrations tab, the connect redirect, and the OAuth callback."""

from __future__ import annotations

import re
from datetime import timedelta
from urllib.parse import parse_qs, urlparse

import pytest
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from sbomify.apps.controls.models import Control, ControlCatalog
from sbomify.apps.core.tests.shared_fixtures import setup_authenticated_client_session
from sbomify.apps.integrations import oauth, tasks
from sbomify.apps.integrations.exceptions import ProviderAuthError
from sbomify.apps.integrations.models import Integration
from sbomify.apps.integrations.services.sync import SYNC_QUEUE_GRACE, SYNC_STALE
from sbomify.apps.teams.fixtures import sample_team_with_owner_member  # noqa: F401
from sbomify.apps.teams.models import Member

pytestmark = pytest.mark.django_db


def _panel_url(team) -> str:
    return reverse("integrations:panel", kwargs={"workspace_key": team.key})


def _token_set() -> oauth.TokenSet:
    return oauth.TokenSet(
        access_token="vat_new",
        refresh_token="vrt_new",
        expires_at=timezone.now() + timedelta(hours=1),
        scopes=("vanta-api.all:read",),
    )


@pytest.fixture
def no_queue(monkeypatch):
    """Swallow the queued sync so a view test never needs a broker."""
    queued: list[str] = []
    monkeypatch.setattr(tasks.sync_integration, "send", lambda integration_id: queued.append(integration_id))
    return queued


class TestPanel:
    def test_an_admin_sees_the_provider(self, admin_client_for_team, sample_team_with_owner_member) -> None:  # noqa: F811
        response = admin_client_for_team.get(_panel_url(sample_team_with_owner_member.team), HTTP_HX_REQUEST="true")

        assert response.status_code == 200
        assert b"Vanta" in response.content

    def test_a_member_may_not_open_it(self, sample_team_with_owner_member, guest_user) -> None:  # noqa: F811
        """Integrations is workspace configuration, so it is ADMINISTER like every other section."""
        team = sample_team_with_owner_member.team
        Member.objects.create(user=guest_user, team=team, role="member")
        client = Client()
        setup_authenticated_client_session(client, team, guest_user)

        response = client.get(_panel_url(team), HTTP_HX_REQUEST="true")

        assert response.status_code == 403

    def test_it_needs_a_sign_in(self, sample_team_with_owner_member) -> None:  # noqa: F811
        response = Client().get(_panel_url(sample_team_with_owner_member.team), HTTP_HX_REQUEST="true")
        assert response.status_code == 302
        assert response["Location"].startswith("/login")

    def test_a_direct_visit_is_a_404_even_signed_out(self, sample_team_with_owner_member) -> None:  # noqa: F811
        """The panel is a fragment, not a page: a plain GET gets 404 whoever asks, before the login gate."""
        assert Client().get(_panel_url(sample_team_with_owner_member.team)).status_code == 404

    @pytest.mark.usefixtures("vanta_credentials")
    def test_an_unconnected_provider_offers_to_connect(
        self, admin_client_for_team, sample_team_with_owner_member  # noqa: F811
    ) -> None:
        response = admin_client_for_team.get(_panel_url(sample_team_with_owner_member.team), HTTP_HX_REQUEST="true")

        assert b"Connect Vanta" in response.content

    def test_a_deployment_with_no_credentials_says_so(
        self, admin_client_for_team, sample_team_with_owner_member, settings  # noqa: F811
    ) -> None:
        settings.VANTA_OAUTH_TOKEN_URL = ""

        response = admin_client_for_team.get(_panel_url(sample_team_with_owner_member.team), HTTP_HX_REQUEST="true")

        assert b"Not available here" in response.content
        assert b"Connect Vanta" not in response.content

    @pytest.mark.usefixtures("vanta_credentials")
    def test_a_connected_provider_lists_its_frameworks(self, admin_client_for_team, connected_vanta) -> None:
        ControlCatalog.objects.create(
            team=connected_vanta.team,
            name="SOC 2 Type II",
            version="",
            source=ControlCatalog.Source.VANTA,
            external_id="fw_soc2",
            is_published=True,
        )

        response = admin_client_for_team.get(_panel_url(connected_vanta.team), HTTP_HX_REQUEST="true")

        assert b"SOC 2 Type II" in response.content
        assert b"Sync now" in response.content

    def test_a_connection_survives_the_deployment_losing_its_credentials(
        self, admin_client_for_team, connected_vanta, settings
    ) -> None:
        """A workspace still has to be able to see and remove what it published."""
        settings.VANTA_OAUTH_TOKEN_URL = ""
        ControlCatalog.objects.create(
            team=connected_vanta.team,
            name="SOC 2 Type II",
            version="",
            source=ControlCatalog.Source.VANTA,
            external_id="fw_soc2",
            is_published=True,
        )

        response = admin_client_for_team.get(_panel_url(connected_vanta.team), HTTP_HX_REQUEST="true")

        assert b"SOC 2 Type II" in response.content
        assert b"Disconnect" in response.content

    @pytest.mark.usefixtures("vanta_credentials")
    def test_a_revoked_connection_offers_a_reconnect_instead_of_a_sync(
        self, admin_client_for_team, connected_vanta
    ) -> None:
        """Syncing a dead credential cannot work, so the button says what will."""
        connected_vanta.status = Integration.Status.REVOKED
        connected_vanta.save()

        response = admin_client_for_team.get(_panel_url(connected_vanta.team), HTTP_HX_REQUEST="true")

        assert b"Reconnect" in response.content
        assert b"Sync now" not in response.content

    def test_no_credential_ever_reaches_the_page(self, admin_client_for_team, connected_vanta) -> None:
        response = admin_client_for_team.get(_panel_url(connected_vanta.team), HTTP_HX_REQUEST="true")

        assert b"vat_live" not in response.content
        assert b"vrt_live" not in response.content


# The status pill beside "Connected", matched on its own text so "Syncing..." on
# the button does not count.
_SYNCING_BADGE = re.compile(r">\s*Syncing\s*<")


def _catalog(integration, name: str, controls: int = 0) -> ControlCatalog:
    catalog = ControlCatalog.objects.create(
        team=integration.team,
        name=name,
        version="",
        source=ControlCatalog.Source.VANTA,
        external_id=f"fw_{name}",
    )
    for number in range(controls):
        Control.objects.create(catalog=catalog, group="", control_id=f"C{number}", title=f"Control {number}")
    return catalog


@pytest.mark.usefixtures("vanta_credentials")
class TestASyncInProgress:
    """Frameworks must not pop in, and a half-read one must not look finished."""

    def _panel(self, client, integration) -> str:
        return client.get(_panel_url(integration.team), HTTP_HX_REQUEST="true").content.decode()

    def test_a_queued_sync_shows_as_syncing_before_a_worker_takes_it(
        self, admin_client_for_team, connected_vanta
    ) -> None:
        Integration.objects.filter(pk=connected_vanta.pk).update(sync_queued_at=timezone.now())

        html = self._panel(admin_client_for_team, connected_vanta)

        assert _SYNCING_BADGE.search(html)
        assert "Syncing..." in html
        assert "Sync now<" not in html

    def test_the_first_sync_shows_a_placeholder_instead_of_half_read_frameworks(
        self, admin_client_for_team, connected_vanta
    ) -> None:
        Integration.objects.filter(pk=connected_vanta.pk).update(last_sync_status=Integration.SyncStatus.RUNNING)
        _catalog(connected_vanta, "HIPAA", controls=2)
        _catalog(connected_vanta, "ISO 27001")

        html = self._panel(admin_client_for_team, connected_vanta)

        assert "Reading your frameworks from Vanta" in html
        # A first sync is several minutes of paced requests; say so, or it reads as stuck.
        assert "takes a few minutes" in html
        assert "HIPAA" not in html
        assert "0 controls" not in html
        assert "No frameworks yet" not in html

    def test_a_later_sync_keeps_the_list_and_does_not_call_an_empty_framework_final(
        self, admin_client_for_team, connected_vanta
    ) -> None:
        Integration.objects.filter(pk=connected_vanta.pk).update(
            last_sync_status=Integration.SyncStatus.RUNNING, last_sync_at=timezone.now() - timedelta(hours=6)
        )
        _catalog(connected_vanta, "HIPAA", controls=2)
        _catalog(connected_vanta, "ISO 27001")

        html = self._panel(admin_client_for_team, connected_vanta)

        assert "HIPAA" in html
        assert "2 controls" in html
        assert "Controls still syncing" in html
        assert "0 controls" not in html

    def test_a_syncing_panel_polls_so_a_lost_completion_cannot_strand_it(
        self, admin_client_for_team, connected_vanta
    ) -> None:
        Integration.objects.filter(pk=connected_vanta.pk).update(last_sync_status=Integration.SyncStatus.RUNNING)

        assert "data-sync-poll" in self._panel(admin_client_for_team, connected_vanta)

    def test_an_idle_panel_does_not_poll(self, admin_client_for_team, connected_vanta) -> None:
        """Including once the lease runs out, which is how a stranded panel stops polling."""
        stale = timezone.now() - tasks.SYNC_LEASE - timedelta(minutes=1)
        Integration.objects.filter(pk=connected_vanta.pk).update(
            last_sync_status=Integration.SyncStatus.RUNNING, updated_at=stale, sync_queued_at=stale
        )

        assert "data-sync-poll" not in self._panel(admin_client_for_team, connected_vanta)

    def test_a_queued_sync_no_worker_picks_up_does_not_leave_the_card_stuck(
        self, admin_client_for_team, connected_vanta
    ) -> None:
        """What stage showed: queued, never claimed, and "Syncing" for the full lease."""
        never_claimed = timezone.now() - SYNC_QUEUE_GRACE - timedelta(minutes=1)
        Integration.objects.filter(pk=connected_vanta.pk).update(sync_queued_at=never_claimed)

        html = self._panel(admin_client_for_team, connected_vanta)

        assert not _SYNCING_BADGE.search(html)
        assert "Syncing..." not in html
        assert "data-sync-poll" not in html
        assert "Sync has not started" in html
        assert "Sync now" in html

    def test_a_run_that_stopped_heartbeating_is_reported_as_stopped(
        self, admin_client_for_team, connected_vanta
    ) -> None:
        """A deploy restarting the worker mid-run is told within minutes, not half an hour."""
        quiet = timezone.now() - SYNC_STALE - timedelta(minutes=1)
        Integration.objects.filter(pk=connected_vanta.pk).update(
            last_sync_status=Integration.SyncStatus.RUNNING, updated_at=quiet
        )

        html = self._panel(admin_client_for_team, connected_vanta)

        assert not _SYNCING_BADGE.search(html)
        assert "Last sync stopped" in html

    def test_a_run_with_a_recent_heartbeat_is_still_syncing(self, admin_client_for_team, connected_vanta) -> None:
        Integration.objects.filter(pk=connected_vanta.pk).update(
            last_sync_status=Integration.SyncStatus.RUNNING, updated_at=timezone.now() - timedelta(minutes=2)
        )

        assert _SYNCING_BADGE.search(self._panel(admin_client_for_team, connected_vanta))

    def test_asking_again_after_a_stopped_run_shows_syncing(self, admin_client_for_team, connected_vanta) -> None:
        quiet = timezone.now() - SYNC_STALE - timedelta(minutes=1)
        Integration.objects.filter(pk=connected_vanta.pk).update(
            last_sync_status=Integration.SyncStatus.RUNNING, updated_at=quiet, sync_queued_at=timezone.now()
        )

        html = self._panel(admin_client_for_team, connected_vanta)

        assert _SYNCING_BADGE.search(html)
        assert "Last sync stopped" not in html

    def test_the_syncing_button_carries_no_loader(self, admin_client_for_team, connected_vanta) -> None:
        """At button size the brand loader read as two dashes; the badge already says it is syncing."""
        Integration.objects.filter(pk=connected_vanta.pk).update(sync_queued_at=timezone.now())

        html = self._panel(admin_client_for_team, connected_vanta)
        button = html[html.index("Syncing...") - 600 : html.index("Syncing...")]

        assert "tw-brand-loader" not in button
        assert "disabled" in button

    def test_a_finished_sync_shows_the_real_counts(self, admin_client_for_team, connected_vanta) -> None:
        Integration.objects.filter(pk=connected_vanta.pk).update(
            last_sync_status=Integration.SyncStatus.OK, last_sync_at=timezone.now()
        )
        _catalog(connected_vanta, "ISO 27001")

        html = self._panel(admin_client_for_team, connected_vanta)

        assert "0 controls" in html
        assert not _SYNCING_BADGE.search(html)
        assert "Syncing..." not in html

    def test_a_run_from_a_worker_that_died_stops_showing_as_syncing(
        self, admin_client_for_team, connected_vanta
    ) -> None:
        stale = timezone.now() - tasks.SYNC_LEASE - timedelta(minutes=1)
        Integration.objects.filter(pk=connected_vanta.pk).update(
            last_sync_status=Integration.SyncStatus.RUNNING, updated_at=stale, sync_queued_at=stale
        )

        html = self._panel(admin_client_for_team, connected_vanta)

        assert not _SYNCING_BADGE.search(html)
        assert "Syncing..." not in html
        assert "No frameworks yet" in html


class TestPanelActions:
    @pytest.mark.usefixtures("vanta_credentials")
    def test_sync_queues_a_run(self, admin_client_for_team, connected_vanta, no_queue) -> None:
        response = admin_client_for_team.post(
            _panel_url(connected_vanta.team), {"action": "sync", "provider": "vanta"}
        )

        assert response.status_code == 200
        assert no_queue == [connected_vanta.id]
        connected_vanta.refresh_from_db()
        assert connected_vanta.sync_queued_at is not None

    def test_sync_on_nothing_connected_is_refused(
        self, admin_client_for_team, sample_team_with_owner_member  # noqa: F811
    ) -> None:
        response = admin_client_for_team.post(
            _panel_url(sample_team_with_owner_member.team), {"action": "sync", "provider": "vanta"}
        )

        assert response["HX-Reswap"] == "none"

    @pytest.mark.usefixtures("vanta_credentials")
    def test_sync_on_a_revoked_connection_is_refused(
        self, admin_client_for_team, connected_vanta, no_queue
    ) -> None:
        """The worker claims only a connected row, so queueing one answers a lie."""
        connected_vanta.status = Integration.Status.REVOKED
        connected_vanta.save()

        response = admin_client_for_team.post(
            _panel_url(connected_vanta.team), {"action": "sync", "provider": "vanta"}
        )

        assert response["HX-Reswap"] == "none"
        assert no_queue == []

    def test_sync_without_deployment_credentials_is_refused(
        self, admin_client_for_team, connected_vanta, no_queue, settings
    ) -> None:
        """Nothing can refresh the token, so the run would only record a failure."""
        settings.VANTA_OAUTH_TOKEN_URL = ""
        response = admin_client_for_team.post(
            _panel_url(connected_vanta.team), {"action": "sync", "provider": "vanta"}
        )

        assert response["HX-Reswap"] == "none"
        assert no_queue == []

    def test_a_connection_with_no_deployment_credentials_offers_no_sync(
        self, admin_client_for_team, connected_vanta, settings
    ) -> None:
        """The card already says syncing has stopped; a button would contradict it."""
        settings.VANTA_OAUTH_TOKEN_URL = ""
        response = admin_client_for_team.get(_panel_url(connected_vanta.team), HTTP_HX_REQUEST="true")

        assert b"credentials are missing" in response.content
        assert b"Sync now" not in response.content
        assert b"Disconnect" in response.content

    def test_disconnect_removes_the_connection(self, admin_client_for_team, connected_vanta) -> None:
        response = admin_client_for_team.post(
            _panel_url(connected_vanta.team), {"action": "disconnect", "provider": "vanta"}
        )

        assert response.status_code == 200
        assert not Integration.objects.filter(id=connected_vanta.id).exists()

    def test_publish_puts_a_framework_on_the_trust_center(self, admin_client_for_team, connected_vanta) -> None:
        catalog = ControlCatalog.objects.create(
            team=connected_vanta.team,
            name="SOC 2 Type II",
            version="",
            source=ControlCatalog.Source.VANTA,
            external_id="fw_soc2",
            is_published=False,
        )

        admin_client_for_team.post(
            _panel_url(connected_vanta.team),
            {"action": "publish", "catalog_id": catalog.id, "published": "true"},
        )

        catalog.refresh_from_db()
        assert catalog.is_published is True

    def test_an_unknown_action_is_refused(self, admin_client_for_team, connected_vanta) -> None:
        response = admin_client_for_team.post(_panel_url(connected_vanta.team), {"action": "explode"})

        assert response["HX-Reswap"] == "none"

    def test_a_member_may_not_disconnect(self, connected_vanta, guest_user) -> None:
        team = connected_vanta.team
        Member.objects.create(user=guest_user, team=team, role="member")
        client = Client()
        setup_authenticated_client_session(client, team, guest_user)

        client.post(_panel_url(team), {"action": "disconnect", "provider": "vanta"})

        assert Integration.objects.filter(id=connected_vanta.id).exists()


@pytest.fixture
def vanta_on_oauth(monkeypatch, rotating_credentials):
    """Put the consent-screen provider where Vanta is registered.

    No registered provider takes the whole authorization-code path any more
    (Vanta pastes credentials, Slack has no expiry), and the flow is the same
    code whoever uses it.
    """
    from sbomify.apps.integrations import providers
    from sbomify.apps.integrations.tests._providers import ROTATING

    monkeypatch.setitem(providers.PROVIDERS_BY_KEY, "vanta", ROTATING)
    return ROTATING


@pytest.mark.usefixtures("vanta_on_oauth")
class TestConnect:
    def test_sends_the_admin_to_the_provider(
        self, admin_client_for_team, sample_team_with_owner_member  # noqa: F811
    ) -> None:
        team = sample_team_with_owner_member.team

        response = admin_client_for_team.post(
            reverse("integrations:connect", kwargs={"workspace_key": team.key, "provider": "vanta"})
        )

        assert response.status_code == 302
        assert response.url.startswith("https://app.vanta.example/oauth/authorize?")
        assert parse_qs(urlparse(response.url).query)["client_id"] == ["vci_test"]

    def test_an_unknown_provider_goes_back_to_settings(
        self, admin_client_for_team, sample_team_with_owner_member  # noqa: F811
    ) -> None:
        team = sample_team_with_owner_member.team

        response = admin_client_for_team.post(
            reverse("integrations:connect", kwargs={"workspace_key": team.key, "provider": "nope"})
        )

        assert response.status_code == 302
        assert "settings" in response.url

    def test_a_deployment_with_no_credentials_refuses(
        self, admin_client_for_team, sample_team_with_owner_member, settings  # noqa: F811
    ) -> None:
        settings.ROTATING_CLIENT_ID = ""
        team = sample_team_with_owner_member.team

        response = admin_client_for_team.post(
            reverse("integrations:connect", kwargs={"workspace_key": team.key, "provider": "vanta"})
        )

        assert response.status_code == 302
        assert "vanta.example" not in response.url


@pytest.mark.usefixtures("vanta_on_oauth")
class TestCallback:
    @staticmethod
    def _start(client, team) -> str:
        client.post(reverse("integrations:connect", kwargs={"workspace_key": team.key, "provider": "vanta"}))
        return client.session[oauth.SESSION_KEY]["nonce"]

    def test_stores_the_connection_and_kicks_off_the_first_sync(
        self, admin_client_for_team, sample_team_with_owner_member, monkeypatch, no_queue  # noqa: F811
    ) -> None:
        team = sample_team_with_owner_member.team
        nonce = self._start(admin_client_for_team, team)
        monkeypatch.setattr(oauth, "exchange_code", lambda request, provider, code: _token_set())

        response = admin_client_for_team.get(
            reverse("integrations:callback", kwargs={"provider": "vanta"}), {"code": "vac_x", "state": nonce}
        )

        assert response.status_code == 302
        integration = Integration.objects.get(team=team, provider="vanta")
        assert integration.access_token == "vat_new"
        assert integration.connected_by == sample_team_with_owner_member.user
        assert no_queue == [integration.id]

    def test_a_forged_state_connects_nothing(
        self, admin_client_for_team, sample_team_with_owner_member, monkeypatch  # noqa: F811
    ) -> None:
        team = sample_team_with_owner_member.team
        self._start(admin_client_for_team, team)
        monkeypatch.setattr(oauth, "exchange_code", lambda *a, **k: pytest.fail("should not have exchanged"))

        admin_client_for_team.get(
            reverse("integrations:callback", kwargs={"provider": "vanta"}),
            {"code": "vac_x", "state": "not-the-nonce"},
        )

        assert not Integration.objects.filter(team=team).exists()

    def test_a_callback_in_a_browser_that_started_nothing_connects_nothing(
        self, admin_client_for_team, sample_team_with_owner_member, monkeypatch  # noqa: F811
    ) -> None:
        monkeypatch.setattr(oauth, "exchange_code", lambda *a, **k: pytest.fail("should not have exchanged"))

        admin_client_for_team.get(
            reverse("integrations:callback", kwargs={"provider": "vanta"}), {"code": "vac_x", "state": "anything"}
        )

        assert not Integration.objects.filter(team=sample_team_with_owner_member.team).exists()

    def test_a_refusal_at_the_provider_is_reported(
        self, admin_client_for_team, sample_team_with_owner_member, monkeypatch  # noqa: F811
    ) -> None:
        team = sample_team_with_owner_member.team
        nonce = self._start(admin_client_for_team, team)
        monkeypatch.setattr(oauth, "exchange_code", lambda *a, **k: pytest.fail("should not have exchanged"))

        response = admin_client_for_team.get(
            reverse("integrations:callback", kwargs={"provider": "vanta"}),
            {"error": "access_denied", "state": nonce},
        )

        assert response.status_code == 302
        assert not Integration.objects.filter(team=team).exists()

    def test_a_callback_with_no_code_connects_nothing(
        self, admin_client_for_team, sample_team_with_owner_member  # noqa: F811
    ) -> None:
        team = sample_team_with_owner_member.team
        nonce = self._start(admin_client_for_team, team)

        admin_client_for_team.get(
            reverse("integrations:callback", kwargs={"provider": "vanta"}), {"state": nonce}
        )

        assert not Integration.objects.filter(team=team).exists()

    def test_a_failed_exchange_connects_nothing(
        self, admin_client_for_team, sample_team_with_owner_member, monkeypatch  # noqa: F811
    ) -> None:
        team = sample_team_with_owner_member.team
        nonce = self._start(admin_client_for_team, team)

        def refuse(request, provider, code):
            raise ProviderAuthError("Vanta refused the connection.", service="vanta")

        monkeypatch.setattr(oauth, "exchange_code", refuse)

        response = admin_client_for_team.get(
            reverse("integrations:callback", kwargs={"provider": "vanta"}), {"code": "vac_x", "state": nonce}
        )

        assert response.status_code == 302
        assert not Integration.objects.filter(team=team).exists()

    def test_a_demotion_mid_flow_stops_the_connection(
        self, admin_client_for_team, sample_team_with_owner_member, monkeypatch  # noqa: F811
    ) -> None:
        """The consent screen can take a while, and the role is rechecked on the way back."""
        team = sample_team_with_owner_member.team
        nonce = self._start(admin_client_for_team, team)
        Member.objects.filter(team=team, user=sample_team_with_owner_member.user).update(role="member")
        monkeypatch.setattr(oauth, "exchange_code", lambda *a, **k: pytest.fail("should not have exchanged"))

        admin_client_for_team.get(
            reverse("integrations:callback", kwargs={"provider": "vanta"}), {"code": "vac_x", "state": nonce}
        )

        assert not Integration.objects.filter(team=team).exists()

    def test_it_needs_a_sign_in(self) -> None:
        response = Client().get(
            reverse("integrations:callback", kwargs={"provider": "vanta"}), {"code": "x", "state": "y"}
        )
        assert response.status_code == 302


@pytest.mark.usefixtures("vanta_credentials")
class TestConnectWithCredentials:
    """Vanta: the admin pastes their own application's client ID and secret."""

    @staticmethod
    def _connect(client, team, **data):
        return client.post(
            reverse("integrations:connect", kwargs={"workspace_key": team.key, "provider": "vanta"}), data
        )

    @pytest.fixture
    def mint(self, monkeypatch):
        calls: list[tuple[str, str]] = []

        def fake(provider, client_id, client_secret):
            calls.append((client_id, client_secret))
            return _token_set()

        monkeypatch.setattr(oauth, "client_credentials_grant", fake)
        return calls

    def test_the_panel_asks_for_the_application_instead_of_a_consent_screen(
        self, admin_client_for_team, sample_team_with_owner_member  # noqa: F811
    ) -> None:
        response = admin_client_for_team.get(_panel_url(sample_team_with_owner_member.team), HTTP_HX_REQUEST="true")

        assert b'name="client_id"' in response.content
        assert b'name="client_secret"' in response.content
        assert b'type="password"' in response.content
        assert b"Manage Vanta" in response.content

    def test_connecting_stores_the_connection_and_starts_a_sync(
        self, admin_client_for_team, sample_team_with_owner_member, mint, no_queue  # noqa: F811
    ) -> None:
        team = sample_team_with_owner_member.team

        response = self._connect(admin_client_for_team, team, client_id="vci_mine", client_secret="vcs_mine")

        assert response.status_code == 302
        assert "settings" in response.url
        assert "vanta" not in urlparse(response.url).netloc
        integration = Integration.objects.get(team=team, provider="vanta")
        assert integration.client_secret == "vcs_mine"
        assert integration.connected_by == sample_team_with_owner_member.user
        assert mint == [("vci_mine", "vcs_mine")]
        assert no_queue == [integration.id]

    def test_credentials_vanta_refuses_connect_nothing(
        self, admin_client_for_team, sample_team_with_owner_member, monkeypatch, no_queue  # noqa: F811
    ) -> None:
        team = sample_team_with_owner_member.team

        def refuse(provider, client_id, client_secret):
            raise ProviderAuthError("Vanta refused the connection.", service="vanta")

        monkeypatch.setattr(oauth, "client_credentials_grant", refuse)

        response = self._connect(admin_client_for_team, team, client_id="vci_x", client_secret="vcs_x")

        assert response.status_code == 302
        assert not Integration.objects.filter(team=team).exists()
        assert no_queue == []

    def test_a_revoked_connection_offers_the_form_again(self, admin_client_for_team, connected_vanta) -> None:
        connected_vanta.status = Integration.Status.REVOKED
        connected_vanta.save()

        response = admin_client_for_team.get(_panel_url(connected_vanta.team), HTTP_HX_REQUEST="true")

        assert b'name="client_secret"' in response.content
        assert b"Reconnect Vanta" in response.content
        assert b"vcs_workspace" not in response.content

    def test_reconnecting_replaces_the_application(
        self, admin_client_for_team, connected_vanta, mint, no_queue
    ) -> None:
        connected_vanta.status = Integration.Status.REVOKED
        connected_vanta.save()

        self._connect(admin_client_for_team, connected_vanta.team, client_id="vci_new", client_secret="vcs_new")

        connected_vanta.refresh_from_db()
        assert connected_vanta.status == Integration.Status.CONNECTED
        assert connected_vanta.client_secret == "vcs_new"
        assert Integration.objects.filter(team=connected_vanta.team).count() == 1

    def test_a_member_may_not_connect(self, sample_team_with_owner_member, guest_user, mint) -> None:  # noqa: F811
        team = sample_team_with_owner_member.team
        Member.objects.create(user=guest_user, team=team, role="member")
        client = Client()
        setup_authenticated_client_session(client, team, guest_user)

        self._connect(client, team, client_id="vci_x", client_secret="vcs_x")

        assert mint == []
        assert not Integration.objects.filter(team=team).exists()


@pytest.mark.usefixtures("vanta_credentials")
class TestConnectInPlace:
    """The credentials form posts to the panel, so a refusal stays on the form."""

    @staticmethod
    def _post(client, team, **data):
        return client.post(
            _panel_url(team),
            {"action": "connect", "provider": "vanta", **data},
            HTTP_HX_REQUEST="true",
        )

    def test_the_form_posts_to_the_panel(self, admin_client_for_team, sample_team_with_owner_member) -> None:  # noqa: F811
        response = admin_client_for_team.get(_panel_url(sample_team_with_owner_member.team), HTTP_HX_REQUEST="true")

        assert b'name="action" value="connect"' in response.content

    def test_connecting_queues_the_first_sync(
        self, admin_client_for_team, sample_team_with_owner_member, monkeypatch, no_queue  # noqa: F811
    ) -> None:
        monkeypatch.setattr(oauth, "client_credentials_grant", lambda provider, cid, cs: _token_set())
        team = sample_team_with_owner_member.team

        response = self._post(admin_client_for_team, team, client_id="vci_mine", client_secret="vcs_mine")

        assert response.status_code == 200
        assert "refreshIntegrations" in response["HX-Trigger"]
        integration = Integration.objects.get(team=team, provider="vanta")
        assert no_queue == [integration.id]

    def test_a_wrong_kind_of_application_is_explained_beside_the_form(
        self, admin_client_for_team, sample_team_with_owner_member, monkeypatch, no_queue  # noqa: F811
    ) -> None:
        from sbomify.apps.integrations.exceptions import ProviderScopeRefused

        def refuse(provider, client_id, client_secret):
            raise ProviderScopeRefused("Vanta refused the permissions sbomify asks for.", service="vanta")

        monkeypatch.setattr(oauth, "client_credentials_grant", refuse)
        team = sample_team_with_owner_member.team

        response = self._post(admin_client_for_team, team, client_id="vci_mine", client_secret="vcs_mine")

        body = response.content.decode()
        # Swapped into the panel, not suppressed like an error toast.
        assert "HX-Reswap" not in response
        assert "Build Integrations" in body
        assert "Manage Vanta" in body
        assert 'value="vci_mine"' in body
        assert "vcs_mine" not in body
        assert not Integration.objects.filter(team=team).exists()
        assert no_queue == []

    def test_a_member_may_not_connect(self, sample_team_with_owner_member, guest_user, monkeypatch) -> None:  # noqa: F811
        calls: list[str] = []
        monkeypatch.setattr(oauth, "client_credentials_grant", lambda *a: calls.append("minted") or _token_set())
        team = sample_team_with_owner_member.team
        Member.objects.create(user=guest_user, team=team, role="member")
        client = Client()
        setup_authenticated_client_session(client, team, guest_user)

        self._post(client, team, client_id="vci_x", client_secret="vcs_x")

        assert calls == []
        assert not Integration.objects.filter(team=team).exists()

    def test_a_consent_screen_provider_cannot_be_connected_this_way(
        self, admin_client_for_team, sample_team_with_owner_member  # noqa: F811
    ) -> None:
        team = sample_team_with_owner_member.team

        response = admin_client_for_team.post(
            _panel_url(team),
            {"action": "connect", "provider": "slack", "client_id": "x", "client_secret": "y"},
            HTTP_HX_REQUEST="true",
        )

        assert response["HX-Reswap"] == "none"
        assert not Integration.objects.filter(team=team).exists()


@pytest.mark.usefixtures("vanta_credentials")
class TestVantaSetupGuide:
    """The guide an admin follows to create the application in Vanta."""

    def test_links_the_developer_console_for_every_region(
        self, admin_client_for_team, sample_team_with_owner_member  # noqa: F811
    ) -> None:
        body = admin_client_for_team.get(
            _panel_url(sample_team_with_owner_member.team), HTTP_HX_REQUEST="true"
        ).content.decode()

        for host in ("app.vanta.com", "app.eu.vanta.com", "app.aus.vanta.com"):
            assert f"https://{host}/settings/developer-console" in body

    def test_warns_against_the_application_type_that_looks_right(
        self, admin_client_for_team, sample_team_with_owner_member  # noqa: F811
    ) -> None:
        body = admin_client_for_team.get(
            _panel_url(sample_team_with_owner_member.team), HTTP_HX_REQUEST="true"
        ).content.decode()

        assert "Choose Manage Vanta, not Build Integrations" in body
        assert "Starts with vci_" in body
        assert "Starts with vcs_" in body

    def test_the_guide_comes_back_with_a_refusal(
        self, admin_client_for_team, sample_team_with_owner_member, monkeypatch  # noqa: F811
    ) -> None:
        from sbomify.apps.integrations.exceptions import ProviderAuthError

        def refuse(provider, client_id, client_secret):
            raise ProviderAuthError("Vanta refused the connection.", service="vanta")

        monkeypatch.setattr(oauth, "client_credentials_grant", refuse)

        body = admin_client_for_team.post(
            _panel_url(sample_team_with_owner_member.team),
            {"action": "connect", "provider": "vanta", "client_id": "vci_x", "client_secret": "vcs_x"},
            HTTP_HX_REQUEST="true",
        ).content.decode()

        assert "Could not connect Vanta" in body
        assert "app.vanta.com/settings/developer-console" in body
